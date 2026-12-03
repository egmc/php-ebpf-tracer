// Package targets finds the PHP processes to trace and hands the PHP binaries
// and libraries they run to the tracer, each file once.
//
// A process is traced when its executable is one of the configured binaries
// or its name matches one of the configured patterns. Its PHP binary (the
// executable itself, or the libphp.so it maps) and the libraries the probes
// need (libcurl, libmemcached, mysqlnd) are found among the files it maps, so
// a process in a container, with its own copies at its own paths, is handled
// like any other: the files are reached through /proc/<pid>/root.
//
// Uprobes are bound to a file, not a process, so each file is attached once
// for every process that runs it, present and future. Files are told apart by
// the device and inode /proc/<pid>/maps reports, which for a container's
// overlay filesystem are those of the underlying file the probes end up on.
//
// The package is free of cgo so it can be tested anywhere.
package targets

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"strings"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym"
	"github.com/egmc/php-ebpf-tracer/internal/libcurl"
	"github.com/egmc/php-ebpf-tracer/internal/libmemcached"
	"github.com/egmc/php-ebpf-tracer/internal/mysqlnd"
	"github.com/egmc/php-ebpf-tracer/internal/phpbin"
	"github.com/egmc/php-ebpf-tracer/internal/procfs"
	"github.com/egmc/php-ebpf-tracer/internal/requesturi"
)

// Attacher is what the tracer offers, see bpftracer.Tracer.
type Attacher interface {
	AttachBinary(b *phpbin.Binary, path string) (perPID bool, err error)
	AttachPID(pid int, path string) error
	DetachPID(pid int)
	AttachUprobes(name string, m *elfsym.Offsets) error
	AttachMySQL(m *mysqlnd.Offsets) error
}

// Config says what to trace.
type Config struct {
	Proc procfs.Proc

	// Binaries are PHP executables (or libphp.so) given by path. They are
	// attached up front, and processes running them are traced.
	Binaries []string
	// ExePatterns are path.Match patterns, e.g. php-fpm*: processes whose
	// executable's name matches one are traced too.
	ExePatterns []string
	// PID restricts tracing to one process; 0 or less traces every process.
	PID int

	// RequestURI attaches the REQUEST_URI probe to every PHP binary.
	RequestURI bool
	// MySQL, Memcached and Curl enable the query, memcached and HTTP
	// probes. The libraries are found in the traced processes unless their
	// path is given, in which case only that file is used.
	MySQL            bool
	MySQLPath        string
	Memcached        bool
	LibmemcachedPath string
	Curl             bool
	LibcurlPath      string

	Logger *slog.Logger
}

// kind is what a file is attached as. One file can be several: a PHP binary
// with mysqlnd built in.
type kind uint8

const (
	kindPHP kind = iota
	kindRequestURI
	kindMySQL
	kindMemcached
	kindCurl
)

func (k kind) String() string {
	return [...]string{"php", "request URI", "mysqlnd", "libmemcached", "libcurl"}[k]
}

type fileKey struct {
	id   procfs.FileID
	kind kind
}

// file is the outcome of attaching a file as one kind.
type file struct {
	path string
	// attached is false when the file is not of that kind (an executable
	// that is not PHP) or could not be attached; it is not tried again.
	attached bool
	// perPID is set for a PHP binary whose USDT markers have to be attached
	// for each process.
	perPID bool
}

// proc is a traced process.
type proc struct {
	exe procfs.FileID
	// php is the PHP binary the process runs, nil when none was found.
	php *file
	// phpPath is php's path in the process' mount namespace.
	phpPath string
	// perPID is set when USDT markers were attached for this process.
	perPID bool
}

// Manager keeps the attachments in step with the processes.
type Manager struct {
	cfg Config
	log *slog.Logger
	att Attacher

	// files are keyed by the identity /proc/<pid>/maps reports.
	files map[fileKey]*file
	// static are the PHP binaries given by path, keyed by their stat
	// identity, which on some filesystems differs from the one maps reports.
	static map[procfs.FileID]*file
	// procs are the traced processes; others the processes looked at and
	// found not to be PHP, by the executable they ran then.
	procs  map[int]*proc
	others map[int]procfs.FileID
	self   int
	// libphp is set when a binary given by path is a libphp.so, which the
	// processes running it (apache2, httpd) only map.
	libphp bool
	// libraries are the libraries given by path that are attached.
	libraries map[kind]int

	// Seams for the tests.
	inspect    func(path string) (*phpbin.Binary, error)
	requestURI func(path string) (*elfsym.Offsets, error)
	resolve    map[kind]func(path string) (any, error)
}

// Changes counts what a Scan did.
type Changes struct {
	Attached, Detached int
}

// New attaches the configured binaries and libraries. A file given by path
// that cannot be attached is an error.
func New(cfg Config, att Attacher) (*Manager, error) {
	m, err := newManager(cfg, att)
	if err != nil {
		return nil, err
	}
	if err := m.attachConfigured(); err != nil {
		return nil, err
	}

	return m, nil
}

func newManager(cfg Config, att Attacher) (*Manager, error) {
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Proc.Root == "" {
		cfg.Proc.Root = "/proc"
	}
	for _, p := range cfg.ExePatterns {
		if _, err := path.Match(p, ""); err != nil {
			return nil, fmt.Errorf("bad executable pattern %q: %w", p, err)
		}
	}

	m := &Manager{
		cfg:    cfg,
		log:    cfg.Logger,
		att:    att,
		files:  map[fileKey]*file{},
		static: map[procfs.FileID]*file{},
		procs:  map[int]*proc{},
		others: map[int]procfs.FileID{},
		self:   os.Getpid(),

		libraries: map[kind]int{},

		inspect:    phpbin.Inspect,
		requestURI: requesturi.Resolve,
		resolve: map[kind]func(string) (any, error){
			kindMySQL:     func(p string) (any, error) { return mysqlnd.Resolve(p) },
			kindMemcached: func(p string) (any, error) { return libmemcached.Resolve(p) },
			kindCurl:      func(p string) (any, error) { return libcurl.Resolve(p) },
		},
	}

	return m, nil
}

// attachConfigured attaches the binaries and libraries given by path.
func (m *Manager) attachConfigured() error {
	cfg := m.cfg

	for _, b := range cfg.Binaries {
		id, err := procfs.Stat(b)
		if err != nil {
			return err
		}
		f, err := m.attachPHP(b)
		if err != nil {
			return err
		}
		m.static[id] = f
		if isLibphp(b) {
			m.libphp = true
		}
		if cfg.RequestURI {
			m.attachRequestURI(b)
		}
	}

	for _, l := range []struct {
		on   bool
		path string
		k    kind
	}{
		{cfg.MySQL, cfg.MySQLPath, kindMySQL},
		{cfg.Memcached, cfg.LibmemcachedPath, kindMemcached},
		{cfg.Curl, cfg.LibcurlPath, kindCurl},
	} {
		if !l.on || l.path == "" {
			continue
		}
		if err := m.attachLibrary(l.k, l.path); err != nil {
			return err
		}
		m.libraries[l.k]++
	}

	return nil
}

// attachPHP inspects and attaches a PHP binary.
func (m *Manager) attachPHP(path string) (*file, error) {
	b, err := m.inspect(path)
	if err != nil {
		return nil, err
	}
	perPID, err := m.att.AttachBinary(b, path)
	if err != nil {
		return nil, err
	}
	mode := "usdt"
	if !b.USDT {
		mode = "uprobe"
	}
	m.log.Info("attached PHP binary", "path", path, "probes", mode,
		"per_process", perPID, "sapi_globals", b.USDT || b.HasSAPIGlobals())

	return &file{path: path, attached: true, perPID: perPID}, nil
}

// attachRequestURI attaches the REQUEST_URI probe to a PHP binary. It is on
// by default, so a binary without it only loses the request path, with a
// warning.
func (m *Manager) attachRequestURI(path string) bool {
	o, err := m.requestURI(path)
	if err == nil {
		err = m.att.AttachUprobes("request URI", o)
	}
	if err != nil {
		m.log.Warn("request spans keep the SAPI's URI; pass -request-uri=false to silence this",
			"binary", path, "error", err)
		return false
	}

	return true
}

// attachLibrary resolves and attaches the library at path as k.
func (m *Manager) attachLibrary(k kind, path string) error {
	o, err := m.resolve[k](path)
	if err == nil {
		switch o := o.(type) {
		case *mysqlnd.Offsets:
			err = m.att.AttachMySQL(o)
		case *elfsym.Offsets:
			err = m.att.AttachUprobes(k.String(), o)
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", k, err)
	}
	m.log.Info("attached library", "library", k.String(), "path", path)

	return nil
}

// Scan looks for processes to trace that appeared since the last call, and
// forgets those that are gone.
func (m *Manager) Scan() (Changes, error) {
	var c Changes
	pids, err := m.cfg.Proc.PIDs()
	if err != nil {
		return c, err
	}

	live := make(map[int]bool, len(pids))
	for _, pid := range pids {
		if pid == m.self || (m.cfg.PID > 0 && pid != m.cfg.PID) {
			continue
		}
		exe, err := m.cfg.Proc.ExeID(pid)
		if err != nil {
			continue // a kernel thread, gone, or not ours to look at
		}
		live[pid] = true

		if p, ok := m.procs[pid]; ok && p.exe == exe {
			continue
		}
		if id, ok := m.others[pid]; ok && id == exe {
			continue
		}
		// A new process, or a pid reused or exec'd since.
		if m.procs[pid] != nil {
			m.forget(pid)
			c.Detached++
		}
		delete(m.others, pid)

		if !m.wanted(pid, exe) {
			m.others[pid] = exe
			continue
		}
		p := m.track(pid, exe)
		m.procs[pid] = p
		if p.php != nil {
			c.Attached++
		}
	}

	for pid := range m.procs {
		if !live[pid] {
			m.forget(pid)
			c.Detached++
		}
	}
	for pid := range m.others {
		if !live[pid] {
			delete(m.others, pid)
		}
	}

	return c, nil
}

func isLibphp(p string) bool { return strings.HasPrefix(path.Base(p), "libphp") }

// wanted reports whether the process runs a configured binary or an
// executable whose name matches a pattern.
func (m *Manager) wanted(pid int, exe procfs.FileID) bool {
	if _, ok := m.static[exe]; ok {
		return true
	}
	if len(m.cfg.ExePatterns) > 0 {
		if name, err := m.cfg.Proc.Exe(pid); err == nil {
			base := path.Base(name)
			for _, p := range m.cfg.ExePatterns {
				if ok, _ := path.Match(p, base); ok {
					return true
				}
			}
		}
	}
	if !m.libphp {
		return false
	}
	// A web server running a configured libphp.so.
	maps, err := m.cfg.Proc.Maps(pid)
	if err != nil {
		return false
	}
	for _, mp := range maps {
		if !isLibphp(mp.Path) {
			continue
		}
		if id, err := procfs.Stat(m.cfg.Proc.HostPath(pid, mp.Path)); err == nil && m.static[id] != nil {
			return true
		}
	}

	return false
}

// track attaches what a newly found process needs.
func (m *Manager) track(pid int, exe procfs.FileID) *proc {
	p := &proc{exe: exe}
	maps, err := m.cfg.Proc.Maps(pid)
	if err != nil {
		m.log.Debug("read mappings", "pid", pid, "error", err)
		return p
	}
	exePath, _ := m.cfg.Proc.Exe(pid)

	// The PHP binary: the executable, or a libphp.so it maps.
	for _, mp := range maps {
		if mp.Path != exePath && !isLibphp(mp.Path) {
			continue
		}
		f := m.php(pid, mp)
		if f.attached {
			p.php, p.phpPath = f, mp.Path
			break
		}
	}

	for _, mp := range maps {
		base := path.Base(mp.Path)
		switch {
		case m.cfg.Curl && m.cfg.LibcurlPath == "" && strings.HasPrefix(base, "libcurl.so"):
			m.library(pid, mp, kindCurl)
		case m.cfg.Memcached && m.cfg.LibmemcachedPath == "" && strings.HasPrefix(base, "libmemcached.so"):
			m.library(pid, mp, kindMemcached)
		case m.cfg.MySQL && m.cfg.MySQLPath == "" &&
			(base == "mysqlnd.so" || (p.php != nil && mp.Path == p.phpPath)):
			m.library(pid, mp, kindMySQL)
		}
	}

	if p.php == nil {
		m.log.Debug("no PHP binary in process", "pid", pid, "exe", exePath)
		return p
	}

	if p.php.perPID {
		hostPath := m.cfg.Proc.HostPath(pid, p.phpPath)
		if err := m.att.AttachPID(pid, hostPath); err != nil {
			// The process may have exited mid-scan.
			m.log.Debug("attach to discovered process failed", "pid", pid, "error", err)
		} else {
			p.perPID = true
		}
	}

	c, _ := m.cfg.Proc.Container(pid)
	m.log.Debug("tracing process", "pid", pid, "php", p.phpPath, "container", c.ID)

	return p
}

// php returns the PHP binary a mapping is, attaching it the first time it is
// seen. Mappings that are not PHP come back unattached.
func (m *Manager) php(pid int, mp procfs.Mapping) *file {
	key := fileKey{mp.ID, kindPHP}
	if f, ok := m.files[key]; ok {
		return f
	}

	hostPath := m.cfg.Proc.HostPath(pid, mp.Path)
	// A binary given by path was attached already, under its stat identity.
	if id, err := procfs.Stat(hostPath); err == nil {
		if f, ok := m.static[id]; ok {
			m.files[key] = f
			return f
		}
	}

	f := &file{path: hostPath}
	m.files[key] = f
	attached, err := m.attachPHP(hostPath)
	switch {
	case errors.Is(err, phpbin.ErrNotPHP):
		return f
	case err != nil:
		m.log.Warn("cannot trace PHP binary", "path", hostPath, "pid", pid, "error", err)
		return f
	}
	*f = *attached

	if m.cfg.RequestURI {
		m.attachRequestURI(hostPath)
	}

	return f
}

// library attaches a library mapping as k the first time it is seen.
func (m *Manager) library(pid int, mp procfs.Mapping, k kind) {
	key := fileKey{mp.ID, k}
	if _, ok := m.files[key]; ok {
		return
	}
	hostPath := m.cfg.Proc.HostPath(pid, mp.Path)
	f := &file{path: hostPath}
	m.files[key] = f

	err := m.attachLibrary(k, hostPath)
	switch {
	case err == nil:
		f.attached = true
	case k == kindMySQL && errors.Is(err, mysqlnd.ErrNoTables):
		// A PHP binary without mysqlnd built in.
	default:
		m.log.Warn("cannot trace library", "library", k.String(), "path", hostPath, "pid", pid, "error", err)
	}
}

func (m *Manager) forget(pid int) {
	if p := m.procs[pid]; p != nil && p.perPID {
		m.att.DetachPID(pid)
	}
	delete(m.procs, pid)
}

// Processes returns how many traced processes run a PHP binary.
func (m *Manager) Processes() int {
	n := 0
	for _, p := range m.procs {
		if p.php != nil {
			n++
		}
	}

	return n
}

// Attached returns how many PHP binaries and libraries of each kind are
// attached, by name.
func (m *Manager) Attached() map[string]int {
	out := map[string]int{}
	for k, n := range m.libraries {
		out[k.String()] += n
	}
	seen := map[*file]bool{}
	count := func(k kind, f *file) {
		if f.attached && !seen[f] {
			seen[f] = true
			out[k.String()]++
		}
	}
	for _, f := range m.static {
		count(kindPHP, f)
	}
	for key, f := range m.files {
		count(key.kind, f)
	}

	return out
}
