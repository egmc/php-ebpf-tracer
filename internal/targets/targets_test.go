package targets

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym"
	"github.com/egmc/php-ebpf-tracer/internal/mysqlnd"
	"github.com/egmc/php-ebpf-tracer/internal/phpbin"
	"github.com/egmc/php-ebpf-tracer/internal/procfs"
)

// fakeAttacher records what the manager attaches.
type fakeAttacher struct {
	perPID   bool
	binaries []string
	pids     map[int]string
	uprobes  []string
	mysql    []string
}

func (a *fakeAttacher) AttachBinary(b *phpbin.Binary, path string) (bool, error) {
	a.binaries = append(a.binaries, filepath.Base(path))
	return a.perPID, nil
}

func (a *fakeAttacher) AttachPID(pid int, path string) error {
	if a.pids == nil {
		a.pids = map[int]string{}
	}
	a.pids[pid] = filepath.Base(path)

	return nil
}

func (a *fakeAttacher) DetachPID(pid int) { delete(a.pids, pid) }

func (a *fakeAttacher) AttachUprobes(name string, m *elfsym.Offsets) error {
	a.uprobes = append(a.uprobes, name+":"+filepath.Base(m.Path))
	return nil
}

func (a *fakeAttacher) AttachMySQL(m *mysqlnd.Offsets) error {
	a.mysql = append(a.mysql, filepath.Base(m.Path))
	return nil
}

// world is a fake /proc whose processes share the tracer's root, so the paths
// they map are files of the test's temporary directory.
type world struct {
	t     *testing.T
	proc  string
	files string
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{t: t, proc: t.TempDir(), files: t.TempDir()}

	return w
}

// file creates a file and returns its path.
func (w *world) file(name string) string {
	w.t.Helper()
	p := filepath.Join(w.files, name)
	if err := os.WriteFile(p, []byte(name), 0o755); err != nil {
		w.t.Fatal(err)
	}

	return p
}

// process creates /proc/<pid> running exe and mapping files.
func (w *world) process(pid int, exe string, mapped ...string) {
	w.t.Helper()
	dir := filepath.Join(w.proc, fmt.Sprint(pid))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Symlink(exe, filepath.Join(dir, "exe")); err != nil {
		w.t.Fatal(err)
	}
	if err := os.Symlink("/", filepath.Join(dir, "root")); err != nil {
		w.t.Fatal(err)
	}
	var lines []string
	for _, f := range append([]string{exe}, mapped...) {
		id, err := procfs.Stat(f)
		if err != nil {
			w.t.Fatal(err)
		}
		lines = append(lines, fmt.Sprintf("7f0000000000-7f0000100000 r-xp 00000000 00:%x %d %s",
			pid, id.Inode, f))
	}
	if err := os.WriteFile(filepath.Join(dir, "maps"), []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		w.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cgroup"), []byte("0::/\n"), 0o644); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) exit(pid int) {
	w.t.Helper()
	if err := os.RemoveAll(filepath.Join(w.proc, fmt.Sprint(pid))); err != nil {
		w.t.Fatal(err)
	}
}

// manager builds a Manager whose ELF readers recognise files by name: php*
// and libphp* are PHP, libcurl*, libmemcached* and mysqlnd.so what they say,
// and php-fpm-mysqlnd has mysqlnd built in.
func (w *world) manager(cfg Config, att Attacher) *Manager {
	w.t.Helper()
	cfg.Proc = procfs.Proc{Root: w.proc}
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	m, err := newManager(cfg, att)
	if err != nil {
		w.t.Fatal(err)
	}
	m.self = -1
	m.inspect = func(p string) (*phpbin.Binary, error) {
		base := filepath.Base(p)
		if !strings.HasPrefix(base, "php") && !strings.HasPrefix(base, "libphp") {
			return nil, phpbin.ErrNotPHP
		}
		return &phpbin.Binary{Path: p, USDT: true}, nil
	}
	m.requestURI = func(p string) (*elfsym.Offsets, error) { return &elfsym.Offsets{Path: p}, nil }
	m.resolve = map[kind]func(string) (any, error){
		kindMySQL: func(p string) (any, error) {
			base := filepath.Base(p)
			if base != "mysqlnd.so" && base != "php-fpm-mysqlnd" {
				return nil, mysqlnd.ErrNoTables
			}
			return &mysqlnd.Offsets{Path: p}, nil
		},
		kindMemcached: func(p string) (any, error) { return &elfsym.Offsets{Path: p}, nil },
		kindCurl:      func(p string) (any, error) { return &elfsym.Offsets{Path: p}, nil },
	}
	if err := m.attachConfigured(); err != nil {
		w.t.Fatal(err)
	}

	return m
}

func sorted(s []string) []string {
	s = append([]string(nil), s...)
	sort.Strings(s)

	return s
}

func TestDiscoverByPatternAttachesEachFileOnce(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm")
	curl := w.file("libcurl.so.4")
	mc := w.file("libmemcached.so.11")
	nd := w.file("mysqlnd.so")
	other := w.file("nginx")

	w.process(10, fpm, curl, mc, nd)
	w.process(11, fpm, curl, mc, nd)
	w.process(12, other, curl)

	att := &fakeAttacher{}
	m := w.manager(Config{ExePatterns: []string{"php-fpm*"}, RequestURI: true,
		MySQL: true, Memcached: true, Curl: true}, att)

	c, err := m.Scan()
	if err != nil {
		t.Fatal(err)
	}
	if c.Attached != 2 || m.Processes() != 2 {
		t.Errorf("changes %+v, processes %d", c, m.Processes())
	}
	if got := att.binaries; len(got) != 1 || got[0] != "php-fpm" {
		t.Errorf("binaries attached: %v", got)
	}
	want := []string{"libcurl:libcurl.so.4", "libmemcached:libmemcached.so.11", "request URI:php-fpm"}
	if got := sorted(att.uprobes); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("uprobes = %v, want %v", got, want)
	}
	if fmt.Sprint(att.mysql) != "[mysqlnd.so]" {
		t.Errorf("mysqlnd = %v", att.mysql)
	}

	// Nothing new: nothing attached again.
	if c, _ := m.Scan(); c != (Changes{}) || len(att.uprobes) != 3 || len(att.binaries) != 1 {
		t.Errorf("second scan: %+v, %v", c, att.uprobes)
	}

	w.exit(11)
	if c, _ := m.Scan(); c.Detached != 1 || m.Processes() != 1 {
		t.Errorf("after exit: %+v, processes %d", c, m.Processes())
	}
	if got := m.Attached(); got["php"] != 1 || got["libcurl"] != 1 || got["mysqlnd"] != 1 {
		t.Errorf("Attached = %v", got)
	}
}

func TestConfiguredBinaryIsNotAttachedTwice(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm")
	w.process(20, fpm)

	att := &fakeAttacher{}
	m := w.manager(Config{Binaries: []string{fpm}, ExePatterns: []string{"php-fpm"}, RequestURI: true}, att)
	if len(att.binaries) != 1 {
		t.Fatalf("binaries after New: %v", att.binaries)
	}
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if len(att.binaries) != 1 || len(att.uprobes) != 1 || m.Processes() != 1 {
		t.Errorf("binaries %v, uprobes %v, processes %d", att.binaries, att.uprobes, m.Processes())
	}
}

func TestConfiguredBinaryWithoutPattern(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm")
	cli := w.file("php")
	w.process(30, fpm)
	w.process(31, cli)

	att := &fakeAttacher{}
	m := w.manager(Config{Binaries: []string{fpm}}, att)
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if m.Processes() != 1 {
		t.Errorf("processes = %d, want only the configured binary's", m.Processes())
	}
}

func TestPerProcessUSDT(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm")
	w.process(40, fpm)

	att := &fakeAttacher{perPID: true}
	m := w.manager(Config{ExePatterns: []string{"php-fpm"}}, att)
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if att.pids[40] != "php-fpm" {
		t.Errorf("per-process attach: %v", att.pids)
	}

	w.exit(40)
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if len(att.pids) != 0 {
		t.Errorf("not detached: %v", att.pids)
	}
}

func TestLibphpInWebServer(t *testing.T) {
	w := newWorld(t)
	apache := w.file("apache2")
	libphp := w.file("libphp8.1.so")
	curl := w.file("libcurl.so.4")
	w.process(50, apache, libphp, curl)
	w.process(51, w.file("sshd"))

	att := &fakeAttacher{}
	m := w.manager(Config{Binaries: []string{libphp}, Curl: true}, att)
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if m.Processes() != 1 || len(att.binaries) != 1 {
		t.Errorf("processes %d, binaries %v", m.Processes(), att.binaries)
	}
	if fmt.Sprint(att.uprobes) != "[libcurl:libcurl.so.4]" {
		t.Errorf("uprobes = %v", att.uprobes)
	}
}

func TestBuiltinMySQLAndConfiguredLibraries(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm-mysqlnd")
	curl := w.file("libcurl.so.4")
	other := w.file("libcurl.so.4-other")
	w.process(60, fpm, other)

	att := &fakeAttacher{}
	m := w.manager(Config{ExePatterns: []string{"php-fpm*"}, MySQL: true, Curl: true, LibcurlPath: curl}, att)
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(att.mysql) != "[php-fpm-mysqlnd]" {
		t.Errorf("mysqlnd = %v", att.mysql)
	}
	// The configured libcurl only, not the one the process maps.
	if fmt.Sprint(att.uprobes) != "[libcurl:libcurl.so.4]" {
		t.Errorf("uprobes = %v", att.uprobes)
	}
}

func TestPIDRestriction(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm")
	w.process(70, fpm)
	w.process(71, fpm)

	m := w.manager(Config{ExePatterns: []string{"php-fpm"}, PID: 71}, &fakeAttacher{})
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if m.Processes() != 1 || m.procs[71] == nil {
		t.Errorf("procs = %v", m.procs)
	}
}

func TestBadPattern(t *testing.T) {
	if _, err := New(Config{ExePatterns: []string{"php["}}, &fakeAttacher{}); err == nil {
		t.Error("a malformed pattern was accepted")
	}
}

func TestMissingConfiguredBinary(t *testing.T) {
	_, err := New(Config{Binaries: []string{"/nonexistent/php"}, Proc: procfs.Proc{Root: t.TempDir()}}, &fakeAttacher{})
	if !errors.Is(err, os.ErrNotExist) {
		t.Errorf("err = %v", err)
	}
}

// Every container of an image sees the same files through its own overlay
// mount, which /proc/<pid>/maps reports as a device of its own. They are
// still one file to attach.
func TestSameFileInTwoContainers(t *testing.T) {
	w := newWorld(t)
	fpm := w.file("php-fpm")
	curl := w.file("libcurl.so.4")
	// process() writes a different device for each pid.
	w.process(80, fpm, curl)
	w.process(81, fpm, curl)

	att := &fakeAttacher{}
	m := w.manager(Config{ExePatterns: []string{"php-fpm"}, Curl: true}, att)
	if _, err := m.Scan(); err != nil {
		t.Fatal(err)
	}
	if len(att.binaries) != 1 || len(att.uprobes) != 1 || m.Processes() != 2 {
		t.Errorf("binaries %v, uprobes %v, processes %d", att.binaries, att.uprobes, m.Processes())
	}
}
