// Package bpftracer loads the eBPF program, attaches it to the PHP binaries
// and libraries it is given and forwards ring buffer records to the rest of
// the pipeline.
package bpftracer

import (
	"errors"
	"fmt"
	"log/slog"
	"time"
	"unsafe"

	bpf "github.com/aquasecurity/libbpfgo"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym"
	"github.com/egmc/php-ebpf-tracer/internal/mysqlnd"
	"github.com/egmc/php-ebpf-tracer/internal/phpbin"
)

// Probe names as they appear in the ELF SDT notes of a PHP built with
// --enable-dtrace. php-src writes them with double underscores
// (Zend/zend_dtrace.d), which DTrace renders as request-startup etc.
const (
	probeRequestStartup  = "request__startup"
	probeRequestShutdown = "request__shutdown"
	probeFunctionEntry   = "function__entry"
	probeFunctionReturn  = "function__return"
)

// Limits mirroring MAX_STACK_DEPTH, MAX_INCLUDE_PATHS and MAX_FILE_LEN in
// bpf/php_tracer.h.
const (
	// MaxStackDepth is the deepest call the kernel tracks; a MaxDepth
	// beyond it has no further effect.
	MaxStackDepth   = 128
	MaxIncludePaths = 8
	maxFileLen      = 128
)

// AttachAllPIDs attaches to every process mapping the target binary, present
// and future.
const AttachAllPIDs = -1

// AttachMode selects how probes are bound to PHP processes.
type AttachMode string

const (
	// AttachModeAuto tries a single global attach and falls back to scanning
	// when the kernel refuses it.
	AttachModeAuto AttachMode = "auto"
	// AttachModeGlobal attaches once with pid -1. Cheapest, catches
	// short-lived processes, but a position-independent executable needs BPF
	// cookie support (kernel >= 5.15).
	AttachModeGlobal AttachMode = "global"
	// AttachModeScan discovers matching processes through /proc and attaches
	// to each one individually. Works everywhere, but a process that starts
	// and exits between two scans is missed.
	AttachModeScan AttachMode = "scan"
)

// Config configures the eBPF side of the tracer. Probes are attached
// afterwards, as PHP binaries and libraries are found.
type Config struct {
	// Object is the compiled php_tracer.bpf.o, normally the copy embedded in
	// the binary. ObjectPath, when set, loads it from a file instead.
	Object     []byte
	ObjectPath string
	// Provider is the USDT provider name, "php" for php-src.
	Provider string
	// PID restricts tracing to a single process, or AttachAllPIDs.
	PID int
	// AttachMode selects global versus per-process attachment of USDT
	// markers.
	AttachMode AttachMode
	// TraceFunctions enables the function__entry/function__return probes.
	TraceFunctions bool
	// MaxDepth is the deepest PHP call depth that still produces a span.
	MaxDepth uint32
	// MinFuncDuration drops function spans shorter than this in the kernel.
	// Cheap, but children of a dropped span lose their parent and are
	// re-parented onto the request root; prefer the userspace filter unless
	// the event rate is a problem.
	MinFuncDuration time.Duration
	// IncludePaths are prefixes matched in the kernel against the file each
	// function is defined in. When set, only matching functions produce a
	// span; the callees of a skipped function are attached to its nearest
	// reported ancestor. Empty traces every file. At most MaxIncludePaths.
	IncludePaths []string

	Logger *slog.Logger
}

func (c *Config) setDefaults() {
	if c.Provider == "" {
		c.Provider = "php"
	}
	if c.PID == 0 {
		c.PID = AttachAllPIDs
	}
	if c.AttachMode == "" {
		c.AttachMode = AttachModeAuto
	}
	if c.MaxDepth == 0 {
		c.MaxDepth = 32
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
}

// Tracer owns the loaded BPF object, its attachments and the ring buffer.
type Tracer struct {
	cfg      Config
	log      *slog.Logger
	module   *bpf.Module
	requests *bpf.BPFMap
	ring     *bpf.RingBuffer
	events   chan []byte

	// pidLinks are the USDT probes attached for one process, when the
	// kernel cannot attach them for every process of a binary at once.
	pidLinks map[int][]*bpf.BPFLink
	// links are attached once for every process: USDT markers and uprobes
	// on PHP binaries and libraries.
	links []*bpf.BPFLink
	// cookies reports whether the kernel takes BPF cookies on uprobes.
	cookies bool
	closed  bool
}

// New loads the BPF object, applies the configuration to its .rodata globals
// and attaches every probe. The ring buffer is not polled until Start.
func New(cfg Config) (*Tracer, error) {
	cfg.setDefaults()

	if err := validateIncludePaths(cfg.IncludePaths); err != nil {
		return nil, err
	}

	if cfg.ObjectPath == "" && len(cfg.Object) == 0 {
		return nil, errors.New("bpftracer: Object or ObjectPath is required")
	}
	switch cfg.AttachMode {
	case AttachModeAuto, AttachModeGlobal, AttachModeScan:
	default:
		return nil, fmt.Errorf("unknown attach mode %q", cfg.AttachMode)
	}

	module, err := openModule(cfg)
	if err != nil {
		return nil, err
	}

	t := &Tracer{
		cfg:      cfg,
		log:      cfg.Logger,
		module:   module,
		events:   make(chan []byte, 8192),
		pidLinks: make(map[int][]*bpf.BPFLink),
	}

	// The module is owned by t from here on, so every failure below goes
	// through t.releaseUnstarted to avoid closing it twice.
	if err := t.load(); err != nil {
		t.releaseUnstarted()
		return nil, err
	}

	return t, nil
}

func openModule(cfg Config) (*bpf.Module, error) {
	if cfg.ObjectPath != "" {
		module, err := bpf.NewModuleFromFile(cfg.ObjectPath)
		if err != nil {
			return nil, fmt.Errorf("open BPF object %s: %w", cfg.ObjectPath, err)
		}
		return module, nil
	}

	module, err := bpf.NewModuleFromBuffer(cfg.Object, "php_tracer.bpf.o")
	if err != nil {
		return nil, fmt.Errorf("open embedded BPF object: %w", err)
	}

	return module, nil
}

func (t *Tracer) load() error {
	if err := t.initGlobals(); err != nil {
		return err
	}

	if err := t.module.BPFLoadObject(); err != nil {
		return fmt.Errorf("load BPF object: %w", err)
	}

	var err error
	if t.requests, err = t.module.GetMap("requests"); err != nil {
		return fmt.Errorf("find requests map: %w", err)
	}

	t.cookies, _ = bpf.BPFHelperIsSupported(bpf.BPFProgTypeKprobe, bpf.BPFFuncGetAttachCookie)

	if t.ring, err = t.module.InitRingBuf("events", t.events); err != nil {
		return fmt.Errorf("init ring buffer: %w", err)
	}

	return nil
}

// initGlobals writes the configuration into .rodata. This must happen before
// the object is loaded so the verifier treats the values as constants.
func (t *Tracer) initGlobals() error {
	pid := uint32(0)
	if t.cfg.PID > 0 {
		pid = uint32(t.cfg.PID)
	}
	traceFunctions := uint8(0)
	if t.cfg.TraceFunctions {
		traceFunctions = 1
	}

	globals := []struct {
		name  string
		value any
	}{
		{"targ_pid", pid},
		{"max_depth", t.cfg.MaxDepth},
		{"min_func_ns", uint64(t.cfg.MinFuncDuration.Nanoseconds())},
		{"trace_functions", traceFunctions},
		{"n_include_paths", uint32(len(t.cfg.IncludePaths))},
		{"include_paths", includeSlots(t.cfg.IncludePaths)},
	}
	for _, g := range globals {
		if err := t.module.InitGlobalVariable(g.name, g.value); err != nil {
			return fmt.Errorf("set BPF global %s: %w", g.name, err)
		}
	}

	return nil
}

// validateIncludePaths rejects paths the BPF side cannot honour. The kernel
// reads at most maxFileLen-1 bytes of a path, so a longer prefix could never
// match.
func validateIncludePaths(paths []string) error {
	if len(paths) > MaxIncludePaths {
		return fmt.Errorf("bpftracer: at most %d include paths are supported, got %d",
			MaxIncludePaths, len(paths))
	}
	for _, p := range paths {
		if p == "" {
			return errors.New("bpftracer: empty include path")
		}
		if len(p) >= maxFileLen {
			return fmt.Errorf("bpftracer: include path %q is longer than %d bytes", p, maxFileLen-1)
		}
	}

	return nil
}

// includeSlots lays paths out as the NUL padded
// char[MaxIncludePaths][maxFileLen] array the BPF program expects.
func includeSlots(paths []string) []byte {
	slots := make([]byte, MaxIncludePaths*maxFileLen)
	for i, p := range paths {
		copy(slots[i*maxFileLen:], p)
	}

	return slots
}

type probe struct {
	prog string
	name string
}

func (t *Tracer) probes() []probe {
	probes := []probe{
		{"usdt_request_startup", probeRequestStartup},
		{"usdt_request_shutdown", probeRequestShutdown},
	}
	if t.cfg.TraceFunctions {
		probes = append(probes,
			probe{"usdt_function_entry", probeFunctionEntry},
			probe{"usdt_function_return", probeFunctionReturn},
		)
	}

	return probes
}

// AttachBinary attaches the request probes, and the function probes when
// enabled, to a PHP binary for every process running it. path is where the
// tracer reaches the file.
//
// A binary with USDT markers may need them attached for each process
// instead, which perPID reports; AttachPID then does it. A binary without
// markers gets uprobes on the functions the markers sit in.
func (t *Tracer) AttachBinary(b *phpbin.Binary, path string) (perPID bool, err error) {
	if !b.USDT {
		return false, t.attachRequestUprobes(b, path)
	}

	switch t.cfg.AttachMode {
	case AttachModeScan:
		return true, nil

	case AttachModeGlobal:
		links, err := t.attachUSDT(t.uprobePID(), path)
		if err != nil {
			return false, err
		}
		t.links = append(t.links, links...)

		return false, nil

	default:
		links, err := t.attachUSDT(t.uprobePID(), path)
		if err == nil {
			t.links = append(t.links, links...)
			return false, nil
		}
		if t.cfg.PID > 0 {
			return false, err
		}
		// Most likely a position-independent PHP binary on a kernel without
		// BPF cookie support, where libbpf cannot resolve marker addresses
		// without knowing a process' load base.
		t.log.Warn("global USDT attach failed, attaching to each process instead",
			"binary", path, "error", err)

		return true, nil
	}
}

// attachRequestUprobes attaches the uprobe fallback for request__startup and
// request__shutdown.
func (t *Tracer) attachRequestUprobes(b *phpbin.Binary, path string) error {
	if b.Request == nil {
		return fmt.Errorf("%s: no USDT markers and no php_request_startup", path)
	}
	m := *b.Request
	m.Path = path
	if !t.cookies && b.HasSAPIGlobals() {
		t.log.Warn("kernel without BPF cookies on uprobes (< 5.15): requests of a PHP without USDT "+
			"markers carry no method, script or SAPI URI", "binary", path)
		m.Probes = append([]elfsym.Probe(nil), m.Probes...)
		for i := range m.Probes {
			m.Probes[i].Cookie = 0
		}
	}

	return t.AttachUprobes("request", &m)
}

// attachUSDT attaches the USDT programs to the markers of path for pid (or
// AttachAllPIDs). On failure nothing stays attached.
func (t *Tracer) attachUSDT(pid int, path string) ([]*bpf.BPFLink, error) {
	var links []*bpf.BPFLink
	for _, p := range t.probes() {
		prog, err := t.module.GetProgram(p.prog)
		if err != nil {
			destroyLinks(t.log, links)
			return nil, fmt.Errorf("find BPF program %s: %w", p.prog, err)
		}

		link, err := prog.AttachUSDT(pid, path, t.cfg.Provider, p.name)
		if err != nil {
			destroyLinks(t.log, links)
			return nil, fmt.Errorf("attach %s:%s in %s for pid %d: %w",
				t.cfg.Provider, p.name, path, pid, err)
		}
		links = append(links, link)
	}

	return links, nil
}

// AttachPID attaches the USDT markers of the binary at path for one process,
// for a binary AttachBinary could not attach globally. For a process in
// another mount namespace path must be /proc/<pid>/root/<path in the
// process>, which libbpf matches against the process' mappings.
func (t *Tracer) AttachPID(pid int, path string) error {
	links, err := t.attachUSDT(pid, path)
	if err != nil {
		return err
	}
	t.pidLinks[pid] = append(t.pidLinks[pid], links...)
	t.log.Debug("attached USDT probes", "pid", pid, "binary", path, "links", len(links))

	return nil
}

// DetachPID removes what AttachPID attached for pid.
func (t *Tracer) DetachPID(pid int) {
	destroyLinks(t.log, t.pidLinks[pid])
	delete(t.pidLinks, pid)
}

// AttachMySQL puts uprobes on mysqlnd. Unlike USDT markers in a PIE, a
// uprobe at a file offset works with pid -1 on every kernel, so there is no
// per-process attach to keep in step with scanning.
func (t *Tracer) AttachMySQL(m *mysqlnd.Offsets) error {
	var n int
	for _, p := range []struct {
		prog   string
		offset uint64
		ret    bool
	}{
		{"uprobe_conn_query", m.ConnQuery, false},
		{"uretprobe_conn_query", m.ConnQuery, true},
		{"uprobe_stmt_prepare", m.StmtPrepare, false},
		{"uprobe_stmt_execute", m.StmtExecute, false},
		{"uretprobe_stmt_execute", m.StmtExecute, true},
		{"uretprobe_read_result_header", m.ReadResultHeader, true},
	} {
		if err := t.attachUprobe(p.prog, m.Path, p.offset, p.ret, 0); err != nil {
			return err
		}
		n++
	}
	t.log.Debug("attached mysqlnd uprobes", "path", m.Path, "links", n)

	return nil
}

// AttachUprobes puts uprobes on the functions of a file found by elfsym, like
// AttachMySQL. name describes the file in logs.
func (t *Tracer) AttachUprobes(name string, m *elfsym.Offsets) error {
	var n int
	for _, p := range m.Probes {
		for _, a := range []struct {
			prog string
			ret  bool
		}{{p.Entry, false}, {p.Return, true}} {
			if a.prog == "" {
				continue
			}
			if err := t.attachUprobe(a.prog, m.Path, p.Offset, a.ret, p.Cookie); err != nil {
				return fmt.Errorf("%s: %w", p.Symbol, err)
			}
			n++
		}
	}
	t.log.Debug("attached uprobes", "what", name, "path", m.Path, "links", n)

	return nil
}

func (t *Tracer) uprobePID() int {
	if t.cfg.PID > 0 {
		return t.cfg.PID
	}

	return AttachAllPIDs
}

// attachUprobe attaches prog to the function at offset in path, for every
// process or the one configured.
func (t *Tracer) attachUprobe(name, path string, offset uint64, ret bool, cookie uint64) error {
	prog, err := t.module.GetProgram(name)
	if err != nil {
		return fmt.Errorf("find BPF program %s: %w", name, err)
	}
	attach := prog.AttachUprobeWithOpts
	if ret {
		attach = prog.AttachURetprobeWithOpts
	}
	link, err := attach(t.uprobePID(), path, offset, cookie)
	if err != nil {
		return fmt.Errorf("attach %s to %s+%#x: %w", name, path, offset, err)
	}
	t.links = append(t.links, link)

	return nil
}

// Events returns the channel of raw ring buffer records. It is closed when the
// tracer shuts down.
func (t *Tracer) Events() <-chan []byte { return t.events }

// Start begins polling the ring buffer.
func (t *Tracer) Start() { t.ring.Poll(100) }

// Close stops polling, detaches every probe and releases the BPF object.
func (t *Tracer) Close() {
	if t.closed {
		return
	}
	t.closed = true

	if t.ring != nil {
		t.ring.Close() // also closes t.events
	}
	t.releaseUnstarted()
}

// releaseUnstarted tears down everything except the ring buffer. It is safe to
// call once, from Close or from the New error path.
func (t *Tracer) releaseUnstarted() {
	for pid := range t.pidLinks {
		t.DetachPID(pid)
	}
	destroyLinks(t.log, t.links)
	t.links = nil
	if t.module != nil {
		t.module.Close()
		t.module = nil
	}
}

func destroyLinks(log *slog.Logger, links []*bpf.BPFLink) {
	for _, link := range links {
		if err := link.Destroy(); err != nil {
			log.Debug("destroy BPF link", "error", err)
		}
	}
}

// SweepStale removes per-request state left behind by processes that died
// without firing request__shutdown (SIGKILL, OOM). Returns the number of
// entries deleted.
//
// nowNS must be a CLOCK_MONOTONIC reading, matching bpf_ktime_get_ns().
func (t *Tracer) SweepStale(nowNS uint64, maxAge time.Duration) int {
	if t.requests == nil {
		return 0
	}

	// start_ns is the first field of struct php_req_state.
	const offStartNS = 0

	cutoff := uint64(maxAge.Nanoseconds())
	var stale []uint64

	iter := t.requests.Iterator()
	for iter.Next() {
		raw := iter.Key()
		if len(raw) < 8 {
			continue
		}
		key := *(*uint64)(unsafe.Pointer(&raw[0]))

		value, err := t.requests.GetValue(unsafe.Pointer(&key))
		if err != nil || len(value) < offStartNS+8 {
			continue
		}
		startNS := *(*uint64)(unsafe.Pointer(&value[offStartNS]))
		if nowNS > startNS && nowNS-startNS > cutoff {
			stale = append(stale, key)
		}
	}
	if err := iter.Err(); err != nil {
		t.log.Warn("iterate requests map", "error", err)
	}

	for i := range stale {
		if err := t.requests.DeleteKey(unsafe.Pointer(&stale[i])); err != nil {
			t.log.Warn("delete stale request state", "error", err)
		}
	}

	return len(stale)
}
