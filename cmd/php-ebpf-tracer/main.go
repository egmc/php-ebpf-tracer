// Command php-ebpf-tracer auto-instruments PHP through its USDT (DTrace)
// markers using eBPF, and exports the result as OpenTelemetry traces over
// OTLP. A PHP built without --enable-dtrace gets request spans through
// uprobes instead, without function spans.
//
// Requires a Linux kernel with BPF ring buffer support (>= 5.8) and
// CAP_BPF/CAP_PERFMON (in practice: root or --privileged). Every flag can
// also be set through the environment as PHP_TRACER_<FLAG>, e.g.
// PHP_TRACER_TRACE_CURL=true for -trace-curl.
package main

import (
	"context"
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/egmc/php-ebpf-tracer/internal/bpfobj"
	"github.com/egmc/php-ebpf-tracer/internal/bpftracer"
	"github.com/egmc/php-ebpf-tracer/internal/event"
	"github.com/egmc/php-ebpf-tracer/internal/monoclock"
	"github.com/egmc/php-ebpf-tracer/internal/otelexport"
	"github.com/egmc/php-ebpf-tracer/internal/pipeline"
	"github.com/egmc/php-ebpf-tracer/internal/procattr"
	"github.com/egmc/php-ebpf-tracer/internal/procfs"
	"github.com/egmc/php-ebpf-tracer/internal/targets"
)

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }

func (s *stringList) Set(v string) error {
	*s = append(*s, v)

	return nil
}

// commaList is a stringList whose values may also be comma-separated.
type commaList struct{ stringList }

func (s *commaList) Set(v string) error {
	for _, item := range strings.Split(v, ",") {
		if item = strings.TrimSpace(item); item != "" {
			s.stringList = append(s.stringList, item)
		}
	}

	return nil
}

// envPrefix names the environment variable every flag can be set through:
// PHP_TRACER_ followed by the flag's name in upper case, dashes turned into
// underscores.
const envPrefix = "PHP_TRACER_"

func envName(flagName string) string {
	return envPrefix + strings.ToUpper(strings.ReplaceAll(flagName, "-", "_"))
}

// applyEnv sets every flag not given on the command line from its
// environment variable, when that is set. A repeatable flag takes a
// comma-separated list.
func applyEnv(fs *flag.FlagSet, lookup func(string) (string, bool)) error {
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })

	var err error
	fs.VisitAll(func(f *flag.Flag) {
		if err != nil || given[f.Name] || f.Name == "version" {
			return
		}
		v, ok := lookup(envName(f.Name))
		if !ok || v == "" {
			return
		}
		if l, isList := f.Value.(*stringList); isList {
			c := commaList{*l}
			if e := c.Set(v); e != nil {
				err = e
			}
			*l = c.stringList
			return
		}
		if e := f.Value.Set(v); e != nil {
			err = fmt.Errorf("%s=%q: %w", envName(f.Name), v, e)
		}
	})

	return err
}

// dirPrefixes turns the -include-path values into directory prefixes: a
// trailing slash is added so /var/www/app does not also match /var/www/app2.
// Empty values are dropped.
func dirPrefixes(s stringList) stringList {
	out := stringList{}
	for _, v := range s {
		if v == "" {
			continue
		}
		if !strings.HasSuffix(v, "/") {
			v += "/"
		}
		out = append(out, v)
	}

	return out
}

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

type options struct {
	bpfObject   string
	showVersion bool
	binaries    stringList
	discoverExe commaList
	provider    string
	pid         int

	attachMode   string
	scanInterval time.Duration

	traceFunctions bool
	maxDepth       uint
	bpfMinFunc     time.Duration
	includePaths   commaList

	traceMySQL bool
	mysqlnd    string
	rawQueries bool

	traceMemcached bool
	libmemcached   string

	traceCurl bool
	libcurl   string
	rawURLs   bool

	requestURI      bool
	rawRequestQuery bool

	minDuration   time.Duration
	minSpan       time.Duration
	maxSpans      int
	queueSize     int
	maxRequestAge time.Duration
	sweepInterval time.Duration
	statsInterval time.Duration
	shutdownGrace time.Duration

	otlpProtocol string
	otlpEndpoint string
	otlpInsecure bool
	otlpHeaders  stringList
	otlpUser     string
	otlpPassword string

	serviceName      string
	serviceNamespace string
	serviceVersion   string
	resourceAttrs    stringList
	containerAttrs   bool

	logLevel string
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "php-ebpf-tracer: %v\n", err)
		os.Exit(1)
	}
}

func parseFlags() (*options, error) {
	o := &options{}

	flag.StringVar(&o.bpfObject, "bpf-object", "",
		"load the BPF program from this php_tracer.bpf.o instead of the copy built into the binary")
	flag.BoolVar(&o.showVersion, "version", false, "print the version and exit")
	flag.Var(&o.binaries, "binary",
		"PHP executable (php, php-fpm) or libphp.so to trace, attached at startup; repeatable "+
			"(default /usr/local/bin/php unless -discover-exe is given)")
	flag.Var(&o.discoverExe, "discover-exe",
		"also trace the processes whose executable's name matches this pattern, e.g. 'php-fpm*', "+
			"in containers too; comma-separated or repeatable")
	flag.StringVar(&o.provider, "provider", "php", "USDT provider name")
	flag.IntVar(&o.pid, "pid", -1, "restrict tracing to this pid, as the host sees it (-1 = all processes)")
	flag.StringVar(&o.attachMode, "attach-mode", "auto",
		"how to bind USDT markers: auto, global (once per binary, kernel >= 5.15 for PIE) or scan (once per process)")
	flag.DurationVar(&o.scanInterval, "scan-interval", 3*time.Second,
		"how often to look for new PHP processes, binaries and libraries")

	flag.BoolVar(&o.traceFunctions, "trace-functions", true,
		"attach function__entry/function__return; disable for request-level spans only")
	flag.UintVar(&o.maxDepth, "max-depth", 32,
		fmt.Sprintf("deepest PHP call depth that still produces a span, counting calls outside -include-path too "+
			"(default %d when -include-path is set)", bpftracer.MaxStackDepth))
	flag.DurationVar(&o.bpfMinFunc, "bpf-min-func", 0,
		"drop function spans shorter than this in the kernel (cheap, but children of a dropped span are re-parented onto the root)")

	flag.Var(&o.includePaths, "include-path",
		"only produce spans for functions defined in files under this directory, e.g. /var/www/app/src; "+
			"matched in the kernel, comma-separated or repeated (default: every file)")

	flag.BoolVar(&o.traceMySQL, "trace-mysql", false,
		"report MySQL queries made through mysqlnd (mysqli, PDO) as spans, using uprobes on mysqlnd")
	flag.StringVar(&o.mysqlnd, "mysqlnd", "",
		"mysqlnd.so, or the PHP binary when mysqlnd is built in (default: found automatically)")
	flag.BoolVar(&o.rawQueries, "mysql-raw-query", false,
		"export SQL as issued; by default string and numeric literals are replaced with ?")

	flag.BoolVar(&o.traceMemcached, "trace-memcached", false,
		"report the commands of the PHP memcached extension as spans, with their key and payload length, "+
			"using uprobes on libmemcached")
	flag.StringVar(&o.libmemcached, "libmemcached", "",
		"libmemcached.so the PHP memcached extension is linked against (default: found automatically)")

	flag.BoolVar(&o.traceCurl, "trace-curl", false,
		"report HTTP requests of the PHP curl extension (curl_exec, curl_multi_exec, Guzzle...) as spans, "+
			"with their method, URL and status, using uprobes on libcurl")
	flag.StringVar(&o.libcurl, "libcurl", "",
		"libcurl.so the PHP curl extension is linked against (default: found automatically)")
	flag.BoolVar(&o.rawURLs, "curl-raw-url", false,
		"export URLs with their query values; by default they are replaced with REDACTED")

	flag.BoolVar(&o.requestURI, "request-uri", true,
		"name the request span after the path the client asked for (REQUEST_URI), using a uprobe on "+
			"php_register_variable_ex; otherwise it is the SAPI's URI, the script name under php-fpm")
	flag.BoolVar(&o.rawRequestQuery, "request-raw-query", false,
		"export the query string of the request with its values; by default they are replaced with REDACTED")

	flag.DurationVar(&o.minDuration, "min-duration", 100*time.Millisecond,
		"export a trace only when request__shutdown minus request__startup is at least this long (0 = export everything)")
	flag.DurationVar(&o.minSpan, "min-span", 0,
		"drop function spans shorter than this before exporting, re-parenting their children")
	flag.IntVar(&o.maxSpans, "max-spans", 5000, "maximum spans buffered per request")
	flag.IntVar(&o.queueSize, "export-queue-size", 0,
		"spans the OTLP exporter may hold before dropping new ones (0 = 4 x -max-spans, at least 2048)")
	flag.DurationVar(&o.maxRequestAge, "max-request-age", time.Minute,
		"discard buffered requests whose request__shutdown never arrived")
	flag.DurationVar(&o.sweepInterval, "sweep-interval", 15*time.Second, "stale-state sweep interval")
	flag.DurationVar(&o.statsInterval, "stats-interval", 30*time.Second, "counter logging interval (0 = off)")
	flag.DurationVar(&o.shutdownGrace, "shutdown-grace", 10*time.Second, "time allowed to flush spans on exit")

	flag.StringVar(&o.otlpProtocol, "otlp-protocol", "grpc",
		"OTLP transport: grpc, http or stdout")
	flag.StringVar(&o.otlpEndpoint, "otlp-endpoint", "",
		"OTLP endpoint as host:port or a full URL such as https://host/otlp (empty = use the OTEL_EXPORTER_OTLP_* environment variables)")
	flag.BoolVar(&o.otlpInsecure, "otlp-insecure", true,
		"disable TLS towards a host:port OTLP endpoint (a URL endpoint takes TLS from its scheme)")
	flag.Var(&o.otlpHeaders, "otlp-header", "extra OTLP header as key=value; repeatable")
	flag.StringVar(&o.otlpUser, "otlp-basic-auth-user", "",
		"HTTP basic auth user for the OTLP endpoint; the password is read from PHP_TRACER_OTLP_BASIC_AUTH_PASSWORD")

	flag.StringVar(&o.serviceName, "service-name", envOr("OTEL_SERVICE_NAME", "php"), "service.name")
	flag.StringVar(&o.serviceNamespace, "service-namespace", "", "service.namespace")
	flag.StringVar(&o.serviceVersion, "service-version", "", "service.version")
	flag.Var(&o.resourceAttrs, "resource-attribute", "extra resource attribute as key=value; repeatable")
	flag.BoolVar(&o.containerAttrs, "container-attributes", true,
		"add container.id and k8s.pod.uid to the resource of requests served in a container, read from its cgroup")

	flag.StringVar(&o.logLevel, "log-level", "info", "debug, info, warn or error")

	flag.Parse()
	if err := applyEnv(flag.CommandLine, os.LookupEnv); err != nil {
		return nil, err
	}

	// Only from the environment, so the secret does not show up in ps.
	o.otlpPassword = os.Getenv("PHP_TRACER_OTLP_BASIC_AUTH_PASSWORD")

	if o.queueSize <= 0 {
		// A request's spans are queued all at once, so leave room for a few
		// maximal requests to be in flight while the previous batch is sent.
		o.queueSize = max(4*o.maxSpans, 2048)
	}

	o.includePaths.stringList = dirPrefixes(o.includePaths.stringList)
	if len(o.includePaths.stringList) > 0 && !flagSet("max-depth") {
		// Frameworks call into the application from deep inside their own
		// code, so the default of 32 cuts off the very calls asked for.
		// Skipped frames produce no spans, so tracking up to the limit of
		// the kernel's shadow stack costs little.
		o.maxDepth = bpftracer.MaxStackDepth
	}

	if len(o.binaries) == 0 && len(o.discoverExe.stringList) == 0 {
		o.binaries = stringList{"/usr/local/bin/php"}
	}

	return o, nil
}

// flagSet reports whether the named flag was given on the command line.
func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == name {
			set = true
		}
	})

	return set
}

func run() error {
	o, err := parseFlags()
	if err != nil {
		return err
	}
	if o.showVersion {
		fmt.Println("php-ebpf-tracer", version)
		return nil
	}

	log, err := newLogger(o.logLevel)
	if err != nil {
		return err
	}

	clock, err := monoclock.New()
	if err != nil {
		return fmt.Errorf("sample monotonic clock: %w", err)
	}

	headers, err := parseKeyValues(o.otlpHeaders)
	if err != nil {
		return fmt.Errorf("parse -otlp-header: %w", err)
	}
	if o.otlpUser != "" || o.otlpPassword != "" {
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Authorization"] = "Basic " +
			base64.StdEncoding.EncodeToString([]byte(o.otlpUser+":"+o.otlpPassword))
	}
	plaintext := strings.HasPrefix(o.otlpEndpoint, "http://") ||
		(o.otlpEndpoint != "" && !strings.Contains(o.otlpEndpoint, "://") && o.otlpInsecure)
	if len(headers) > 0 && plaintext {
		log.Warn("sending OTLP headers without TLS; pass -otlp-insecure=false or an https:// endpoint for remote backends")
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	proc := procfs.Proc{Root: "/proc"}
	var processAttrs func(uint32) []attribute.KeyValue
	if o.containerAttrs {
		processAttrs = procattr.New(proc).Attributes
	}

	exporter, err := otelexport.New(ctx, otelexport.Config{
		Protocol:           otelexport.Protocol(o.otlpProtocol),
		Endpoint:           o.otlpEndpoint,
		Insecure:           o.otlpInsecure,
		Headers:            headers,
		ServiceName:        o.serviceName,
		ServiceNamespace:   o.serviceNamespace,
		ServiceVersion:     o.serviceVersion,
		ResourceAttributes: o.resourceAttrs,
		ProcessAttributes:  processAttrs,
		QueueSize:          o.queueSize,
		RawQueries:         o.rawQueries,
		RawURLs:            o.rawURLs,
		RawRequestQuery:    o.rawRequestQuery,
		Clock:              clock,
		Logger:             log,
	})
	if err != nil {
		return fmt.Errorf("set up OTLP exporter: %w", err)
	}
	defer func() {
		flushCtx, cancel := context.WithTimeout(context.Background(), o.shutdownGrace)
		defer cancel()
		if err := exporter.Shutdown(flushCtx); err != nil {
			log.Error("flush spans on shutdown", "error", err)
		}
	}()

	tracer, err := bpftracer.New(bpftracer.Config{
		Object:          bpfobj.Object,
		ObjectPath:      o.bpfObject,
		Provider:        o.provider,
		PID:             o.pid,
		AttachMode:      bpftracer.AttachMode(o.attachMode),
		TraceFunctions:  o.traceFunctions,
		MaxDepth:        uint32(o.maxDepth),
		MinFuncDuration: o.bpfMinFunc,
		IncludePaths:    o.includePaths.stringList,
		Logger:          log,
	})
	if err != nil {
		return err
	}
	defer tracer.Close()

	procs, err := targets.New(targets.Config{
		Proc:             proc,
		Binaries:         o.binaries,
		ExePatterns:      o.discoverExe.stringList,
		PID:              o.pid,
		RequestURI:       o.requestURI,
		MySQL:            o.traceMySQL,
		MySQLPath:        o.mysqlnd,
		Memcached:        o.traceMemcached,
		LibmemcachedPath: o.libmemcached,
		Curl:             o.traceCurl,
		LibcurlPath:      o.libcurl,
		Logger:           log,
	}, tracer)
	if err != nil {
		return err
	}
	if _, err := procs.Scan(); err != nil {
		return fmt.Errorf("look for PHP processes: %w", err)
	}

	agg := pipeline.New(pipeline.Config{
		MinDuration:        o.minDuration,
		MinSpanDuration:    o.minSpan,
		MaxSpansPerRequest: o.maxSpans,
		MaxRequestAge:      o.maxRequestAge,
		Logger:             log,
	}, exporter)

	tracer.Start()

	log.Info("tracing PHP",
		"binaries", o.binaries.String(),
		"discover_exe", o.discoverExe.String(),
		"provider", o.provider,
		"pid", o.pid,
		"processes", procs.Processes(),
		"attached", fmt.Sprint(procs.Attached()),
		"functions", o.traceFunctions,
		"include_paths", o.includePaths.String(),
		"mysql", o.traceMySQL,
		"memcached", o.traceMemcached,
		"curl", o.traceCurl,
		"request_uri", o.requestURI,
		"container_attributes", o.containerAttrs,
		"max_depth", o.maxDepth,
		"min_duration", o.minDuration,
		"otlp", o.otlpProtocol,
		"endpoint", o.otlpEndpoint,
		"service", o.serviceName)

	return loop(ctx, o, log, tracer, procs, agg)
}

func loop(ctx context.Context, o *options, log *slog.Logger, tracer *bpftracer.Tracer,
	procs *targets.Manager, agg *pipeline.Aggregator) error {
	sweep := time.NewTicker(o.sweepInterval)
	defer sweep.Stop()

	// New processes may run binaries and libraries not seen yet, or need
	// their USDT markers attached one by one.
	scanInterval := o.scanInterval
	if scanInterval <= 0 {
		scanInterval = time.Hour
	}
	scan := time.NewTicker(scanInterval)
	defer scan.Stop()

	statsInterval := o.statsInterval
	if statsInterval <= 0 {
		statsInterval = time.Hour
	}
	stats := time.NewTicker(statsInterval)
	defer stats.Stop()

	var (
		ev      event.Event
		decoded uint64
		bad     uint64
	)

	events := tracer.Events()
	for {
		select {
		case <-ctx.Done():
			log.Info("shutting down", "stats", fmt.Sprintf("%+v", agg.Stats()))
			return nil

		case raw, ok := <-events:
			if !ok {
				return errors.New("ring buffer closed unexpectedly")
			}
			if err := ev.Decode(raw); err != nil {
				bad++
				if bad <= 10 {
					log.Warn("decode ring buffer record", "error", err, "bytes", len(raw))
				}
				continue
			}
			decoded++
			agg.Handle(&ev, time.Now())

		case <-scan.C:
			c, err := procs.Scan()
			if err != nil {
				log.Warn("scan for PHP processes", "error", err)
			}
			if c.Attached > 0 || c.Detached > 0 {
				log.Debug("PHP processes changed",
					"new", c.Attached, "gone", c.Detached, "total", procs.Processes())
			}

		case now := <-sweep.C:
			if n := agg.Sweep(now); n > 0 {
				log.Debug("swept stale buffered requests", "count", n)
			}
			if n := tracer.SweepStale(monoclock.NowNS(), o.maxRequestAge); n > 0 {
				log.Debug("swept stale kernel request state", "count", n)
			}

		case <-stats.C:
			if o.statsInterval > 0 {
				s := agg.Stats()
				log.Info("stats",
					"events", decoded,
					"malformed", bad,
					"req_started", s.RequestsStarted,
					"req_completed", s.RequestsCompleted,
					"req_exported", s.RequestsExported,
					"req_below_min", s.RequestsBelowMin,
					"req_expired", s.RequestsExpired,
					"spans_buffered", s.SpansBuffered,
					"spans_dropped_short", s.SpansDroppedShort,
					"spans_dropped_cap", s.SpansDroppedCap,
					"spans_orphaned", s.SpansOrphaned,
					"queries", s.Queries,
					"memcached_commands", s.MemcachedCommands,
					"http_requests", s.HTTPRequests,
					"in_flight", s.InFlight,
					"processes", procs.Processes())
			}
		}
	}
}

func newLogger(level string) (*slog.Logger, error) {
	var lvl slog.Level
	if err := lvl.UnmarshalText([]byte(level)); err != nil {
		return nil, fmt.Errorf("invalid -log-level %q", level)
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: lvl}))
	slog.SetDefault(log)

	return log, nil
}

func parseKeyValues(items []string) (map[string]string, error) {
	if len(items) == 0 {
		return nil, nil
	}
	out := make(map[string]string, len(items))
	for _, item := range items {
		k, v, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("%q is not key=value", item)
		}
		out[k] = v
	}

	return out, nil
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}

	return fallback
}
