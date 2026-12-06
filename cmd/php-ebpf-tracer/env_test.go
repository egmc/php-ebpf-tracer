package main

import (
	"flag"
	"testing"
	"time"
)

func TestApplyEnv(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var (
		curl     bool
		endpoint string
		interval time.Duration
		binaries stringList
		exe      commaList
		level    string
	)
	fs.BoolVar(&curl, "trace-curl", false, "")
	fs.StringVar(&endpoint, "otlp-endpoint", "", "")
	fs.DurationVar(&interval, "scan-interval", time.Second, "")
	fs.Var(&binaries, "binary", "")
	fs.Var(&exe, "discover-exe", "")
	fs.StringVar(&level, "log-level", "info", "")
	if err := fs.Parse([]string{"-log-level", "debug"}); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"PHP_TRACER_TRACE_CURL":    "true",
		"PHP_TRACER_OTLP_ENDPOINT": "collector:4317",
		"PHP_TRACER_SCAN_INTERVAL": "10s",
		"PHP_TRACER_BINARY":        "/usr/sbin/php-fpm8.1,/usr/bin/php8.1",
		"PHP_TRACER_DISCOVER_EXE":  "php-fpm*, php",
		"PHP_TRACER_LOG_LEVEL":     "warn",
	}
	lookup := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	if err := applyEnv(fs, lookup); err != nil {
		t.Fatal(err)
	}

	if !curl || endpoint != "collector:4317" || interval != 10*time.Second {
		t.Errorf("curl=%v endpoint=%q interval=%v", curl, endpoint, interval)
	}
	if len(binaries) != 2 || binaries[1] != "/usr/bin/php8.1" {
		t.Errorf("binaries = %v", binaries)
	}
	if exe.String() != "php-fpm*,php" {
		t.Errorf("discover-exe = %q", exe.String())
	}
	if level != "debug" {
		t.Errorf("the command line lost to the environment: log-level = %q", level)
	}

	env = map[string]string{"PHP_TRACER_TRACE_CURL": "maybe"}
	fs2 := flag.NewFlagSet("test", flag.ContinueOnError)
	fs2.BoolVar(&curl, "trace-curl", false, "")
	if err := applyEnv(fs2, lookup); err == nil {
		t.Error("an invalid value was accepted")
	}
}

func TestIncludePathList(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	var paths commaList
	fs.Var(&paths, "include-path", "")
	args := []string{"-include-path", "/var/www/app/app, /var/www/app/routes/", "-include-path", "/srv/lib"}
	if err := fs.Parse(args); err != nil {
		t.Fatal(err)
	}

	prefixes := dirPrefixes(paths.stringList)
	got := prefixes.String()
	if want := "/var/www/app/app/,/var/www/app/routes/,/srv/lib/"; got != want {
		t.Errorf("include paths = %q, want %q", got, want)
	}
}
