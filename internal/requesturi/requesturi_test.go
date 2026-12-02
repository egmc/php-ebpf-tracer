package requesturi

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym"
	"github.com/egmc/php-ebpf-tracer/internal/elfsym/progtest"
)

func TestFunctionsNameBPFPrograms(t *testing.T) {
	progtest.CheckPrograms(t, Functions)
}

// Runs against the PHP binaries of the machine, when there are any.
func TestResolveInstalled(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"/usr/sbin/php-fpm*", "/usr/local/sbin/php-fpm", "/usr/bin/php*", "/usr/local/bin/php"} {
		m, _ := filepath.Glob(pattern)
		paths = append(paths, m...)
	}
	n := 0
	for _, path := range paths {
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		o, err := Resolve(path)
		if errors.Is(err, elfsym.ErrNoSymbols) {
			continue // php-config, phpize and other scripts
		}
		if err != nil {
			t.Errorf("Resolve(%s): %v", path, err)
			continue
		}
		if len(o.Probes) != 1 || o.Probes[0].Offset == 0 {
			t.Errorf("%s: probes %+v", path, o.Probes)
		}
		n++
	}
	if n == 0 {
		t.Skip("no PHP binary found")
	}
}
