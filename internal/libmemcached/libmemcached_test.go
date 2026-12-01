package libmemcached

import (
	"testing"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym/progtest"
)

func TestFunctionsNameBPFPrograms(t *testing.T) {
	progtest.CheckPrograms(t, Functions)
}

// Runs against the libmemcached of the machine, when there is one.
func TestResolveInstalled(t *testing.T) {
	path, err := Find()
	if err != nil {
		t.Skip(err)
	}

	o, err := Resolve(path)
	if err != nil {
		t.Fatalf("Resolve(%s): %v", path, err)
	}
	seen := map[string]bool{}
	for _, p := range o.Probes {
		if p.Offset == 0 {
			t.Errorf("%s: zero offset", p.Symbol)
		}
		seen[p.Symbol] = true
	}
	for _, fn := range Functions {
		if fn.Required && !seen[fn.Symbol] {
			t.Errorf("%s missing", fn.Symbol)
		}
	}
}
