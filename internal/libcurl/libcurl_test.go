package libcurl

import (
	"testing"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym/progtest"
)

func TestFunctionsNameBPFPrograms(t *testing.T) {
	progtest.CheckPrograms(t, Functions)
}

// Runs against the libcurl of the machine, when there is one.
func TestResolveInstalled(t *testing.T) {
	path, err := Find()
	if err != nil {
		t.Skip(err)
	}

	o, err := Resolve(path)
	if err != nil {
		t.Fatalf("Resolve(%s): %v", path, err)
	}
	if len(o.Probes) != len(Functions) {
		t.Errorf("got %d probes, want %d", len(o.Probes), len(Functions))
	}
	for _, p := range o.Probes {
		if p.Offset == 0 {
			t.Errorf("%s: zero offset", p.Symbol)
		}
	}
}
