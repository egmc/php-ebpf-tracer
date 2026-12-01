// Package progtest checks, in tests, that the BPF programs a function list
// names exist in bpf/php_tracer.bpf.c, since a missing one only fails when
// the tracer attaches.
package progtest

import (
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"testing"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym"
)

// programs returns the uprobe programs defined in the BPF source: the ones
// written out and the ones the MC_*_PROBE(name, cmd) macros generate.
func programs(t *testing.T) map[string]bool {
	t.Helper()

	_, self, _, _ := runtime.Caller(0)
	src, err := os.ReadFile(filepath.Join(filepath.Dir(self), "../../../bpf/php_tracer.bpf.c"))
	if err != nil {
		t.Fatal(err)
	}

	progs := map[string]bool{}
	for _, m := range regexp.MustCompile(`BPF_U(?:RET)?PROBE\((u(?:ret)?probe_\w+)`).FindAllSubmatch(src, -1) {
		progs[string(m[1])] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^MC_(KEY|STORE)(_BY_KEY)?_PROBE\((\w+),`).FindAllSubmatch(src, -1) {
		name := "uprobe_mc_" + string(m[3])
		if len(m[2]) > 0 {
			name += "_by_key"
		}
		progs[name] = true
	}

	return progs
}

// CheckPrograms fails t for every program in fns the BPF source lacks.
func CheckPrograms(t *testing.T, fns []elfsym.Function) {
	t.Helper()

	progs := programs(t)
	for _, fn := range fns {
		for _, p := range []string{fn.Entry, fn.Return} {
			if p != "" && !progs[p] {
				t.Errorf("%s: no BPF program %s", fn.Symbol, p)
			}
		}
	}
}
