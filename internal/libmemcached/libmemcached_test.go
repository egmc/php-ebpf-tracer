package libmemcached

import (
	"debug/elf"
	"os"
	"regexp"
	"testing"
)

// Every program the table names must exist in the BPF source, or attaching
// fails at startup.
func TestFunctionsNameBPFPrograms(t *testing.T) {
	src, err := os.ReadFile("../../bpf/php_tracer.bpf.c")
	if err != nil {
		t.Fatal(err)
	}

	progs := map[string]bool{}
	// Programs written out, and the ones MC_*_PROBE(name, cmd) generate.
	for _, m := range regexp.MustCompile(`BPF_U(?:RET)?PROBE\((u(?:ret)?probe_mc_\w+)`).FindAllSubmatch(src, -1) {
		progs[string(m[1])] = true
	}
	for _, m := range regexp.MustCompile(`(?m)^MC_(KEY|STORE)(_BY_KEY)?_PROBE\((\w+),`).FindAllSubmatch(src, -1) {
		name := "uprobe_mc_" + string(m[3])
		if len(m[2]) > 0 {
			name += "_by_key"
		}
		progs[name] = true
	}

	for _, fn := range functions {
		for _, p := range []string{fn.entry, fn.ret} {
			if p != "" && !progs[p] {
				t.Errorf("%s: no BPF program %s", fn.symbol, p)
			}
		}
	}
}

func TestFileOffsetTranslatesShiftedSegment(t *testing.T) {
	f := &elf.File{Progs: []*elf.Prog{
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R, Vaddr: 0, Off: 0, Filesz: 0x9000}},
		{ProgHeader: elf.ProgHeader{Type: elf.PT_LOAD, Flags: elf.PF_R | elf.PF_X,
			Vaddr: 0xa000, Off: 0x9000, Filesz: 0x20000}},
	}}

	off, err := fileOffset(f, 0x193c0)
	if err != nil {
		t.Fatalf("fileOffset: %v", err)
	}
	if off != 0x183c0 {
		t.Errorf("offset = %#x, want 0x183c0", off)
	}
	if _, err := fileOffset(f, 0x100); err == nil {
		t.Error("an address in a non-executable segment was accepted")
	}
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
	for _, fn := range functions {
		if fn.required && !seen[fn.symbol] {
			t.Errorf("%s missing", fn.symbol)
		}
	}
}

func TestResolveRejectsOtherFiles(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if _, err := Resolve(exe); err == nil {
		t.Error("a file without libmemcached was accepted")
	}
}
