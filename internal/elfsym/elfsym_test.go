package elfsym

import (
	"debug/elf"
	"os"
	"path/filepath"
	"testing"
)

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
	if _, err := fileOffset(f, 0x100000); err == nil {
		t.Error("an address outside every segment was accepted")
	}
}

func TestResolveRejectsOtherFiles(t *testing.T) {
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if _, err := Resolve(exe, []Function{{Symbol: "memcached_get", Required: true}}); err == nil {
		t.Error("a file without the functions was accepted")
	}
}

func TestFindDeduplicatesSymlinks(t *testing.T) {
	dir := t.TempDir()
	lib := filepath.Join(dir, "libx.so.4.7.0")
	if err := os.WriteFile(lib, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(lib, filepath.Join(dir, "libx.so.4")); err != nil {
		t.Fatal(err)
	}

	got, err := Find("libx.so", []string{filepath.Join(dir, "libx.so.*")})
	if err != nil {
		t.Fatalf("Find: %v", err)
	}
	if want, _ := filepath.EvalSymlinks(lib); got != want {
		t.Errorf("Find = %s, want %s", got, want)
	}

	if err := os.WriteFile(filepath.Join(dir, "libx.so.5"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Find("libx.so", []string{filepath.Join(dir, "libx.so.*")}); err == nil {
		t.Error("two libraries were not reported")
	}
	if _, err := Find("liby.so", []string{filepath.Join(dir, "liby.so.*")}); err == nil {
		t.Error("a missing library was not reported")
	}
}
