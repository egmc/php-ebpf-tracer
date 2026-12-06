package phpbin

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym/progtest"
)

func TestFunctionsNameBPFPrograms(t *testing.T) {
	progtest.CheckPrograms(t, RequestFunctions)
}

// note builds one ELF note as it appears in .note.stapsdt.
func note(owner string, typ uint32, desc []byte) []byte {
	pad := func(b []byte) []byte {
		for len(b)%4 != 0 {
			b = append(b, 0)
		}
		return b
	}
	name := append([]byte(owner), 0)
	out := binary.LittleEndian.AppendUint32(nil, uint32(len(name)))
	out = binary.LittleEndian.AppendUint32(out, uint32(len(desc)))
	out = binary.LittleEndian.AppendUint32(out, typ)
	out = append(out, pad(name)...)

	return append(out, pad(desc)...)
}

func sdt(provider, name, args string) []byte {
	desc := make([]byte, 24)
	desc = append(desc, provider...)
	desc = append(desc, 0)
	desc = append(desc, name...)
	desc = append(desc, 0)
	desc = append(desc, args...)

	return append(desc, 0)
}

func TestNotesHaveMarker(t *testing.T) {
	notes := append(note("stapsdt", 3, sdt("php", "function__entry", "8@%rdi")),
		note("stapsdt", 3, sdt("php", "request__startup", "8@%rdi 8@%rsi 8@%rdx"))...)

	if !notesHaveMarker(notes, "php", "request__startup") {
		t.Error("request__startup not found")
	}
	if notesHaveMarker(notes, "php", "request__shutdown") {
		t.Error("a marker that is not there was found")
	}
	if notesHaveMarker(notes, "libc", "request__startup") {
		t.Error("the provider was not checked")
	}

	other := note("GNU", 3, sdt("php", "request__startup", ""))
	if notesHaveMarker(other, "php", "request__startup") {
		t.Error("a note of another owner was read")
	}
	if notesHaveMarker(notes[:len(notes)-5], "php", "request__startup") {
		t.Error("a truncated note was read")
	}
}

func TestInspectRejectsOtherFiles(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("the test binary is not ELF")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Skip(err)
	}
	if _, err := Inspect(exe); !errors.Is(err, ErrNotPHP) {
		t.Errorf("Inspect(test binary) = %v, want ErrNotPHP", err)
	}
}

// Runs against the PHP binaries of the machine, when there are any.
func TestInspectInstalled(t *testing.T) {
	var paths []string
	for _, pattern := range []string{"/usr/sbin/php-fpm*", "/usr/local/sbin/php-fpm", "/usr/bin/php[0-9]*", "/usr/local/bin/php"} {
		m, _ := filepath.Glob(pattern)
		paths = append(paths, m...)
	}
	n := 0
	for _, path := range paths {
		if fi, err := os.Stat(path); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		b, err := Inspect(path)
		if errors.Is(err, ErrNotPHP) {
			continue
		}
		if err != nil {
			t.Errorf("Inspect(%s): %v", path, err)
			continue
		}
		if b.Request == nil || len(b.Request.Probes) != 2 {
			t.Errorf("%s: request probes %+v", path, b.Request)
			continue
		}
		if !b.HasSAPIGlobals() {
			t.Errorf("%s: sapi_globals not found", path)
		}
		t.Logf("%s: usdt=%v probes=%+v", path, b.USDT, b.Request.Probes)
		n++
	}
	if n == 0 {
		t.Skip("no PHP binary found")
	}
}
