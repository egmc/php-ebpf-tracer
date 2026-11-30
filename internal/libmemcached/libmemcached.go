// Package libmemcached finds the libmemcached functions the memcached probes
// attach to.
//
// The PHP memcached extension (pecl memcached) does its work through
// libmemcached, whose API is exported from libmemcached.so, so its functions
// are found by symbol name even when the library is stripped.
//
// The package is free of cgo so it can be tested anywhere.
package libmemcached

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Probe is one function to attach to.
type Probe struct {
	// Symbol is the libmemcached function.
	Symbol string
	// Offset is its file offset within Offsets.Path, which is what a uprobe
	// attaches to.
	Offset uint64
	// Entry and Return name the BPF programs attached to its entry and
	// return; either may be empty.
	Entry  string
	Return string
}

// Offsets are the functions found in Path.
type Offsets struct {
	Path   string
	Probes []Probe
}

// retCommand is the return probe shared by every command.
const retCommand = "uretprobe_mc_return"

type function struct {
	symbol string
	entry  string
	ret    string
	// required functions must be present; the others are attached when the
	// library has them.
	required bool
}

// functions lists what the extension calls, see bpf/php_tracer.bpf.c.
var functions = func() []function {
	fns := []function{
		{"memcached_get", "uprobe_mc_get", "uretprobe_mc_get", true},
		{"memcached_get_by_key", "uprobe_mc_get_by_key", "uretprobe_mc_get", true},
		{"memcached_mget", "uprobe_mc_mget", retCommand, true},
		{"memcached_mget_by_key", "uprobe_mc_mget_by_key", retCommand, true},
		{"memcached_fetch_result", "uprobe_mc_fetch_result", "uretprobe_mc_fetch_result", true},
		{"memcached_result_length", "", "uretprobe_mc_result_length", true},
	}
	for _, c := range []struct {
		name     string
		required bool
	}{
		{"set", true}, {"add", true}, {"replace", true}, {"append", true},
		{"prepend", true}, {"cas", true}, {"delete", true}, {"increment", true},
		{"decrement", true},
		// Added in libmemcached 1.0.
		{"touch", false},
	} {
		fns = append(fns,
			function{"memcached_" + c.name, "uprobe_mc_" + c.name, retCommand, c.required},
			function{"memcached_" + c.name + "_by_key", "uprobe_mc_" + c.name + "_by_key", retCommand, c.required},
		)
	}
	// Only the key is read, which comes at the same place as in
	// memcached_increment and memcached_increment_by_key.
	for _, c := range []string{"increment", "decrement"} {
		fns = append(fns,
			function{"memcached_" + c + "_with_initial", "uprobe_mc_" + c, retCommand, false},
			function{"memcached_" + c + "_with_initial_by_key", "uprobe_mc_" + c + "_by_key", retCommand, false},
		)
	}

	return fns
}()

// ErrNoSymbols is returned when a file does not export libmemcached.
var ErrNoSymbols = errors.New("libmemcached functions not found")

// Resolve looks the probed functions up in path, normally libmemcached.so.
func Resolve(path string) (*Offsets, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return nil, fmt.Errorf("%s: only little-endian 64-bit ELF is supported", path)
	}

	syms := funcSymbols(f)
	if _, ok := syms["memcached_mget"]; !ok {
		return nil, fmt.Errorf("%s: %w", path, ErrNoSymbols)
	}

	o := &Offsets{Path: path}
	for _, fn := range functions {
		addr, ok := syms[fn.symbol]
		if !ok {
			if fn.required {
				return nil, fmt.Errorf("%s: %s not found", path, fn.symbol)
			}
			continue
		}
		off, err := fileOffset(f, addr)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, fn.symbol, err)
		}
		o.Probes = append(o.Probes, Probe{Symbol: fn.symbol, Offset: off, Entry: fn.entry, Return: fn.ret})
	}

	return o, nil
}

// funcSymbols returns the address of every function defined in the dynamic
// symbols, and in the full symbol table when the file still has one.
func funcSymbols(f *elf.File) map[string]uint64 {
	out := map[string]uint64{}
	for _, get := range []func() ([]elf.Symbol, error){f.DynamicSymbols, f.Symbols} {
		syms, err := get()
		if err != nil {
			continue
		}
		for _, s := range syms {
			if elf.ST_TYPE(s.Info) != elf.STT_FUNC || s.Section == elf.SHN_UNDEF || s.Value == 0 {
				continue
			}
			if _, ok := out[s.Name]; !ok {
				out[s.Name] = s.Value
			}
		}
	}

	return out
}

// fileOffset converts the address of a function to its offset in the file,
// checking that it lies in an executable segment.
func fileOffset(f *elf.File, addr uint64) (uint64, error) {
	for _, p := range f.Progs {
		if p.Type != elf.PT_LOAD || addr < p.Vaddr || addr >= p.Vaddr+p.Filesz {
			continue
		}
		if p.Flags&elf.PF_X == 0 {
			return 0, fmt.Errorf("address %#x is not in an executable segment", addr)
		}

		return addr - p.Vaddr + p.Off, nil
	}

	return 0, fmt.Errorf("address %#x is outside every loadable segment", addr)
}

// searchPatterns are where distributions install libmemcached. The runtime
// packages only ship the versioned name.
var searchPatterns = []string{
	"/usr/lib/*-linux-gnu/libmemcached.so.*", // Debian, Ubuntu
	"/usr/lib64/libmemcached.so.*",           // Fedora, RHEL
	"/usr/lib/libmemcached.so.*",             // Alpine, Arch
	"/usr/local/lib/libmemcached.so.*",       // built from source
}

// Find locates libmemcached: the one library in the usual directories, told
// apart from its symlinks by the file it resolves to.
func Find() (string, error) {
	seen := map[string]bool{}
	var candidates []string
	for _, pattern := range searchPatterns {
		matches, _ := filepath.Glob(pattern)
		for _, m := range matches {
			real, err := filepath.EvalSymlinks(m)
			if err != nil || seen[real] {
				continue
			}
			if fi, err := os.Stat(real); err != nil || !fi.Mode().IsRegular() {
				continue
			}
			seen[real] = true
			candidates = append(candidates, real)
		}
	}
	sort.Strings(candidates)

	switch len(candidates) {
	case 0:
		return "", errors.New("libmemcached.so not found; pass its path explicitly")
	case 1:
		return candidates[0], nil
	default:
		return "", fmt.Errorf("found several libmemcached.so (%v); pass the one the PHP memcached extension loads explicitly", candidates)
	}
}
