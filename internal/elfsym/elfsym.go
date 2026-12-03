// Package elfsym finds exported functions of a shared library for uprobes:
// their file offsets, and the library itself in the usual directories.
//
// The package is free of cgo so it can be tested anywhere.
package elfsym

import (
	"debug/elf"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
)

// Function is a function to attach to and the BPF programs that go on it.
type Function struct {
	Symbol string
	// Entry and Return name the BPF programs attached to the function's
	// entry and return; either may be empty.
	Entry  string
	Return string
	// Required functions must be present; the others are attached when the
	// library has them.
	Required bool
}

// Probe is a Function found in a file.
type Probe struct {
	Symbol string
	// Offset is the function's file offset, which is what a uprobe attaches
	// to.
	Offset uint64
	// Addr is the function's address in the file's own address space.
	Addr   uint64
	Entry  string
	Return string
	// Cookie, when not zero, is handed to the programs as their BPF cookie.
	Cookie uint64
}

// Offsets are the functions found in Path.
type Offsets struct {
	Path   string
	Probes []Probe
}

// ErrNoSymbols is returned when a file does not export the functions looked
// for.
var ErrNoSymbols = errors.New("functions not found")

// Resolve looks fns up in the ELF file at path. It fails when a required
// function is missing.
func Resolve(path string, fns []Function) (*Offsets, error) {
	f, err := elf.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return nil, fmt.Errorf("%s: only little-endian 64-bit ELF is supported", path)
	}

	syms := funcSymbols(f)
	found := 0
	for _, fn := range fns {
		if _, ok := syms[fn.Symbol]; ok {
			found++
		}
	}
	if found == 0 {
		return nil, fmt.Errorf("%s: %w", path, ErrNoSymbols)
	}

	o := &Offsets{Path: path}
	for _, fn := range fns {
		addr, ok := syms[fn.Symbol]
		if !ok {
			if fn.Required {
				return nil, fmt.Errorf("%s: %s not found", path, fn.Symbol)
			}
			continue
		}
		off, err := fileOffset(f, addr)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", path, fn.Symbol, err)
		}
		o.Probes = append(o.Probes, Probe{Symbol: fn.Symbol, Offset: off, Addr: addr, Entry: fn.Entry, Return: fn.Return})
	}

	return o, nil
}

// ObjectAddr returns the address of the data object called name in the file
// at path, from its dynamic symbols or its full symbol table.
func ObjectAddr(path, name string) (uint64, error) {
	f, err := elf.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	for _, get := range []func() ([]elf.Symbol, error){f.DynamicSymbols, f.Symbols} {
		syms, err := get()
		if err != nil {
			continue
		}
		for _, s := range syms {
			if s.Name == name && elf.ST_TYPE(s.Info) == elf.STT_OBJECT && s.Section != elf.SHN_UNDEF && s.Value != 0 {
				return s.Value, nil
			}
		}
	}

	return 0, fmt.Errorf("%s: %s not found", path, name)
}

// funcSymbols returns the address of every function defined in the dynamic
// symbols, and in the full symbol table when the file still has one. Names
// are bare: debug/elf keeps symbol versions apart.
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

// Find returns the one regular file the glob patterns match, told apart from
// its symlinks by the file they resolve to. name describes the library in
// errors.
func Find(name string, patterns []string) (string, error) {
	seen := map[string]bool{}
	var candidates []string
	for _, pattern := range patterns {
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
		return "", fmt.Errorf("%s not found; pass its path explicitly", name)
	case 1:
		return candidates[0], nil
	default:
		return "", fmt.Errorf("found several %s (%v); pass the one PHP loads explicitly", name, candidates)
	}
}
