// Package phpbin tells how the request probes attach to a PHP binary: through
// its USDT markers when PHP was built with --enable-dtrace, or else through
// uprobes on the functions the markers sit in.
//
// The package is free of cgo so it can be tested anywhere.
package phpbin

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/egmc/php-ebpf-tracer/internal/elfsym"
)

// Provider and marker that tell a PHP built with --enable-dtrace apart.
const (
	usdtProvider = "php"
	usdtMarker   = "request__startup"
)

// sapiGlobals is the struct the SAPI fills with the request's method, URI and
// script before starting it. ZTS builds keep it per thread and do not export
// it, which only costs the uprobe mode those three fields.
const sapiGlobals = "sapi_globals"

// RequestFunctions are the uprobe mode's replacement for the
// request__startup and request__shutdown markers, see bpf/php_tracer.bpf.c.
var RequestFunctions = []elfsym.Function{
	{Symbol: "php_request_startup", Entry: "uprobe_request_startup", Required: true},
	{Symbol: "php_request_shutdown", Entry: "uprobe_request_shutdown", Required: true},
}

// ErrNotPHP is returned for a file that does not contain PHP: neither the
// markers nor php_request_startup.
var ErrNotPHP = errors.New("not a PHP binary")

// Binary describes a PHP executable (php, php-fpm) or libphp.so.
type Binary struct {
	Path string
	// USDT reports whether the file carries PHP's USDT markers.
	USDT bool
	// Request are the functions the uprobe mode attaches to, with the
	// distance to sapi_globals as their cookie when the file exports it.
	Request *elfsym.Offsets
}

// Inspect looks at the PHP binary at path.
func Inspect(path string) (*Binary, error) {
	usdt, err := hasMarker(path)
	if err != nil {
		return nil, err
	}

	b := &Binary{Path: path, USDT: usdt}
	req, err := elfsym.Resolve(path, RequestFunctions)
	switch {
	case err == nil:
		b.Request = req
	case errors.Is(err, elfsym.ErrNoSymbols) && !usdt:
		return nil, fmt.Errorf("%s: %w", path, ErrNotPHP)
	case !usdt:
		return nil, err
	}

	if b.Request != nil {
		if sg, err := elfsym.ObjectAddr(path, sapiGlobals); err == nil {
			for i := range b.Request.Probes {
				p := &b.Request.Probes[i]
				p.Cookie = uint64(int64(sg) - int64(p.Addr))
			}
		}
	}

	return b, nil
}

// HasSAPIGlobals reports whether the uprobe mode can read the request's
// method, URI and script.
func (b *Binary) HasSAPIGlobals() bool {
	return b.Request != nil && len(b.Request.Probes) > 0 && b.Request.Probes[0].Cookie != 0
}

// hasMarker reports whether the ELF file at path has the php:request__startup
// USDT marker in its .note.stapsdt section.
func hasMarker(path string) (bool, error) {
	f, err := elf.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	if f.Class != elf.ELFCLASS64 || f.Data != elf.ELFDATA2LSB {
		return false, fmt.Errorf("%s: only little-endian 64-bit ELF is supported", path)
	}

	s := f.Section(".note.stapsdt")
	if s == nil {
		return false, nil
	}
	data, err := s.Data()
	if err != nil {
		return false, fmt.Errorf("%s: read .note.stapsdt: %w", path, err)
	}

	return notesHaveMarker(data, usdtProvider, usdtMarker), nil
}

// notesHaveMarker walks SystemTap SDT notes. Each is an ELF note named
// "stapsdt" of type 3 whose descriptor holds three addresses followed by the
// NUL terminated provider, marker name and argument format.
func notesHaveMarker(data []byte, provider, name string) bool {
	const (
		ntStapsdt = 3
		addrs     = 3 * 8
	)
	align4 := func(n uint32) uint32 { return (n + 3) &^ 3 }

	for len(data) >= 12 {
		namesz := binary.LittleEndian.Uint32(data[0:])
		descsz := binary.LittleEndian.Uint32(data[4:])
		typ := binary.LittleEndian.Uint32(data[8:])
		data = data[12:]

		nameEnd := uint64(align4(namesz))
		descEnd := nameEnd + uint64(align4(descsz))
		if descEnd > uint64(len(data)) {
			return false
		}
		owner := data[:namesz]
		desc := data[nameEnd : nameEnd+uint64(descsz)]
		data = data[descEnd:]

		if typ != ntStapsdt || string(bytes.TrimRight(owner, "\x00")) != "stapsdt" || len(desc) < addrs {
			continue
		}
		fields := bytes.SplitN(desc[addrs:], []byte{0}, 3)
		if len(fields) >= 2 && string(fields[0]) == provider && string(fields[1]) == name {
			return true
		}
	}

	return false
}
