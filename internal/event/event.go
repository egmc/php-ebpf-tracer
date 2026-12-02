// Package event decodes the ring buffer records produced by
// bpf/php_tracer.bpf.c. It is deliberately free of cgo so the rest of the
// pipeline can be built and tested on any platform.
package event

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// Event types, mirroring enum php_event_type in bpf/php_tracer.h.
const (
	TypeReqStart  uint8 = 1
	TypeReqEnd    uint8 = 2
	TypeFunc      uint8 = 3
	TypeQuery     uint8 = 4
	TypeMemcached uint8 = 5
	TypeHTTP      uint8 = 6
	TypeReqURI    uint8 = 7
)

// Query kinds, mirroring enum php_query_kind in bpf/php_tracer.h.
const (
	QueryKindQuery   uint8 = 1
	QueryKindPrepare uint8 = 2
	QueryKindExecute uint8 = 3
)

// memcached commands, mirroring enum php_mc_cmd in bpf/php_tracer.h.
const (
	MemcachedSet       uint8 = 1
	MemcachedAdd       uint8 = 2
	MemcachedReplace   uint8 = 3
	MemcachedAppend    uint8 = 4
	MemcachedPrepend   uint8 = 5
	MemcachedCas       uint8 = 6
	MemcachedGet       uint8 = 7
	MemcachedDelete    uint8 = 8
	MemcachedIncrement uint8 = 9
	MemcachedDecrement uint8 = 10
	MemcachedTouch     uint8 = 11
)

// HTTP methods, mirroring enum php_http_method in bpf/php_tracer.h.
const (
	HTTPGet  uint8 = 1
	HTTPPost uint8 = 2
	HTTPPut  uint8 = 3
	HTTPHead uint8 = 4
)

// HTTP flags, mirroring PHP_HTTP_F_* in bpf/php_tracer.h.
const (
	HTTPFlagURLTruncated uint8 = 0x01
	HTTPFlagMulti        uint8 = 0x02
)

// Header flags, mirroring PHP_EV_F_* in bpf/php_tracer.h.
const (
	FlagTruncated uint8 = 0x01
)

// Record sizes, mirroring bpf/php_tracer.h. Checked against every record the
// ring buffer hands us so a layout drift fails loudly instead of silently
// producing garbage spans.
const (
	sizeHdr         = 64
	sizeFuncEvent   = 328
	sizeReqEvent    = 344
	sizeQueryEvent  = 1112
	sizeMCEvent     = 352
	sizeHTTPEvent   = 608
	sizeReqURIEvent = 584

	// MaxQueryLen is the SQL buffer in a query record, NUL included.
	MaxQueryLen = 1024
	// MaxMemcachedKeyLen is the key buffer in a memcached record, NUL
	// included.
	MaxMemcachedKeyLen = 256
	// MaxHTTPURLLen and MaxHTTPMethodLen are the URL and custom method
	// buffers in an HTTP record, NUL included.
	MaxHTTPURLLen    = 512
	MaxHTTPMethodLen = 16
	// MaxRequestURILen is the REQUEST_URI buffer in a request URI record,
	// NUL included.
	MaxRequestURILen = 512
)

// Field offsets within a record.
const (
	offType         = 0
	offFlags        = 1
	offPID          = 4
	offTID          = 8
	offTsStart      = 16
	offTsEnd        = 24
	offTraceIDHi    = 32
	offTraceIDLo    = 40
	offSpanID       = 48
	offParentSpanID = 56

	offFuncLineno = 64
	offFuncDepth  = 68
	offFuncName   = 72
	offFuncClass  = 136
	offFuncFile   = 200

	offReqDropped = 64
	offReqEmitted = 68
	offReqFile    = 72
	offReqURI     = 200
	offReqMethod  = 328

	offQueryKind   = 64
	offQueryFailed = 65
	offQueryStmtID = 68
	offQueryLen    = 72
	offQueryDepth  = 76
	offQueryConn   = 80
	offQueryText   = 88

	offMCCmd      = 64
	offMCRC       = 66
	offMCDepth    = 68
	offMCKeyLen   = 72
	offMCNKeys    = 76
	offMCHits     = 80
	offMCValueLen = 88
	offMCKey      = 96

	offHTTPResult = 64
	offHTTPStatus = 68
	offHTTPMethod = 70
	offHTTPFlags  = 71
	offHTTPDepth  = 72
	offHTTPCustom = 80
	offHTTPURL    = 96

	offReqURILen  = 64
	offReqURIText = 72
)

// Event is the decoded form of a single ring buffer record. One Go struct
// covers both record shapes so the hot path can reuse a single value instead
// of allocating per event.
type Event struct {
	Type  uint8
	Flags uint8
	PID   uint32
	TID   uint32

	// Monotonic (CLOCK_MONOTONIC) nanosecond timestamps.
	TsStart uint64
	TsEnd   uint64

	TraceIDHi    uint64
	TraceIDLo    uint64
	SpanID       uint64
	ParentSpanID uint64

	// TypeFunc and TypeQuery.
	Depth uint32

	// TypeFunc only.
	Lineno int32
	Func   string
	Class  string

	// TypeReqStart / TypeReqEnd only.
	DroppedFrames uint32
	EmittedSpans  uint32
	URI           string
	Method        string

	// TypeQuery only.
	QueryKind uint8
	Failed    bool
	StmtID    uint32
	Conn      uint64
	Query     string
	// QueryLen is the length of the SQL handed to mysqlnd, which exceeds
	// len(Query) when the kernel had to truncate it.
	QueryLen uint32

	// TypeMemcached only.
	MCCommand uint8
	// MCReturn is the memcached_return_t libmemcached returned.
	MCReturn uint16
	// MCKey is the key, the first one of a multi get, possibly cut short;
	// MCKeyLen is its full length.
	MCKey    string
	MCKeyLen uint32
	// MCKeys is the number of keys requested, MCHits the number of values
	// a get returned.
	MCKeys uint32
	MCHits uint32
	// MCValueLen is the payload sent, or for a get received, in bytes.
	MCValueLen uint64

	// TypeHTTP only.
	// HTTPResult is the CURLcode of the transfer, HTTPStatus the response
	// status, 0 when PHP did not read it.
	HTTPResult uint32
	HTTPStatus uint16
	// HTTPMethod is set from the options, HTTPCustomMethod from
	// CURLOPT_CUSTOMREQUEST, which libcurl sends instead when set.
	HTTPMethod       uint8
	HTTPCustomMethod string
	HTTPFlags        uint8
	HTTPURL          string

	// TypeReqURI only. RequestURI is the REQUEST_URI server variable,
	// possibly cut short; RequestURILen is its full length.
	RequestURI    string
	RequestURILen uint32

	// Set for request and function events.
	File string
}

// Key identifies the PHP request this event belongs to. It is the raw
// bpf_get_current_pid_tgid() value used as the BPF hash map key.
func (e *Event) Key() uint64 {
	return uint64(e.PID)<<32 | uint64(e.TID)
}

// Truncated reports whether the request lost frames before this event.
func (e *Event) Truncated() bool { return e.Flags&FlagTruncated != 0 }

// Decode parses a ring buffer record in place, overwriting every field.
func (e *Event) Decode(raw []byte) error {
	if len(raw) < sizeHdr {
		return fmt.Errorf("short record: %d bytes", len(raw))
	}

	*e = Event{
		Type:         raw[offType],
		Flags:        raw[offFlags],
		PID:          binary.LittleEndian.Uint32(raw[offPID:]),
		TID:          binary.LittleEndian.Uint32(raw[offTID:]),
		TsStart:      binary.LittleEndian.Uint64(raw[offTsStart:]),
		TsEnd:        binary.LittleEndian.Uint64(raw[offTsEnd:]),
		TraceIDHi:    binary.LittleEndian.Uint64(raw[offTraceIDHi:]),
		TraceIDLo:    binary.LittleEndian.Uint64(raw[offTraceIDLo:]),
		SpanID:       binary.LittleEndian.Uint64(raw[offSpanID:]),
		ParentSpanID: binary.LittleEndian.Uint64(raw[offParentSpanID:]),
	}

	switch e.Type {
	case TypeFunc:
		if len(raw) < sizeFuncEvent {
			return fmt.Errorf("short function record: %d bytes, want %d", len(raw), sizeFuncEvent)
		}
		e.Lineno = int32(binary.LittleEndian.Uint32(raw[offFuncLineno:]))
		e.Depth = binary.LittleEndian.Uint32(raw[offFuncDepth:])
		e.Func = cstr(raw[offFuncName:offFuncClass])
		e.Class = cstr(raw[offFuncClass:offFuncFile])
		e.File = cstr(raw[offFuncFile:sizeFuncEvent])

	case TypeReqStart, TypeReqEnd:
		if len(raw) < sizeReqEvent {
			return fmt.Errorf("short request record: %d bytes, want %d", len(raw), sizeReqEvent)
		}
		e.DroppedFrames = binary.LittleEndian.Uint32(raw[offReqDropped:])
		e.EmittedSpans = binary.LittleEndian.Uint32(raw[offReqEmitted:])
		e.File = cstr(raw[offReqFile:offReqURI])
		e.URI = cstr(raw[offReqURI:offReqMethod])
		e.Method = cstr(raw[offReqMethod:sizeReqEvent])

	case TypeQuery:
		if len(raw) < sizeQueryEvent {
			return fmt.Errorf("short query record: %d bytes, want %d", len(raw), sizeQueryEvent)
		}
		e.QueryKind = raw[offQueryKind]
		e.Failed = raw[offQueryFailed] != 0
		e.StmtID = binary.LittleEndian.Uint32(raw[offQueryStmtID:])
		e.QueryLen = binary.LittleEndian.Uint32(raw[offQueryLen:])
		e.Depth = binary.LittleEndian.Uint32(raw[offQueryDepth:])
		e.Conn = binary.LittleEndian.Uint64(raw[offQueryConn:])
		// The kernel copies at most MaxQueryLen-1 bytes and terminates
		// them; the bytes after that are not initialised.
		text := raw[offQueryText:sizeQueryEvent]
		text = text[:min(int(e.QueryLen), MaxQueryLen-1)]
		e.Query = cstr(text)

	case TypeMemcached:
		if len(raw) < sizeMCEvent {
			return fmt.Errorf("short memcached record: %d bytes, want %d", len(raw), sizeMCEvent)
		}
		e.MCCommand = raw[offMCCmd]
		e.MCReturn = binary.LittleEndian.Uint16(raw[offMCRC:])
		e.Depth = binary.LittleEndian.Uint32(raw[offMCDepth:])
		e.MCKeyLen = binary.LittleEndian.Uint32(raw[offMCKeyLen:])
		e.MCKeys = binary.LittleEndian.Uint32(raw[offMCNKeys:])
		e.MCHits = binary.LittleEndian.Uint32(raw[offMCHits:])
		e.MCValueLen = binary.LittleEndian.Uint64(raw[offMCValueLen:])
		key := raw[offMCKey:sizeMCEvent]
		key = key[:min(int(e.MCKeyLen), MaxMemcachedKeyLen-1)]
		e.MCKey = cstr(key)

	case TypeHTTP:
		if len(raw) < sizeHTTPEvent {
			return fmt.Errorf("short HTTP record: %d bytes, want %d", len(raw), sizeHTTPEvent)
		}
		e.HTTPResult = binary.LittleEndian.Uint32(raw[offHTTPResult:])
		e.HTTPStatus = binary.LittleEndian.Uint16(raw[offHTTPStatus:])
		e.HTTPMethod = raw[offHTTPMethod]
		e.HTTPFlags = raw[offHTTPFlags]
		e.Depth = binary.LittleEndian.Uint32(raw[offHTTPDepth:])
		e.HTTPCustomMethod = cstr(raw[offHTTPCustom:offHTTPURL])
		e.HTTPURL = cstr(raw[offHTTPURL:sizeHTTPEvent])

	case TypeReqURI:
		if len(raw) < sizeReqURIEvent {
			return fmt.Errorf("short request URI record: %d bytes, want %d", len(raw), sizeReqURIEvent)
		}
		e.RequestURILen = binary.LittleEndian.Uint32(raw[offReqURILen:])
		e.RequestURI = cstr(raw[offReqURIText:sizeReqURIEvent])

	default:
		return fmt.Errorf("unknown event type %d", e.Type)
	}

	return nil
}

// cstr converts a NUL-padded C string to a Go string.
func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}

	return string(b)
}
