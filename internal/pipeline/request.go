// Package pipeline buffers the spans of an in-flight PHP request and decides,
// once the request finishes, whether the trace is worth exporting.
package pipeline

import (
	"sort"
	"strings"
)

// Span is one completed PHP userland function call, a database query when
// Query is set, a memcached command when Memcached is set, or an HTTP request
// when HTTP is set.
type Span struct {
	SpanID   uint64
	ParentID uint64
	Func     string
	Class    string
	File     string
	Lineno   int32
	Depth    uint32
	StartNS  uint64
	EndNS    uint64

	// Query is set for a MySQL query; Func, Class, File and Lineno are then
	// empty.
	Query *Query
	// Memcached is set for a memcached command; Func, Class, File and
	// Lineno are then empty.
	Memcached *MemcachedCommand
	// HTTP is set for a request made through libcurl; Func, Class, File
	// and Lineno are then empty.
	HTTP *HTTPRequest
}

// HTTPRequest describes a transfer of the PHP curl extension.
type HTTPRequest struct {
	// Method is the request method, upper case as sent.
	Method string
	// URL is the URL as set with CURLOPT_URL, possibly cut short; see
	// URLTruncated.
	URL          string
	URLTruncated bool
	// Status is the response status, 0 when PHP did not read it.
	Status uint16
	// Result is the CURLcode of the transfer.
	Result uint32
	// Multi is set when the transfer ran through curl_multi_exec.
	Multi bool
}

// MemcachedCommand describes a command of the PHP memcached extension, as
// libmemcached saw it.
type MemcachedCommand struct {
	// Command is the operation: get, set, delete...
	Command string
	// Key is the key, the first one for a multi get, possibly cut short;
	// see KeyTruncated.
	Key          string
	KeyTruncated bool
	// Keys is the number of keys requested; Hits, for a get, the number of
	// values returned.
	Keys uint32
	Hits uint32
	// ValueLength is the payload in bytes: sent for a store, received for
	// a get. Zero for the other commands.
	ValueLength uint64
	// Return is the memcached_return_t libmemcached returned.
	Return uint16
}

// Client reports whether the span is a call to a database or cache.
func (s *Span) Client() bool { return s.Query != nil || s.Memcached != nil || s.HTTP != nil }

// Query describes a MySQL query issued through mysqlnd.
type Query struct {
	// Text is the SQL, possibly cut short; see Truncated. Empty for the
	// execute of a statement whose prepare was not seen.
	Text string
	// Truncated is set when Text is only the start of the SQL.
	Truncated bool
	// Prepared is set for the execute of a server-side prepared statement.
	Prepared bool
	StmtID   uint32
	// Failed is set when mysqlnd reported an error.
	Failed bool
}

// Name renders the span name, "Class::method" for methods and the bare
// function name otherwise.
func (s *Span) Name() string {
	if s.Class != "" {
		return s.Class + "::" + s.Func
	}

	return s.Func
}

// DurationNS is the wall time spent inside the call, children included.
func (s *Span) DurationNS() uint64 {
	if s.EndNS < s.StartNS {
		return 0
	}

	return s.EndNS - s.StartNS
}

// Request accumulates everything observed between request__startup and
// request__shutdown for one PHP process.
type Request struct {
	Key        uint64 // bpf_get_current_pid_tgid()
	PID        uint32
	TID        uint32
	TraceIDHi  uint64
	TraceIDLo  uint64
	RootSpanID uint64

	StartNS uint64
	EndNS   uint64

	File string
	// URI is the request URI of the request__startup marker: what the SAPI
	// made of the request, which under php-fpm is the script name, so
	// /index.php for every request a front controller serves.
	URI    string
	Method string
	// RequestURI is the REQUEST_URI server variable, the request target the
	// client sent, query included. Empty when the script never built
	// $_SERVER or the probe is off. RequestURITruncated is set when it was
	// cut short.
	RequestURI          string
	RequestURITruncated bool

	// Truncated is set when the kernel side dropped frames for this request
	// (stack deeper than MAX_STACK_DEPTH, ring buffer full, or a bailout that
	// skipped function__return markers).
	Truncated     bool
	DroppedFrames uint32

	Spans []Span

	// prepared holds, per connection, the SQL of the last statement prepared
	// and not yet executed, and stmts the SQL of each statement once its first
	// execute claimed it. Statement ids are per connection, and PHP closes
	// statements at the end of a request, so both live as long as the request.
	prepared map[uint64]preparedSQL
	stmts    map[stmtKey]preparedSQL

	// dropped maps the id of each span discarded by the duration filter to
	// its parent id, so that finalize can walk past it. Spans return before
	// their callers, so when a child arrives it is not yet known whether
	// its parent will survive.
	dropped map[uint64]uint64
}

type stmtKey struct {
	conn uint64
	id   uint32
}

type preparedSQL struct {
	text      string
	truncated bool
}

// notePrepare records the SQL of a statement being prepared on conn.
func (r *Request) notePrepare(conn uint64, sql preparedSQL) {
	if r.prepared == nil {
		r.prepared = make(map[uint64]preparedSQL)
	}
	r.prepared[conn] = sql
}

// statementSQL returns the SQL of statement id on conn. The server assigns
// the id in its reply to the prepare, which the probes do not see, so the
// first execute of an id not seen before claims the SQL of the last prepare on
// that connection. MySQL never reuses a statement id within a connection, so a
// known id keeps its SQL.
func (r *Request) statementSQL(conn uint64, id uint32) (preparedSQL, bool) {
	key := stmtKey{conn, id}
	if sql, ok := r.stmts[key]; ok {
		return sql, true
	}
	sql, ok := r.prepared[conn]
	if !ok {
		return preparedSQL{}, false
	}
	delete(r.prepared, conn)
	if r.stmts == nil {
		r.stmts = make(map[stmtKey]preparedSQL)
	}
	r.stmts[key] = sql

	return sql, true
}

// rememberDropped records a span dropped by the duration filter. Once limit
// ids are held, further ids are forgotten.
func (r *Request) rememberDropped(id, parent uint64, limit int) {
	if r.dropped == nil {
		r.dropped = make(map[uint64]uint64)
	}
	if len(r.dropped) >= limit {
		return
	}
	r.dropped[id] = parent
}

// DurationNS is the request__startup to request__shutdown delta. This is the
// value the export threshold is applied to.
func (r *Request) DurationNS() uint64 {
	if r.EndNS < r.StartNS {
		return 0
	}

	return r.EndNS - r.StartNS
}

// TraceID renders the 128 bit trace id generated in the kernel.
func (r *Request) TraceID() [16]byte {
	var id [16]byte
	putUint64BE(id[0:8], r.TraceIDHi)
	putUint64BE(id[8:16], r.TraceIDLo)

	return id
}

// Path is the path the client asked for when REQUEST_URI is known, and the
// SAPI's request URI otherwise.
func (r *Request) Path() string {
	if r.RequestURI == "" {
		// The SAPI's URI: the script name under php-fpm, but the request
		// target, query included, under the built-in web server, which
		// registers REQUEST_URI through another function.
		path, _, _ := strings.Cut(r.URI, "?")
		return path
	}

	return splitRequestURI(r.RequestURI).path
}

// Query is the query string of REQUEST_URI, without the "?".
func (r *Request) Query() string { return splitRequestURI(r.RequestURI).query }

type requestTarget struct{ path, query string }

// splitRequestURI splits a request target into path and query. The absolute
// form a proxy receives ("http://host/path?q") is reduced to its path.
func splitRequestURI(uri string) requestTarget {
	if i := strings.Index(uri, "://"); i > 0 && !strings.Contains(uri[:i], "/") {
		rest := uri[i+3:]
		j := strings.IndexAny(rest, "/?")
		if j < 0 {
			return requestTarget{path: "/"}
		}
		uri = rest[j:]
		if uri[0] == '?' {
			uri = "/" + uri
		}
	}
	uri, _, _ = strings.Cut(uri, "#")
	path, query, _ := strings.Cut(uri, "?")

	return requestTarget{path: path, query: query}
}

// RootName is the OTLP name of the request span: the method and the path the
// client asked for, without the query.
func (r *Request) RootName() string {
	path := r.Path()
	switch {
	case r.Method != "" && path != "":
		return r.Method + " " + path
	case path != "":
		return path
	case r.File != "":
		return r.File
	default:
		return "php request"
	}
}

func putUint64BE(b []byte, v uint64) {
	b[0] = byte(v >> 56)
	b[1] = byte(v >> 48)
	b[2] = byte(v >> 40)
	b[3] = byte(v >> 32)
	b[4] = byte(v >> 24)
	b[5] = byte(v >> 16)
	b[6] = byte(v >> 8)
	b[7] = byte(v)
}

// finalize prepares the buffered spans for export:
//
//  1. spans shorter than minSpanNS are dropped and their children are
//     re-attached to the nearest surviving ancestor, so the tree stays
//     connected instead of collapsing onto the root. The Aggregator already
//     drops short spans on arrival and records them in r.dropped, which
//     this walk follows; the filter here only catches what is left;
//  2. spans whose parent never arrived (kernel-side drop, or a bailout that
//     unwound without firing function__return) are re-parented onto the root;
//  3. the result is ordered so that a parent always precedes its children,
//     which is what the exporter needs to build nested contexts.
//
// It returns the number of spans dropped by the duration filter.
func (r *Request) finalize(minSpanNS uint64) int {
	byID := make(map[uint64]*Span, len(r.Spans))
	for i := range r.Spans {
		byID[r.Spans[i].SpanID] = &r.Spans[i]
	}

	kept := make(map[uint64]bool, len(r.Spans))
	for i := range r.Spans {
		// Queries, memcached commands and HTTP requests were asked for
		// explicitly and are rarely the noise the duration filter is for,
		// so they are always kept.
		kept[r.Spans[i].SpanID] = r.Spans[i].Client() || r.Spans[i].DurationNS() >= minSpanNS
	}

	// Resolve each span id to the closest ancestor that survives, memoised so
	// a deep stack does not turn this into a quadratic walk.
	resolved := make(map[uint64]uint64, len(r.Spans))
	var effectiveParent func(id uint64) uint64
	effectiveParent = func(id uint64) uint64 {
		if id == r.RootSpanID || id == 0 {
			return r.RootSpanID
		}
		if v, ok := resolved[id]; ok {
			return v
		}
		var parent uint64
		if s, ok := byID[id]; ok {
			if kept[id] {
				resolved[id] = id
				return id
			}
			parent = s.ParentID
		} else if p, ok := r.dropped[id]; ok {
			// Dropped on arrival by the duration filter.
			parent = p
		} else {
			// Parent was never reported: attach to the root.
			resolved[id] = r.RootSpanID
			return r.RootSpanID
		}
		// Guard against a cycle from a recycled span id.
		resolved[id] = r.RootSpanID
		p := effectiveParent(parent)
		resolved[id] = p

		return p
	}

	out := r.Spans[:0]
	dropped := 0
	for i := range r.Spans {
		s := r.Spans[i]
		if !kept[s.SpanID] {
			dropped++
			continue
		}
		s.ParentID = effectiveParent(s.ParentID)
		out = append(out, s)
	}
	r.Spans = out
	r.dropped = nil
	r.prepared = nil
	r.stmts = nil

	// A callee always starts at or after its caller, so ordering by start time
	// (depth breaking ties for zero-cost frames) yields a valid topological
	// order.
	sort.SliceStable(r.Spans, func(i, j int) bool {
		if r.Spans[i].StartNS != r.Spans[j].StartNS {
			return r.Spans[i].StartNS < r.Spans[j].StartNS
		}

		return r.Spans[i].Depth < r.Spans[j].Depth
	})

	return dropped
}
