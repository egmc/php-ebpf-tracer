package otelexport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"go.opentelemetry.io/otel/attribute"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/egmc/php-ebpf-tracer/internal/pipeline"
)

// The kernel-generated ids must survive all the way into the exported spans,
// and the parent/child links must match the shadow stack.
func TestExportPreservesKernelIDs(t *testing.T) {
	ctx := context.Background()
	sink := tracetest.NewInMemoryExporter()

	exp, err := newWith(ctx, Config{ServiceName: "php-test"}, sink)
	if err != nil {
		t.Fatalf("newWith: %v", err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(ctx) })

	const (
		rootID  = uint64(0x1000000000000001)
		outerID = uint64(0x2000000000000002)
		innerID = uint64(0x3000000000000003)
	)
	req := &pipeline.Request{
		PID:        4242,
		TraceIDHi:  0x0123456789abcdef,
		TraceIDLo:  0xfedcba9876543210,
		RootSpanID: rootID,
		StartNS:    1_000_000_000,
		EndNS:      1_250_000_000,
		URI:        "/slow",
		Method:     "GET",
		File:       "/app/index.php",
		Spans: []pipeline.Span{
			{SpanID: outerID, ParentID: rootID, Func: "handle_slow",
				StartNS: 1_010_000_000, EndNS: 1_240_000_000, Lineno: 77},
			{SpanID: innerID, ParentID: outerID, Func: "findAll", Class: "Repository",
				StartNS: 1_020_000_000, EndNS: 1_200_000_000, Depth: 1},
		},
	}

	exp.Export(req)
	if err := exp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}

	spans := sink.GetSpans()
	if len(spans) != 3 {
		t.Fatalf("got %d spans, want 3", len(spans))
	}

	byName := map[string]tracetest.SpanStub{}
	for _, s := range spans {
		byName[s.Name] = s
	}

	root, ok := byName["GET /slow"]
	if !ok {
		t.Fatalf("root span missing; got %v", spanNames(spans))
	}
	if got := root.SpanContext.TraceID().String(); got != "0123456789abcdeffedcba9876543210" {
		t.Errorf("trace id = %s", got)
	}
	if got := root.SpanContext.SpanID().String(); got != "1000000000000001" {
		t.Errorf("root span id = %s", got)
	}
	if got := root.EndTime.Sub(root.StartTime); got != 250*time.Millisecond {
		t.Errorf("root duration = %s, want 250ms", got)
	}

	outer := byName["handle_slow"]
	if got := outer.Parent.SpanID().String(); got != "1000000000000001" {
		t.Errorf("handle_slow parent = %s, want root", got)
	}

	inner := byName["Repository::findAll"]
	if got := inner.Parent.SpanID().String(); got != "2000000000000002" {
		t.Errorf("findAll parent = %s, want handle_slow", got)
	}
	if got := inner.SpanContext.TraceID(); got != root.SpanContext.TraceID() {
		t.Errorf("findAll trace id = %s, want %s", got, root.SpanContext.TraceID())
	}
	// Every span in the request shares one trace.
	for _, s := range spans {
		if s.SpanContext.TraceID() != root.SpanContext.TraceID() {
			t.Errorf("span %q has trace id %s", s.Name, s.SpanContext.TraceID())
		}
	}
}

// Two requests exported back to back must not bleed ids into each other.
func TestExportIsolatesConsecutiveTraces(t *testing.T) {
	ctx := context.Background()
	sink := tracetest.NewInMemoryExporter()

	exp, err := newWith(ctx, Config{ServiceName: "php-test"}, sink)
	if err != nil {
		t.Fatalf("newWith: %v", err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(ctx) })

	for i := uint64(1); i <= 2; i++ {
		exp.Export(&pipeline.Request{
			TraceIDHi:  i,
			TraceIDLo:  i,
			RootSpanID: 0x100 + i,
			StartNS:    1_000_000_000,
			EndNS:      1_100_000_000,
			URI:        "/r",
			Method:     "GET",
			Spans: []pipeline.Span{
				{SpanID: 0x200 + i, ParentID: 0x100 + i, Func: "f",
					StartNS: 1_010_000_000, EndNS: 1_090_000_000},
			},
		})
	}
	if err := exp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}

	traces := map[string]int{}
	for _, s := range sink.GetSpans() {
		traces[s.SpanContext.TraceID().String()]++
	}
	if len(traces) != 2 {
		t.Fatalf("got %d distinct traces, want 2: %v", len(traces), traces)
	}
	for id, n := range traces {
		if n != 2 {
			t.Errorf("trace %s has %d spans, want 2", id, n)
		}
	}
}

// stalledExporter blocks every export until release is closed, standing in
// for a slow or unreachable backend.
type stalledExporter struct {
	release chan struct{}

	mu    sync.Mutex
	names []string
}

func (s *stalledExporter) ExportSpans(ctx context.Context, spans []sdktrace.ReadOnlySpan) error {
	select {
	case <-s.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, sp := range spans {
		s.names = append(s.names, sp.Name())
	}

	return nil
}

func (s *stalledExporter) Shutdown(context.Context) error { return nil }

// When a request has more spans than the batch processor can hold, the
// overflow is dropped. The request span must never be part of it: without it
// the backend shows the trace as "root span not yet received".
func TestExportKeepsRootSpanWhenQueueOverflows(t *testing.T) {
	ctx := context.Background()
	sink := &stalledExporter{release: make(chan struct{})}

	exp, err := newWith(ctx, Config{ServiceName: "php-test", QueueSize: 16}, sink)
	if err != nil {
		t.Fatalf("newWith: %v", err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(ctx) })

	const rootID = uint64(0x100)
	req := &pipeline.Request{
		TraceIDHi:  1,
		TraceIDLo:  1,
		RootSpanID: rootID,
		StartNS:    1_000_000_000,
		EndNS:      2_000_000_000,
		URI:        "/big",
		Method:     "GET",
	}
	for i := uint64(0); i < 5000; i++ {
		req.Spans = append(req.Spans, pipeline.Span{
			SpanID: 0x1000 + i, ParentID: rootID, Func: "f",
			StartNS: 1_000_000_000 + i, EndNS: 1_000_000_001 + i,
		})
	}

	exp.Export(req)
	close(sink.release)
	if err := exp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}

	sink.mu.Lock()
	defer sink.mu.Unlock()
	if len(sink.names) > len(req.Spans) {
		t.Fatalf("exported all %d spans; the test needs the queue to overflow", len(sink.names))
	}
	for _, name := range sink.names {
		if name == "GET /big" {
			return
		}
	}
	t.Errorf("root span dropped; exported %d of %d spans", len(sink.names), len(req.Spans)+1)
}

// A URL endpoint must keep its path (Grafana Cloud serves OTLP under /otlp)
// and carry the auth header.
func TestHTTPEndpointURLKeepsPathAndHeaders(t *testing.T) {
	ctx := context.Background()

	type hit struct{ path, auth string }
	hits := make(chan hit, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case hits <- hit{r.URL.Path, r.Header.Get("Authorization")}:
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(srv.Close)

	exp, err := New(ctx, Config{
		Protocol: ProtocolHTTP,
		Endpoint: srv.URL + "/otlp/v1/traces",
		Headers:  map[string]string{"Authorization": "Basic dXNlcjp0b2tlbg=="},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(ctx) })

	exp.Export(&pipeline.Request{TraceIDHi: 1, TraceIDLo: 1, RootSpanID: 1,
		StartNS: 1_000_000_000, EndNS: 1_100_000_000, URI: "/r", Method: "GET"})
	if err := exp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}

	got := <-hits
	if got.path != "/otlp/v1/traces" {
		t.Errorf("path = %q, want /otlp/v1/traces", got.path)
	}
	if got.auth != "Basic dXNlcjp0b2tlbg==" {
		t.Errorf("Authorization = %q", got.auth)
	}
}

func spanNames(spans tracetest.SpanStubs) []string {
	out := make([]string, 0, len(spans))
	for _, s := range spans {
		out = append(out, s.Name)
	}

	return out
}

func TestExportQuerySpans(t *testing.T) {
	for _, raw := range []bool{false, true} {
		ctx := context.Background()
		sink := tracetest.NewInMemoryExporter()

		exp, err := newWith(ctx, Config{ServiceName: "php-test", RawQueries: raw}, sink)
		if err != nil {
			t.Fatalf("newWith: %v", err)
		}

		const rootID, funcID = uint64(0x10), uint64(0x20)
		exp.Export(&pipeline.Request{
			TraceIDHi: 1, TraceIDLo: 2, RootSpanID: rootID,
			StartNS: 1_000, EndNS: 9_000, URI: "/", Method: "GET",
			Spans: []pipeline.Span{
				{SpanID: funcID, ParentID: rootID, Func: "get_option", StartNS: 2_000, EndNS: 8_000},
				{SpanID: 0x30, ParentID: funcID, StartNS: 3_000, EndNS: 4_000, Depth: 5,
					Query: &pipeline.Query{Text: "SELECT v FROM o WHERE k = 'siteurl'"}},
				{SpanID: 0x40, ParentID: funcID, StartNS: 5_000, EndNS: 6_000,
					Query: &pipeline.Query{Text: "select * from t where id = ?", Prepared: true, StmtID: 3,
						Failed: true, Truncated: true}},
			},
		})
		if err := exp.ForceFlush(ctx); err != nil {
			t.Fatalf("ForceFlush: %v", err)
		}
		t.Cleanup(func() { _ = exp.Shutdown(ctx) })

		// Both queries are named after their operation.
		names := map[string]int{}
		for _, s := range sink.GetSpans() {
			names[s.Name]++
		}
		if names["SELECT"] != 2 || len(sink.GetSpans()) != 4 {
			t.Fatalf("raw=%v: spans %v, want GET /, get_option and two SELECT", raw, spanNames(sink.GetSpans()))
		}

		var plain, prepared tracetest.SpanStub
		for _, s := range sink.GetSpans() {
			switch s.SpanContext.SpanID().String() {
			case "0000000000000030":
				plain = s
			case "0000000000000040":
				prepared = s
			}
		}

		attrs := attrMap(plain)
		wantText := "SELECT v FROM o WHERE k = ?"
		if raw {
			wantText = "SELECT v FROM o WHERE k = 'siteurl'"
		}
		if attrs["db.query.text"] != wantText {
			t.Errorf("raw=%v: db.query.text = %q, want %q", raw, attrs["db.query.text"], wantText)
		}
		for k, want := range map[string]string{
			"db.system.name":      "mysql",
			"db.operation.name":   "SELECT",
			"php.mysqlnd.command": "query",
		} {
			if attrs[k] != want {
				t.Errorf("%s = %q, want %q", k, attrs[k], want)
			}
		}
		if plain.SpanKind.String() != "client" {
			t.Errorf("span kind = %s, want client", plain.SpanKind)
		}
		if got := plain.Parent.SpanID().String(); got != "0000000000000020" {
			t.Errorf("query parent = %s, want get_option", got)
		}

		pattrs := attrMap(prepared)
		if pattrs["php.mysqlnd.command"] != "stmt_execute" || pattrs["php.mysqlnd.stmt_id"] != "3" ||
			pattrs["php.db.query.truncated"] != "true" {
			t.Errorf("prepared attrs = %v", pattrs)
		}
		if prepared.Status.Code.String() != "Error" {
			t.Errorf("failed query status = %s, want Error", prepared.Status.Code)
		}
	}
}

func attrMap(s tracetest.SpanStub) map[string]string {
	m := map[string]string{}
	for _, kv := range s.Attributes {
		m[string(kv.Key)] = kv.Value.Emit()
	}

	return m
}

func TestExportMemcachedSpans(t *testing.T) {
	ctx := context.Background()
	sink := tracetest.NewInMemoryExporter()

	exp, err := newWith(ctx, Config{ServiceName: "php-test"}, sink)
	if err != nil {
		t.Fatalf("newWith: %v", err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(ctx) })

	const rootID = uint64(0x10)
	exp.Export(&pipeline.Request{
		TraceIDHi: 1, TraceIDLo: 2, RootSpanID: rootID,
		StartNS: 1_000, EndNS: 9_000, URI: "/", Method: "GET",
		Spans: []pipeline.Span{
			{SpanID: 0x30, ParentID: rootID, StartNS: 2_000, EndNS: 3_000, Depth: 4,
				Memcached: &pipeline.MemcachedCommand{Command: "get", Key: "a", Keys: 2, Hits: 1,
					ValueLength: 512, Return: 21}},
			{SpanID: 0x40, ParentID: rootID, StartNS: 4_000, EndNS: 5_000,
				Memcached: &pipeline.MemcachedCommand{Command: "set", Key: "b", Keys: 1,
					ValueLength: 64, Return: 0}},
			{SpanID: 0x50, ParentID: rootID, StartNS: 6_000, EndNS: 7_000,
				Memcached: &pipeline.MemcachedCommand{Command: "delete", Key: "c", Keys: 1,
					Return: 31, KeyTruncated: true}},
			// A miss is an answer, not an error.
			{SpanID: 0x60, ParentID: rootID, StartNS: 7_000, EndNS: 8_000,
				Memcached: &pipeline.MemcachedCommand{Command: "get", Key: "d", Keys: 1, Return: 16}},
		},
	})
	if err := exp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}

	byID := map[string]tracetest.SpanStub{}
	for _, s := range sink.GetSpans() {
		byID[s.SpanContext.SpanID().String()] = s
	}
	get, set, del, miss := byID["0000000000000030"], byID["0000000000000040"],
		byID["0000000000000050"], byID["0000000000000060"]

	if get.Name != "memcached get" || get.SpanKind.String() != "client" {
		t.Errorf("get: name %q kind %s", get.Name, get.SpanKind)
	}
	for k, want := range map[string]string{
		"db.system.name":             "memcached",
		"db.operation.name":          "get",
		"db.operation.batch.size":    "2",
		"db.response.status_code":    "END",
		"php.memcached.key":          "a",
		"php.memcached.key_count":    "2",
		"php.memcached.hits":         "1",
		"php.memcached.value_length": "512",
		"php.call.depth":             "4",
	} {
		if got := attrMap(get)[k]; got != want {
			t.Errorf("get %s = %q, want %q", k, got, want)
		}
	}

	if a := attrMap(set); a["php.memcached.value_length"] != "64" || a["php.memcached.key"] != "b" ||
		a["db.operation.name"] != "set" || a["php.memcached.hits"] != "" {
		t.Errorf("set attrs = %v", a)
	}
	if set.Status.Code.String() == "Error" {
		t.Error("successful set has error status")
	}

	if a := attrMap(del); a["php.memcached.key.truncated"] != "true" || a["php.memcached.value_length"] != "" {
		t.Errorf("delete attrs = %v", a)
	}
	if del.Status.Code.String() != "Error" || del.Status.Description != "libmemcached returned TIMEOUT" {
		t.Errorf("timed out delete status = %+v", del.Status)
	}
	if miss.Status.Code.String() == "Error" {
		t.Errorf("miss has error status")
	}
}

func TestExportHTTPSpans(t *testing.T) {
	for _, raw := range []bool{false, true} {
		ctx := context.Background()
		sink := tracetest.NewInMemoryExporter()

		exp, err := newWith(ctx, Config{ServiceName: "php-test", RawURLs: raw}, sink)
		if err != nil {
			t.Fatalf("newWith: %v", err)
		}
		t.Cleanup(func() { _ = exp.Shutdown(ctx) })

		const rootID = uint64(0x10)
		exp.Export(&pipeline.Request{
			TraceIDHi: 1, TraceIDLo: 2, RootSpanID: rootID,
			StartNS: 1_000, EndNS: 9_000, URI: "/", Method: "GET",
			Spans: []pipeline.Span{
				{SpanID: 0x30, ParentID: rootID, StartNS: 2_000, EndNS: 3_000, Depth: 6,
					HTTP: &pipeline.HTTPRequest{Method: "GET", Status: 200,
						URL: "https://user:pw@api.example.com/v1/items?token=abc&flag"}},
				{SpanID: 0x40, ParentID: rootID, StartNS: 4_000, EndNS: 5_000,
					HTTP: &pipeline.HTTPRequest{Method: "PROPFIND", Status: 503, Multi: true,
						URL: "dav.example.com:8080/x"}},
				{SpanID: 0x50, ParentID: rootID, StartNS: 6_000, EndNS: 7_000,
					HTTP: &pipeline.HTTPRequest{Method: "POST", Result: 28, URLTruncated: true,
						URL: "http://slow.example.com/"}},
			},
		})
		if err := exp.ForceFlush(ctx); err != nil {
			t.Fatalf("ForceFlush: %v", err)
		}

		byID := map[string]tracetest.SpanStub{}
		for _, s := range sink.GetSpans() {
			byID[s.SpanContext.SpanID().String()] = s
		}
		get, other, timeout := byID["0000000000000030"], byID["0000000000000040"], byID["0000000000000050"]

		if get.Name != "GET api.example.com" || get.SpanKind.String() != "client" {
			t.Errorf("get: name %q kind %s", get.Name, get.SpanKind)
		}
		wantURL := "https://REDACTED:REDACTED@api.example.com/v1/items?token=REDACTED&flag"
		if raw {
			wantURL = "https://REDACTED:REDACTED@api.example.com/v1/items?token=abc&flag"
		}
		for k, want := range map[string]string{
			"http.request.method":       "GET",
			"url.full":                  wantURL,
			"url.scheme":                "https",
			"server.address":            "api.example.com",
			"server.port":               "443",
			"http.response.status_code": "200",
			"php.call.depth":            "6",
		} {
			if got := attrMap(get)[k]; got != want {
				t.Errorf("raw=%v: get %s = %q, want %q", raw, k, got, want)
			}
		}
		if get.Status.Code.String() == "Error" || attrMap(get)["error.type"] != "" {
			t.Error("a 200 is reported as an error")
		}

		oa := attrMap(other)
		if other.Name != "PROPFIND dav.example.com" || oa["http.request.method"] != "_OTHER" ||
			oa["http.request.method_original"] != "PROPFIND" || oa["server.port"] != "8080" ||
			oa["url.scheme"] != "http" || oa["php.curl.multi"] != "true" || oa["error.type"] != "503" {
			t.Errorf("other: name %q attrs %v", other.Name, oa)
		}
		if other.Status.Code.String() != "Error" {
			t.Errorf("503 status = %s, want Error", other.Status.Code)
		}

		ta := attrMap(timeout)
		if ta["error.type"] != "CURLE_OPERATION_TIMEDOUT" || ta["php.http.url.truncated"] != "true" ||
			ta["http.response.status_code"] != "" {
			t.Errorf("timeout attrs = %v", ta)
		}
		if timeout.Status.Description != "CURLE_OPERATION_TIMEDOUT" {
			t.Errorf("timeout status = %+v", timeout.Status)
		}
	}
}

func TestExportRequestURI(t *testing.T) {
	for _, raw := range []bool{false, true} {
		ctx := context.Background()
		sink := tracetest.NewInMemoryExporter()

		exp, err := newWith(ctx, Config{ServiceName: "php-test", RawRequestQuery: raw}, sink)
		if err != nil {
			t.Fatalf("newWith: %v", err)
		}
		t.Cleanup(func() { _ = exp.Shutdown(ctx) })

		exp.Export(&pipeline.Request{
			TraceIDHi: 1, TraceIDLo: 2, RootSpanID: 0x10,
			StartNS: 1_000, EndNS: 9_000, URI: "/index.php", Method: "GET",
			RequestURI: "/todos?page=2&q=secret", RequestURITruncated: true,
		})
		if err := exp.ForceFlush(ctx); err != nil {
			t.Fatalf("ForceFlush: %v", err)
		}

		spans := sink.GetSpans()
		if len(spans) != 1 || spans[0].Name != "GET /todos" {
			t.Fatalf("spans = %v", spanNames(spans))
		}
		a := attrMap(spans[0])
		query := "page=REDACTED&q=REDACTED"
		if raw {
			query = "page=2&q=secret"
		}
		if a["url.path"] != "/todos" || a["url.query"] != query ||
			a["php.sapi.request_uri"] != "/index.php" || a["php.request_uri.truncated"] != "true" {
			t.Errorf("raw=%v attributes = %v", raw, a)
		}
	}
}

// Requests of processes in different containers are exported under
// different resources, each the configured one plus the process' attributes.
func TestExportProcessResources(t *testing.T) {
	ctx := context.Background()
	sink := tracetest.NewInMemoryExporter()

	byPID := map[uint32][]attribute.KeyValue{
		1: {attribute.String("container.id", "aaa"), attribute.String("k8s.pod.uid", "pod-a")},
		2: {attribute.String("container.id", "bbb")},
	}
	exp, err := newWith(ctx, Config{
		ServiceName:       "php-test",
		ProcessAttributes: func(pid uint32) []attribute.KeyValue { return byPID[pid] },
	}, sink)
	if err != nil {
		t.Fatalf("newWith: %v", err)
	}
	t.Cleanup(func() { _ = exp.Shutdown(ctx) })

	for i, pid := range []uint32{1, 2, 3, 1} {
		exp.Export(&pipeline.Request{PID: pid, TraceIDLo: uint64(i + 1), RootSpanID: uint64(i + 1),
			StartNS: 1, EndNS: 2, URI: "/", Method: "GET"})
	}
	if err := exp.ForceFlush(ctx); err != nil {
		t.Fatalf("ForceFlush: %v", err)
	}

	spans := sink.GetSpans()
	if len(spans) != 4 {
		t.Fatalf("got %d spans, want 4", len(spans))
	}
	for i, want := range []string{"aaa", "bbb", "", "aaa"} {
		res := spans[i].Resource
		got, _ := res.Set().Value("container.id")
		if got.AsString() != want {
			t.Errorf("span %d: container.id = %q, want %q", i, got.AsString(), want)
		}
		if name, _ := res.Set().Value("service.name"); name.AsString() != "php-test" {
			t.Errorf("span %d: service.name = %q", i, name.AsString())
		}
	}
	if spans[0].Resource != spans[3].Resource {
		t.Error("two requests of the same container got different resources")
	}
	if len(exp.providers) != 3 {
		t.Errorf("%d providers, want 3", len(exp.providers))
	}
}
