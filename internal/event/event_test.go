package event

import (
	"encoding/binary"
	"testing"
)

// buildRecord lays out a record exactly the way the BPF program does, so a
// change to bpf/php_tracer.h that is not mirrored in event.go fails here.
func buildRecord(size int, typ uint8) []byte {
	raw := make([]byte, size)
	raw[offType] = typ
	raw[offFlags] = FlagTruncated
	binary.LittleEndian.PutUint32(raw[offPID:], 4242)
	binary.LittleEndian.PutUint32(raw[offTID:], 4243)
	binary.LittleEndian.PutUint64(raw[offTsStart:], 1_000)
	binary.LittleEndian.PutUint64(raw[offTsEnd:], 3_000)
	binary.LittleEndian.PutUint64(raw[offTraceIDHi:], 0xAABBCCDD11223344)
	binary.LittleEndian.PutUint64(raw[offTraceIDLo:], 0x5566778899AABBCC)
	binary.LittleEndian.PutUint64(raw[offSpanID:], 0xDEADBEEF)
	binary.LittleEndian.PutUint64(raw[offParentSpanID:], 0xFEEDFACE)

	return raw
}

func putCStr(raw []byte, off int, s string) {
	copy(raw[off:], s)
	raw[off+len(s)] = 0
}

func TestDecodeFunctionEvent(t *testing.T) {
	raw := buildRecord(sizeFuncEvent, TypeFunc)
	binary.LittleEndian.PutUint32(raw[offFuncLineno:], uint32(int32(41)))
	binary.LittleEndian.PutUint32(raw[offFuncDepth:], 3)
	putCStr(raw, offFuncName, "findAll")
	putCStr(raw, offFuncClass, "Repository")
	putCStr(raw, offFuncFile, "/app/index.php")

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if ev.Type != TypeFunc {
		t.Errorf("Type = %d", ev.Type)
	}
	if !ev.Truncated() {
		t.Error("Truncated = false, want true")
	}
	if ev.Key() != uint64(4242)<<32|4243 {
		t.Errorf("Key = %#x", ev.Key())
	}
	if ev.Lineno != 41 || ev.Depth != 3 {
		t.Errorf("Lineno/Depth = %d/%d", ev.Lineno, ev.Depth)
	}
	if ev.Func != "findAll" || ev.Class != "Repository" || ev.File != "/app/index.php" {
		t.Errorf("strings = %q %q %q", ev.Func, ev.Class, ev.File)
	}
	if ev.TsEnd-ev.TsStart != 2_000 {
		t.Errorf("duration = %d", ev.TsEnd-ev.TsStart)
	}
}

func TestDecodeRequestEvent(t *testing.T) {
	raw := buildRecord(sizeReqEvent, TypeReqEnd)
	binary.LittleEndian.PutUint32(raw[offReqDropped:], 7)
	binary.LittleEndian.PutUint32(raw[offReqEmitted:], 99)
	putCStr(raw, offReqFile, "/app/index.php")
	putCStr(raw, offReqURI, "/slow?x=1")
	putCStr(raw, offReqMethod, "GET")

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}

	if ev.DroppedFrames != 7 || ev.EmittedSpans != 99 {
		t.Errorf("counters = %d/%d", ev.DroppedFrames, ev.EmittedSpans)
	}
	if ev.URI != "/slow?x=1" || ev.Method != "GET" || ev.File != "/app/index.php" {
		t.Errorf("strings = %q %q %q", ev.URI, ev.Method, ev.File)
	}
}

func TestDecodeRejectsBadRecords(t *testing.T) {
	var ev Event

	if err := ev.Decode(make([]byte, 8)); err == nil {
		t.Error("short header accepted")
	}
	if err := ev.Decode(buildRecord(sizeHdr, TypeFunc)); err == nil {
		t.Error("truncated function record accepted")
	}
	if err := ev.Decode(buildRecord(sizeReqEvent, 99)); err == nil {
		t.Error("unknown event type accepted")
	}
}

// A NUL-terminated string that exactly fills its field must not overrun.
func TestDecodeFullWidthString(t *testing.T) {
	raw := buildRecord(sizeFuncEvent, TypeFunc)
	name := make([]byte, offFuncClass-offFuncName)
	for i := range name {
		name[i] = 'a'
	}
	copy(raw[offFuncName:], name)

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if len(ev.Func) != len(name) {
		t.Errorf("len(Func) = %d, want %d", len(ev.Func), len(name))
	}
}

func TestDecodeQueryEvent(t *testing.T) {
	raw := buildRecord(sizeQueryEvent, TypeQuery)
	raw[offQueryKind] = QueryKindExecute
	raw[offQueryFailed] = 1
	binary.LittleEndian.PutUint32(raw[offQueryStmtID:], 3)
	binary.LittleEndian.PutUint32(raw[offQueryLen:], 8)
	binary.LittleEndian.PutUint32(raw[offQueryDepth:], 12)
	binary.LittleEndian.PutUint64(raw[offQueryConn:], 0x7f0000001000)
	// Garbage past the terminator must not leak into the text.
	copy(raw[offQueryText:], "SELECT 1\x00junk")

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if ev.QueryKind != QueryKindExecute || !ev.Failed || ev.StmtID != 3 || ev.Depth != 12 {
		t.Errorf("fields = kind %d failed %v stmt %d depth %d", ev.QueryKind, ev.Failed, ev.StmtID, ev.Depth)
	}
	if ev.Conn != 0x7f0000001000 {
		t.Errorf("Conn = %#x", ev.Conn)
	}
	if ev.Query != "SELECT 1" || ev.QueryLen != 8 {
		t.Errorf("Query = %q (len %d)", ev.Query, ev.QueryLen)
	}
}

func TestDecodeQueryEventStopsAtQueryLen(t *testing.T) {
	raw := buildRecord(sizeQueryEvent, TypeQuery)
	raw[offQueryKind] = QueryKindQuery
	binary.LittleEndian.PutUint32(raw[offQueryLen:], 6)
	// Uninitialised ring buffer memory: no terminator right after the text.
	copy(raw[offQueryText:], "SELECTxxxxxxxx")

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if ev.Query != "SELECT" {
		t.Errorf("Query = %q, want SELECT", ev.Query)
	}
}

func TestDecodeMemcachedEvent(t *testing.T) {
	raw := buildRecord(sizeMCEvent, TypeMemcached)
	raw[offMCCmd] = MemcachedGet
	binary.LittleEndian.PutUint16(raw[offMCRC:], 16)
	binary.LittleEndian.PutUint32(raw[offMCDepth:], 5)
	binary.LittleEndian.PutUint32(raw[offMCKeyLen:], 8)
	binary.LittleEndian.PutUint32(raw[offMCNKeys:], 3)
	binary.LittleEndian.PutUint32(raw[offMCHits:], 2)
	binary.LittleEndian.PutUint64(raw[offMCValueLen:], 1<<33)
	// The key is length delimited: what follows it is not part of it.
	copy(raw[offMCKey:], "user:42\x00junk")
	raw[offMCKey+7] = ':'

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if ev.MCCommand != MemcachedGet || ev.MCReturn != 16 || ev.Depth != 5 {
		t.Errorf("fields = cmd %d rc %d depth %d", ev.MCCommand, ev.MCReturn, ev.Depth)
	}
	if ev.MCKey != "user:42:" || ev.MCKeyLen != 8 {
		t.Errorf("MCKey = %q (len %d)", ev.MCKey, ev.MCKeyLen)
	}
	if ev.MCKeys != 3 || ev.MCHits != 2 || ev.MCValueLen != 1<<33 {
		t.Errorf("counts = keys %d hits %d value %d", ev.MCKeys, ev.MCHits, ev.MCValueLen)
	}
	if err := ev.Decode(raw[:sizeMCEvent-1]); err == nil {
		t.Error("short memcached record accepted")
	}
}

func TestDecodeHTTPEvent(t *testing.T) {
	raw := buildRecord(sizeHTTPEvent, TypeHTTP)
	binary.LittleEndian.PutUint32(raw[offHTTPResult:], 28)
	binary.LittleEndian.PutUint16(raw[offHTTPStatus:], 503)
	raw[offHTTPMethod] = HTTPPost
	raw[offHTTPFlags] = HTTPFlagURLTruncated | HTTPFlagMulti
	binary.LittleEndian.PutUint32(raw[offHTTPDepth:], 9)
	putCStr(raw, offHTTPCustom, "PATCH")
	// A URL that fills its buffer has no terminator.
	url := make([]byte, MaxHTTPURLLen)
	for i := range url {
		url[i] = 'u'
	}
	copy(raw[offHTTPURL:], url)

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if ev.HTTPResult != 28 || ev.HTTPStatus != 503 || ev.HTTPMethod != HTTPPost || ev.Depth != 9 {
		t.Errorf("fields = result %d status %d method %d depth %d", ev.HTTPResult, ev.HTTPStatus, ev.HTTPMethod, ev.Depth)
	}
	if ev.HTTPFlags != HTTPFlagURLTruncated|HTTPFlagMulti || ev.HTTPCustomMethod != "PATCH" {
		t.Errorf("flags %#x custom %q", ev.HTTPFlags, ev.HTTPCustomMethod)
	}
	if len(ev.HTTPURL) != MaxHTTPURLLen {
		t.Errorf("len(HTTPURL) = %d", len(ev.HTTPURL))
	}
	if err := ev.Decode(raw[:sizeHTTPEvent-1]); err == nil {
		t.Error("short HTTP record accepted")
	}
}

func TestDecodeRequestURIEvent(t *testing.T) {
	raw := buildRecord(sizeReqURIEvent, TypeReqURI)
	binary.LittleEndian.PutUint32(raw[offReqURILen:], 700)
	putCStr(raw, offReqURIText, "/todos/3/toggle?page=2")

	var ev Event
	if err := ev.Decode(raw); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if ev.RequestURI != "/todos/3/toggle?page=2" || ev.RequestURILen != 700 {
		t.Errorf("RequestURI %q len %d", ev.RequestURI, ev.RequestURILen)
	}
	if err := ev.Decode(raw[:sizeReqURIEvent-1]); err == nil {
		t.Error("short request URI record accepted")
	}
}
