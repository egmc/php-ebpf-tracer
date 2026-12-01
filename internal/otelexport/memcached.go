package otelexport

import (
	"strconv"

	"go.opentelemetry.io/otel/attribute"

	"github.com/egmc/php-ebpf-tracer/internal/pipeline"
)

// memcachedReturns names memcached_return_t, in the order of
// libmemcached-1.0/types/return.h, without the MEMCACHED_ prefix.
var memcachedReturns = [...]string{
	"SUCCESS", "FAILURE", "HOST_LOOKUP_FAILURE", "CONNECTION_FAILURE",
	"CONNECTION_BIND_FAILURE", "WRITE_FAILURE", "READ_FAILURE",
	"UNKNOWN_READ_FAILURE", "PROTOCOL_ERROR", "CLIENT_ERROR", "SERVER_ERROR",
	"ERROR", "DATA_EXISTS", "DATA_DOES_NOT_EXIST", "NOTSTORED", "STORED",
	"NOTFOUND", "MEMORY_ALLOCATION_FAILURE", "PARTIAL_READ", "SOME_ERRORS",
	"NO_SERVERS", "END", "DELETED", "VALUE", "STAT", "ITEM", "ERRNO",
	"FAIL_UNIX_SOCKET", "NOT_SUPPORTED", "NO_KEY_PROVIDED",
	"FETCH_NOTFINISHED", "TIMEOUT", "BUFFERED", "BAD_KEY_PROVIDED",
	"INVALID_HOST_PROTOCOL", "SERVER_MARKED_DEAD", "UNKNOWN_STAT_KEY", "E2BIG",
	"INVALID_ARGUMENTS", "KEY_TOO_BIG", "AUTH_PROBLEM", "AUTH_FAILURE",
	"AUTH_CONTINUE", "PARSE_ERROR", "PARSE_USER_ERROR", "DEPRECATED",
	"IN_PROGRESS", "SERVER_TEMPORARILY_DISABLED",
	"SERVER_MEMORY_ALLOCATION_FAILURE",
}

// Return codes that mean the command did what was asked, or that the item
// was not in the state it required, which is an answer rather than a fault:
// a miss, an add of a key that exists, a cas that lost the race.
var memcachedOK = map[uint16]bool{
	0:  true, // SUCCESS
	12: true, // DATA_EXISTS
	14: true, // NOTSTORED
	15: true, // STORED
	16: true, // NOTFOUND
	21: true, // END
	22: true, // DELETED
	23: true, // VALUE
	24: true, // STAT
	25: true, // ITEM
	32: true, // BUFFERED
}

func memcachedReturnName(rc uint16) string {
	if int(rc) < len(memcachedReturns) {
		return memcachedReturns[rc]
	}

	return strconv.Itoa(int(rc))
}

func memcachedFailed(rc uint16) bool { return !memcachedOK[rc] }

// memcachedNameAndAttributes describes a memcached command following the OTel
// database conventions, which have no attributes of their own for memcached
// beyond the system name.
func memcachedNameAndAttributes(s *pipeline.Span) (string, []attribute.KeyValue) {
	m := s.Memcached
	attrs := []attribute.KeyValue{
		attribute.String("db.system.name", "memcached"),
		attribute.String("db.system", "memcached"),
		attribute.String("db.operation.name", m.Command),
		attribute.String("db.response.status_code", memcachedReturnName(m.Return)),
		attribute.Int("php.call.depth", int(s.Depth)),
		attribute.String("php.memcached.key", m.Key),
	}
	if m.KeyTruncated {
		attrs = append(attrs, attribute.Bool("php.memcached.key.truncated", true))
	}

	switch m.Command {
	case "get":
		attrs = append(attrs,
			attribute.Int64("php.memcached.key_count", int64(m.Keys)),
			attribute.Int64("php.memcached.hits", int64(m.Hits)),
			attribute.Int64("php.memcached.value_length", int64(m.ValueLength)))
		if m.Keys > 1 {
			attrs = append(attrs, attribute.Int64("db.operation.batch.size", int64(m.Keys)))
		}
	case "set", "add", "replace", "append", "prepend", "cas":
		attrs = append(attrs, attribute.Int64("php.memcached.value_length", int64(m.ValueLength)))
	}

	return "memcached " + m.Command, attrs
}
