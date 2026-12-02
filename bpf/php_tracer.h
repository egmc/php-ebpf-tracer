/* SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause */
/* Copyright (c) 2026 egmc */
/*
 * Wire format shared between the eBPF program (bpf/php_tracer.bpf.c) and the
 * Go decoder (internal/event/event.go).
 *
 * IMPORTANT: every change here must be mirrored in event.go. The layout is
 * little-endian / natural alignment, and is asserted at runtime by comparing
 * the record sizes reported by the ring buffer against sizeFuncEvent /
 * sizeReqEvent.
 */
#ifndef __PHP_TRACER_H
#define __PHP_TRACER_H

#define MAX_FUNC_LEN    64
#define MAX_CLASS_LEN   64
#define MAX_FILE_LEN    128
#define MAX_URI_LEN     128
#define MAX_METHOD_LEN  16

/* Maximum PHP userland call depth we keep per-request state for. Deeper
 * frames are counted but produce no span. Must stay a power of two: the BPF
 * program masks indices with frame_idx() so the verifier can prove they are
 * in range without relying on how clang orders the bounds check. */
#define MAX_STACK_DEPTH 128
_Static_assert((MAX_STACK_DEPTH & (MAX_STACK_DEPTH - 1)) == 0,
	       "MAX_STACK_DEPTH must be a power of two");

/* Bytes of SQL text copied per query, NUL included. Must stay a power of two:
 * the copy length is masked with MAX_QUERY_LEN - 1 for the verifier. */
#define MAX_QUERY_LEN   1024
_Static_assert((MAX_QUERY_LEN & (MAX_QUERY_LEN - 1)) == 0,
	       "MAX_QUERY_LEN must be a power of two");

enum php_event_type {
	PHP_EV_REQ_START = 1,
	PHP_EV_REQ_END   = 2,
	PHP_EV_FUNC      = 3,
	PHP_EV_QUERY     = 4,
	PHP_EV_MEMCACHED = 5,
	PHP_EV_HTTP      = 6,
	PHP_EV_REQ_URI   = 7,
};

/* php_query_event.kind */
enum php_query_kind {
	PHP_Q_QUERY   = 1, /* mysqlnd conn_data::query: SQL sent and result header read */
	PHP_Q_PREPARE = 2, /* COM_STMT_PREPARE sent; carries the SQL, not a span */
	PHP_Q_EXECUTE = 3, /* COM_STMT_EXECUTE sent and result header read */
};

/* php_memcached_event.cmd: the libmemcached call the PHP memcached extension
 * made. The *_by_key and *_with_initial variants map to the same command. */
enum php_mc_cmd {
	PHP_MC_SET       = 1,
	PHP_MC_ADD       = 2,
	PHP_MC_REPLACE   = 3,
	PHP_MC_APPEND    = 4,
	PHP_MC_PREPEND   = 5,
	PHP_MC_CAS       = 6,
	PHP_MC_GET       = 7, /* mget plus the fetches of its results */
	PHP_MC_DELETE    = 8,
	PHP_MC_INCREMENT = 9,
	PHP_MC_DECREMENT = 10,
	PHP_MC_TOUCH     = 11,
};

/* Bytes of a memcached key copied, NUL included. memcached keys are at most
 * 250 bytes. Must stay a power of two, for the same reason as MAX_QUERY_LEN. */
#define MAX_MC_KEY_LEN  256
_Static_assert((MAX_MC_KEY_LEN & (MAX_MC_KEY_LEN - 1)) == 0,
	       "MAX_MC_KEY_LEN must be a power of two");

/* php_http_event.method: the method libcurl derives from the options, unless
 * CURLOPT_CUSTOMREQUEST names one. */
enum php_http_method {
	PHP_HTTP_GET  = 1,
	PHP_HTTP_POST = 2,
	PHP_HTTP_PUT  = 3,
	PHP_HTTP_HEAD = 4,
};

/* Bytes of the URL and of a custom request method copied, NUL included. */
#define MAX_HTTP_URL_LEN    512
#define MAX_HTTP_METHOD_LEN 16

/* php_http_event.flags */
#define PHP_HTTP_F_URL_TRUNCATED 0x01 /* the URL is longer than url[] */
#define PHP_HTTP_F_MULTI         0x02 /* run through a curl_multi handle */

/* Bytes of the REQUEST_URI server variable copied, NUL included. */
#define MAX_REQ_URI_LEN 512

/* Include paths: when any are set, only functions defined in a file starting
 * with one of up to MAX_INCLUDE_PATHS prefixes produce a span. Patterns are
 * NUL padded and always shorter than MAX_FILE_LEN, since the kernel reads at
 * most MAX_FILE_LEN-1 bytes of a path. */
#define MAX_INCLUDE_PATHS 8

/* hdr.flags */
#define PHP_EV_F_TRUNCATED 0x01 /* frames were dropped while this request ran */

/* 64 bytes, 8-byte aligned. */
struct php_ev_hdr {
	__u8  type;  /* enum php_event_type */
	__u8  flags;
	__u16 pad0;
	__u32 pid;   /* tgid */
	__u32 tid;   /* thread id */
	__u32 pad1;
	__u64 ts_start; /* CLOCK_MONOTONIC ns, as returned by bpf_ktime_get_ns() */
	__u64 ts_end;
	__u64 trace_id_hi;
	__u64 trace_id_lo;
	__u64 span_id;
	__u64 parent_span_id;
};

/* 328 bytes */
struct php_func_event {
	struct php_ev_hdr hdr;
	__s32 lineno;
	__u32 depth;
	char  func[MAX_FUNC_LEN];
	char  cls[MAX_CLASS_LEN];
	char  file[MAX_FILE_LEN];
};

/* 344 bytes */
struct php_req_event {
	struct php_ev_hdr hdr;
	__u32 dropped_frames;
	__u32 emitted_spans;
	char  file[MAX_FILE_LEN];
	char  uri[MAX_URI_LEN];
	char  method[MAX_METHOD_LEN];
};

/* 584 bytes. The REQUEST_URI the web server passed, as PHP registers it in
 * $_SERVER: the path the client asked for, while php_req_event.uri is only
 * what the SAPI made of it (the script name under php-fpm). */
struct php_req_uri_event {
	struct php_ev_hdr hdr;
	__u32 len;  /* full length of the value; more than fits in uri[] when cut */
	__u32 pad0;
	char  uri[MAX_REQ_URI_LEN];
};

/* 1112 bytes */
struct php_query_event {
	struct php_ev_hdr hdr;
	__u8  kind;      /* enum php_query_kind */
	__u8  failed;    /* mysqlnd returned FAIL */
	__u16 pad0;
	__u32 stmt_id;   /* PHP_Q_EXECUTE only */
	__u32 query_len; /* length passed to mysqlnd; more than fits in query[] when truncated */
	__u32 depth;     /* PHP call depth the query was issued at */
	__u64 conn;      /* MYSQLND_CONN_DATA *, pairs a prepare with its executes */
	char  query[MAX_QUERY_LEN];
};

/* 352 bytes */
struct php_memcached_event {
	struct php_ev_hdr hdr;
	__u8  cmd;       /* enum php_mc_cmd */
	__u8  pad0;
	__u16 rc;        /* memcached_return_t of the call */
	__u32 depth;     /* PHP call depth the command was issued at */
	__u32 key_len;   /* length passed to libmemcached; more than fits in key[] when truncated */
	__u32 nkeys;     /* keys requested: 1, or the number of keys of a multi get */
	__u32 hits;      /* PHP_MC_GET only: values returned */
	__u32 pad1;
	__u64 value_len; /* payload bytes sent, or for PHP_MC_GET received */
	char  key[MAX_MC_KEY_LEN]; /* first key of a multi get */
};

/* 608 bytes */
struct php_http_event {
	struct php_ev_hdr hdr;
	__u32 result;    /* CURLcode of the transfer */
	__u16 status;    /* HTTP status read through curl_easy_getinfo; 0 if PHP did not */
	__u8  method;    /* enum php_http_method */
	__u8  flags;     /* PHP_HTTP_F_* */
	__u32 depth;     /* PHP call depth the transfer was started at */
	__u32 pad0;
	char  custom_method[MAX_HTTP_METHOD_LEN]; /* CURLOPT_CUSTOMREQUEST */
	char  url[MAX_HTTP_URL_LEN];              /* CURLOPT_URL */
};

#endif /* __PHP_TRACER_H */
