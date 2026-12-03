// SPDX-License-Identifier: GPL-2.0-only OR BSD-2-Clause
// Copyright (c) 2026 egmc
/*
 * php_tracer.bpf.c -- USDT based auto-instrumentation for PHP.
 *
 * Attaches to the DTrace/USDT markers that php is compiled with when built
 * using --enable-dtrace (see Zend/zend_dtrace.d in php-src):
 *
 *   php:request__startup(char *request_file, char *request_uri, char *request_method)
 *   php:request__shutdown(char *request_file, char *request_uri, char *request_method)
 *   php:function__entry(char *function_name, char *request_file, int lineno,
 *                       char *classname, char *scope)
 *   php:function__return(char *function_name, char *request_file, int lineno,
 *                        char *classname, char *scope)
 *
 * A per-(tgid,tid) shadow stack turns the entry/return pairs into finished
 * spans, so userspace only ever sees completed spans with both timestamps.
 * Only the return probe pushes to the ring buffer, which halves the number of
 * records compared to forwarding raw entry/return events.
 *
 * No CO-RE relocations are used, so this object loads on kernels without BTF.
 */
#include <stdbool.h>
#include <linux/types.h>
#include <linux/bpf.h>
#include <linux/ptrace.h>

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/usdt.bpf.h>

#include "php_tracer.h"

/* GPL-compatible, as the kernel requires for bpf_probe_read_user(). */
char LICENSE[] SEC("license") = "Dual BSD/GPL";

/* Index into php_req_state.frames. The barrier keeps clang from dropping the
 * mask: after a `d >= MAX_STACK_DEPTH` check it knows the mask is a no-op and
 * clang 21 then derives d - 1 from a register whose bounds the verifier has
 * lost, which the verifier rejects as an unbounded map access. */
static __always_inline __u32 frame_idx(__u32 d)
{
	barrier_var(d);
	return d & (MAX_STACK_DEPTH - 1);
}

/*
 * Configuration, populated from Go via Module.InitGlobalVariable() before the
 * object is loaded.
 */
const volatile __u32 targ_pid        = 0; /* 0 = every process */
const volatile __u32 max_depth       = 32; /* only emit spans shallower than this */
const volatile __u64 min_func_ns     = 0; /* drop function spans faster than this */
const volatile __u8  trace_functions = 1; /* 0 = request spans only */

/* Include paths, see MAX_INCLUDE_PATHS. Only the first n_include_paths slots
 * are used; 0 means every file is traced. */
const volatile __u32 n_include_paths = 0;
const volatile char  include_paths[MAX_INCLUDE_PATHS][MAX_FILE_LEN] = {};

struct php_frame {
	__u64 start_ns; /* 0 == frame is not reported as a span */
	/* The frame's own span when it is reported, otherwise the span of its
	 * nearest reported ancestor (or the root), so callees always find the
	 * right parent in frames[d-1]. */
	__u64 span_id;
};

struct php_req_state {
	__u64 start_ns;
	__u64 trace_id_hi;
	__u64 trace_id_lo;
	__u64 root_span_id;
	__u32 depth;   /* current call depth, may exceed MAX_STACK_DEPTH */
	__u32 dropped; /* frames/records lost for this request */
	__u32 emitted;
	__u8  flags;
	__u8  pad[7];
	struct php_frame frames[MAX_STACK_DEPTH];
};

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 24); /* 16 MiB */
} events SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);   /* bpf_get_current_pid_tgid() */
	__type(value, struct php_req_state);
} requests SEC(".maps");

/* struct php_req_state is far too large for the 512 byte BPF stack, so new
 * entries are staged in a per-CPU scratch slot before being inserted. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct php_req_state);
} state_scratch SEC(".maps");

static __always_inline __u64 rand_u64(void)
{
	__u64 hi = bpf_get_prandom_u32();
	__u64 lo = bpf_get_prandom_u32();

	return (hi << 32) | lo;
}

/* USDT arguments are char* into the traced process' address space. */
#define READ_USTR(dst, uptr)                                                   \
	do {                                                                   \
		(dst)[0] = '\0';                                               \
		if (uptr)                                                      \
			bpf_probe_read_user_str((dst), sizeof(dst),            \
						(const void *)(unsigned long)(uptr)); \
	} while (0)

/* Reports whether s starts with pat. pat is NUL padded, or unterminated when
 * it fills all len bytes. Stops at the first mismatch, so the bytes of s past
 * its own terminator are never compared against a live pattern byte. */
static __always_inline bool has_prefix(const char *s, const volatile char *pat,
				       int len)
{
	for (int i = 0; i < len; i++) {
		char c = pat[i];

		if (!c)
			return true;
		if (s[i] != c)
			return false;
	}

	return true;
}

/* Reports whether func is "main", the name PHP gives to the top-level code of
 * a script. Besides the entry script, which the request span already covers,
 * that is every include/require, which in practice is mostly class files
 * pulled in by the autoloader. */
static __always_inline bool is_main(long func)
{
	/* One byte longer than "main" + NUL, so a longer name that the read
	 * truncates to "main" does not also return 5. */
	char name[6];

	if (!func ||
	    bpf_probe_read_user_str(name, sizeof(name),
				    (const void *)(unsigned long)func) != 5)
		return false;

	return name[0] == 'm' && name[1] == 'a' && name[2] == 'i' && name[3] == 'n';
}

/* Reports whether a function defined in file should produce a span. */
static __always_inline bool path_included(long file)
{
	char path[MAX_FILE_LEN];

	if (!n_include_paths)
		return true;
	if (!file ||
	    bpf_probe_read_user_str(path, sizeof(path),
				    (const void *)(unsigned long)file) <= 1)
		return false;

	for (__u32 r = 0; r < MAX_INCLUDE_PATHS && r < n_include_paths; r++)
		if (has_prefix(path, include_paths[r], MAX_FILE_LEN))
			return true;

	return false;
}

/* memcached state, see the end of the file. */
static __always_inline void mc_request_end(__u64 id, struct php_req_state *st);

static __always_inline void fill_hdr(struct php_ev_hdr *h, __u8 type, __u64 id,
				     const struct php_req_state *st)
{
	h->type = type;
	h->flags = st->flags;
	h->pad0 = 0;
	h->pid = id >> 32;
	h->tid = (__u32)id;
	h->pad1 = 0;
	h->trace_id_hi = st->trace_id_hi;
	h->trace_id_lo = st->trace_id_lo;
}

/* Starts a request: file, uri and method are char * in the traced process
 * (SG(request_info).path_translated, request_uri and request_method), any
 * of which may be 0. */
static __always_inline int request_start(__u64 id, long file, long uri, long method)
{
	__u32 tgid = id >> 32;
	__u32 zero = 0;
	struct php_req_state *st;
	struct php_req_event *e;

	if (targ_pid && tgid != targ_pid)
		return 0;

	mc_request_end(id, NULL);

	st = bpf_map_lookup_elem(&state_scratch, &zero);
	if (!st)
		return 0;

	/* frames[] is left as-is: depth == 0 means nothing in it is live. */
	st->start_ns = bpf_ktime_get_ns();
	st->trace_id_hi = rand_u64();
	st->trace_id_lo = rand_u64();
	st->root_span_id = rand_u64();
	st->depth = 0;
	st->dropped = 0;
	st->emitted = 0;
	st->flags = 0;

	if (bpf_map_update_elem(&requests, &id, st, BPF_ANY))
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	fill_hdr(&e->hdr, PHP_EV_REQ_START, id, st);
	e->hdr.ts_start = st->start_ns;
	e->hdr.ts_end = 0;
	e->hdr.span_id = st->root_span_id;
	e->hdr.parent_span_id = 0;
	e->dropped_frames = 0;
	e->emitted_spans = 0;
	READ_USTR(e->file, file);
	READ_USTR(e->uri, uri);
	READ_USTR(e->method, method);
	bpf_ringbuf_submit(e, 0);

	return 0;
}

/* Ends the request request_start began, with the same arguments. */
static __always_inline int request_end(__u64 id, long file, long uri, long method)
{
	__u64 now = bpf_ktime_get_ns();
	struct php_req_state *st;
	struct php_req_event *e;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		return 0;

	/* Frames still open at shutdown mean php bailed out (zend_bailout /
	 * fatal error) and the matching function__return markers never fired.
	 * Their children were already emitted and become orphans that the
	 * aggregator re-parents onto the root span. */
	if (st->depth)
		st->flags |= PHP_EV_F_TRUNCATED;

	/* Before the request record, which makes userspace finish the trace. */
	mc_request_end(id, st);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (e) {
		fill_hdr(&e->hdr, PHP_EV_REQ_END, id, st);
		e->hdr.ts_start = st->start_ns;
		e->hdr.ts_end = now;
		e->hdr.span_id = st->root_span_id;
		e->hdr.parent_span_id = 0;
		e->dropped_frames = st->dropped + st->depth;
		e->emitted_spans = st->emitted;
		READ_USTR(e->file, file);
		READ_USTR(e->uri, uri);
		READ_USTR(e->method, method);
		bpf_ringbuf_submit(e, 0);
	}

	bpf_map_delete_elem(&requests, &id);

	return 0;
}

SEC("usdt")
int BPF_USDT(usdt_request_startup, long file, long uri, long method)
{
	return request_start(bpf_get_current_pid_tgid(), file, uri, method);
}

SEC("usdt")
int BPF_USDT(usdt_request_shutdown, long file, long uri, long method)
{
	return request_end(bpf_get_current_pid_tgid(), file, uri, method);
}

/*
 * The same two events for a PHP built without --enable-dtrace, such as the
 * official Docker images: uprobes on php_request_startup() and
 * php_request_shutdown(), which the markers sit at the top of.
 *
 * The markers pass three fields of SG(request_info), which the SAPI fills
 * before starting the request. Without them they are read from sapi_globals
 * (non-ZTS builds), whose address is the probed function's plus the distance
 * between the two in the file, handed over as the BPF cookie. Kernels without
 * cookies (< 5.15) leave the three empty; the REQUEST_URI probe still names
 * the span.
 */
extern const _Bool LINUX_HAS_BPF_COOKIE __kconfig;

/* struct _sapi_globals_struct starts with void *server_context followed by
 * sapi_request_info, whose leading fields have not moved since PHP 5:
 * request_method, query_string, cookie_data, content_length, path_translated,
 * request_uri. */
#define SG_REQUEST_METHOD_OFF   (8 + 0)
#define SG_PATH_TRANSLATED_OFF  (8 + 32)
#define SG_REQUEST_URI_OFF      (8 + 40)

static __always_inline void sapi_request_info(struct pt_regs *ctx, long *file,
					      long *uri, long *method)
{
	__s64 delta;
	__u64 sg;

	*file = *uri = *method = 0;
	if (!LINUX_HAS_BPF_COOKIE)
		return;
	delta = (__s64)bpf_get_attach_cookie(ctx);
	if (!delta)
		return;
	/* At a uprobe the instruction pointer is the probed address. */
	sg = PT_REGS_IP(ctx) + delta;
	bpf_probe_read_user(method, sizeof(*method), (const void *)(sg + SG_REQUEST_METHOD_OFF));
	bpf_probe_read_user(file, sizeof(*file), (const void *)(sg + SG_PATH_TRANSLATED_OFF));
	bpf_probe_read_user(uri, sizeof(*uri), (const void *)(sg + SG_REQUEST_URI_OFF));
}

SEC("uprobe")
int BPF_UPROBE(uprobe_request_startup)
{
	long file, uri, method;

	sapi_request_info(ctx, &file, &uri, &method);

	return request_start(bpf_get_current_pid_tgid(), file, uri, method);
}

SEC("uprobe")
int BPF_UPROBE(uprobe_request_shutdown)
{
	long file, uri, method;

	sapi_request_info(ctx, &file, &uri, &method);

	return request_end(bpf_get_current_pid_tgid(), file, uri, method);
}

/*
 * php_register_variable_ex(const char *var, zval *val, zval *track_vars_array)
 * is how every SAPI fills $_SERVER from what the web server passed: php-fpm
 * for each FastCGI parameter, mod_php for each entry of the Apache
 * environment. Its REQUEST_URI is the path the client asked for, which the
 * request__startup marker does not give: under php-fpm its URI is the script
 * name, /index.php for a front controller. (The callers go through
 * php_register_variable_safe, which distributions build inlined.)
 *
 * $_SERVER is only built when the script uses it (auto_globals_jit), which
 * every framework does. $_GET, $_POST and $_COOKIE go through the same
 * function, so a client can send a parameter named REQUEST_URI:
 *  - $_GET and urlencoded $_POST are parsed into an array on the stack of the
 *    parser, which is skipped. $_SERVER lives in the PHP globals;
 *  - every other REQUEST_URI is reported, and userspace keeps the last one.
 *    Request parameters are all parsed at startup, before the script can
 *    build $_SERVER, so the server's value wins whenever there is one.
 */
#define REQ_URI_NAME     "REQUEST_URI"
#define REQ_URI_NAME_LEN sizeof(REQ_URI_NAME) /* NUL included */

/* zval and zend_string layout, unchanged since PHP 7.0. */
#define ZVAL_TYPE_OFF  8  /* zval.u1.type_info; its low byte is the type */
#define IS_STRING      6
#define ZSTR_LEN_OFF   16 /* zend_string.len, after gc and h */
#define ZSTR_VAL_OFF   24 /* zend_string.val, always NUL terminated */

/* How far above the stack pointer an address still counts as the stack of
 * the caller chain. */
#define CALLER_STACK_SPAN (1 << 20)

SEC("uprobe")
int BPF_UPROBE(uprobe_register_variable, const char *var, const void *val,
	       const void *track_vars_array)
{
	__u64 id = bpf_get_current_pid_tgid();
	/* One byte longer than the name, so a longer name cut to it does not
	 * also read REQ_URI_NAME_LEN bytes. */
	char name[REQ_URI_NAME_LEN + 1];
	struct php_req_state *st;
	struct php_req_uri_event *e;
	__u64 sp = PT_REGS_SP(ctx);
	__u64 arr = (__u64)track_vars_array;
	const char *str;
	__u32 type = 0;
	__u64 len = 0;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st || !val)
		return 0;

	if (!var ||
	    bpf_probe_read_user_str(name, sizeof(name), var) != REQ_URI_NAME_LEN)
		return 0;
	for (int i = 0; i < REQ_URI_NAME_LEN - 1; i++)
		if (name[i] != REQ_URI_NAME[i])
			return 0;

	if (arr >= sp && arr - sp < CALLER_STACK_SPAN)
		return 0;

	if (bpf_probe_read_user(&type, sizeof(type), val + ZVAL_TYPE_OFF) ||
	    (type & 0xff) != IS_STRING)
		return 0;
	if (bpf_probe_read_user(&str, sizeof(str), val) || !str)
		return 0;
	bpf_probe_read_user(&len, sizeof(len), str + ZSTR_LEN_OFF);

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return 0;

	fill_hdr(&e->hdr, PHP_EV_REQ_URI, id, st);
	e->hdr.ts_start = 0;
	e->hdr.ts_end = 0;
	e->hdr.span_id = st->root_span_id;
	e->hdr.parent_span_id = 0;
	e->len = len > 0xffffffff ? 0xffffffff : (__u32)len;
	e->pad0 = 0;
	READ_USTR(e->uri, (unsigned long)(str + ZSTR_VAL_OFF));
	bpf_ringbuf_submit(e, 0);

	return 0;
}

SEC("usdt")
int BPF_USDT(usdt_function_entry, long func_name, long req_file, long lineno,
	     long classname, long scope)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_req_state *st;
	struct php_frame *f;
	__u32 d;

	if (!trace_functions)
		return 0;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		return 0;

	d = st->depth;
	st->depth = d + 1;

	if (d >= MAX_STACK_DEPTH) {
		/* Too deep to track; the matching return decrements depth back
		 * into range so the shadow stack stays aligned. */
		st->dropped++;
		st->flags |= PHP_EV_F_TRUNCATED;
		return 0;
	}

	f = &st->frames[frame_idx(d)];
	f->start_ns = 0;
	if (d >= max_depth)
		return 0;

	/* is_main first: it reads 6 bytes, path_included up to 128. */
	if (is_main(func_name) || !path_included(req_file)) {
		/* Not reported: callees attach to the nearest reported ancestor. */
		f->span_id = st->root_span_id;
		if (d > 0)
			f->span_id = st->frames[frame_idx(d - 1)].span_id;
		return 0;
	}

	f->span_id = rand_u64();
	/* Taken last so the matching above is not billed to the span. */
	f->start_ns = bpf_ktime_get_ns();

	return 0;
}

SEC("usdt")
int BPF_USDT(usdt_function_return, long func_name, long req_file, long lineno,
	     long classname, long scope)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	struct php_req_state *st;
	struct php_func_event *e;
	struct php_frame *f;
	__u64 parent;
	__u32 d;

	if (!trace_functions)
		return 0;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		return 0;

	d = st->depth;
	if (d == 0)
		return 0; /* unbalanced return, e.g. probes enabled mid-call */
	d--;
	st->depth = d;

	if (d >= MAX_STACK_DEPTH)
		return 0; /* frame was never recorded */

	f = &st->frames[frame_idx(d)];
	if (!f->start_ns)
		return 0; /* deeper than max_depth, main or outside the include paths */

	if (min_func_ns && now - f->start_ns < min_func_ns) {
		/* Cheap volume control. Any children already emitted lose
		 * their parent and get re-parented onto the root span. */
		return 0;
	}

	parent = st->root_span_id;
	if (d > 0)
		parent = st->frames[frame_idx(d - 1)].span_id;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		st->dropped++;
		st->flags |= PHP_EV_F_TRUNCATED;
		return 0;
	}

	fill_hdr(&e->hdr, PHP_EV_FUNC, id, st);
	e->hdr.ts_start = f->start_ns;
	e->hdr.ts_end = now;
	e->hdr.span_id = f->span_id;
	e->hdr.parent_span_id = parent;
	e->lineno = (__s32)lineno;
	e->depth = d;
	READ_USTR(e->func, func_name);
	READ_USTR(e->cls, classname);
	READ_USTR(e->file, req_file);
	st->emitted++;
	bpf_ringbuf_submit(e, 0);

	return 0;
}

/*
 * MySQL queries, from uprobes on mysqlnd. mysqlnd has no USDT markers and is
 * usually stripped, but it exports its method tables, so userspace resolves the
 * functions below from those tables and attaches to their file offsets:
 *
 *   conn_data::query(conn, const char *query, size_t len)
 *       mysqli_query, PDO::query/exec and emulated prepares. Returns once the
 *       result header has been read.
 *   command::stmt_prepare(conn, MYSQLND_CSTRING query)
 *   command::stmt_execute(conn, MYSQLND_CSTRING payload)
 *       Native prepared statements. Both only send the command; the payload of
 *       COM_STMT_EXECUTE starts with the 4 byte statement id.
 *   conn_data::query_read_result_set_header(conn, stmt)
 *       Reads the response, so its return ends an execute.
 *
 * A MYSQLND_CSTRING is a 16 byte struct and is passed in the second and third
 * argument registers on x86_64 and arm64.
 */

/* Query in flight on a thread, from the entry probe to the one that ends it. */
struct php_query_pending {
	__u64 start_ns;
	__u64 span_id;
	__u64 parent_span_id;
	__u64 conn;
	__u64 query; /* user pointer, read when the query ends */
	__u32 query_len;
	__u32 stmt_id;
	__u32 depth;
	__u8  kind;
	__u8  pad[3];
};

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64); /* bpf_get_current_pid_tgid() */
	__type(value, struct php_query_pending);
} queries SEC(".maps");

/* Returns the span a query issued now hangs under: the innermost frame on the
 * shadow stack. Frames below max_depth always carry a valid span_id, their own
 * or their nearest reported ancestor's; deeper ones are never written. */
static __always_inline __u64 current_parent(const struct php_req_state *st)
{
	__u32 d = st->depth;

	if (d > max_depth)
		d = max_depth;
	if (d > MAX_STACK_DEPTH)
		d = MAX_STACK_DEPTH;
	if (d == 0)
		return st->root_span_id;

	return st->frames[frame_idx(d - 1)].span_id;
}

/* Copies up to MAX_QUERY_LEN - 1 bytes of SQL. The text is length delimited,
 * not NUL terminated, so this cannot use bpf_probe_read_user_str. */
static __always_inline void read_query(char *dst, __u64 src, __u32 len)
{
	__u32 n = len;

	dst[0] = '\0';
	if (!src || !len)
		return;
	if (n > MAX_QUERY_LEN - 1)
		n = MAX_QUERY_LEN - 1;
	barrier_var(n);
	n &= MAX_QUERY_LEN - 1;
	if (bpf_probe_read_user(dst, n, (const void *)(unsigned long)src))
		n = 0;
	dst[n] = '\0';
}

static __always_inline void fill_query(struct php_query_event *e, __u64 id,
				       const struct php_req_state *st, __u8 kind)
{
	fill_hdr(&e->hdr, PHP_EV_QUERY, id, st);
	e->kind = kind;
	e->failed = 0;
	e->pad0 = 0;
	e->stmt_id = 0;
	e->query_len = 0;
	e->depth = st->depth;
	e->conn = 0;
}

static __always_inline int query_begin(__u8 kind, __u64 conn, __u64 query,
				       __u64 len, __u32 stmt_id)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_query_pending p = {};
	struct php_req_state *st;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		return 0; /* not inside a traced request */

	p.span_id = rand_u64();
	p.parent_span_id = current_parent(st);
	p.conn = conn;
	p.query = query;
	p.query_len = len > 0xffffffff ? 0xffffffff : (__u32)len;
	p.stmt_id = stmt_id;
	p.depth = st->depth;
	p.kind = kind;
	p.start_ns = bpf_ktime_get_ns();
	bpf_map_update_elem(&queries, &id, &p, BPF_ANY);

	return 0;
}

/* Ends the query in flight on this thread if it is of the given kind. */
static __always_inline int query_end(__u8 kind, bool failed)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	struct php_query_pending *p;
	struct php_query_event *e;
	struct php_req_state *st;

	p = bpf_map_lookup_elem(&queries, &id);
	if (!p || p->kind != kind)
		return 0;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		goto out;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		st->dropped++;
		st->flags |= PHP_EV_F_TRUNCATED;
		goto out;
	}

	fill_query(e, id, st, kind);
	e->hdr.ts_start = p->start_ns;
	e->hdr.ts_end = now;
	e->hdr.span_id = p->span_id;
	e->hdr.parent_span_id = p->parent_span_id;
	e->failed = failed;
	e->stmt_id = p->stmt_id;
	e->query_len = p->query_len;
	e->depth = p->depth;
	e->conn = p->conn;
	/* Still valid: the caller owns the buffer until the call returns. */
	read_query(e->query, p->query, p->query_len);
	st->emitted++;
	bpf_ringbuf_submit(e, 0);

out:
	bpf_map_delete_elem(&queries, &id);

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_conn_query, void *conn, const char *query, __u64 len)
{
	return query_begin(PHP_Q_QUERY, (__u64)conn, (__u64)query, len, 0);
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_conn_query, long ret)
{
	return query_end(PHP_Q_QUERY, ret != 0);
}

SEC("uprobe")
int BPF_UPROBE(uprobe_stmt_prepare, void *conn, const char *query, __u64 len)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_query_event *e;
	struct php_req_state *st;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		return 0;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		st->dropped++;
		st->flags |= PHP_EV_F_TRUNCATED;
		return 0;
	}

	fill_query(e, id, st, PHP_Q_PREPARE);
	e->hdr.ts_start = bpf_ktime_get_ns();
	e->hdr.ts_end = e->hdr.ts_start;
	e->hdr.span_id = 0;
	e->hdr.parent_span_id = 0;
	e->query_len = len > 0xffffffff ? 0xffffffff : (__u32)len;
	e->conn = (__u64)conn;
	read_query(e->query, (__u64)query, e->query_len);
	bpf_ringbuf_submit(e, 0);

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_stmt_execute, void *conn, const void *payload, __u64 len)
{
	__u32 stmt_id = 0;

	if (payload && len >= sizeof(stmt_id))
		bpf_probe_read_user(&stmt_id, sizeof(stmt_id), payload);

	return query_begin(PHP_Q_EXECUTE, (__u64)conn, 0, 0, stmt_id);
}

/* Sending failed: no response will be read for this execute. */
SEC("uretprobe")
int BPF_URETPROBE(uretprobe_stmt_execute, long ret)
{
	if (ret == 0)
		return 0;

	return query_end(PHP_Q_EXECUTE, true);
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_read_result_header, long ret)
{
	return query_end(PHP_Q_EXECUTE, ret != 0);
}

/*
 * memcached, from uprobes on libmemcached, which the PHP memcached extension
 * (pecl memcached) is built on. libmemcached exports its API, so userspace
 * attaches to the symbols below directly:
 *
 *   memcached_{set,add,replace,append,prepend}(memc, key, key_len, value, value_len, ...)
 *   memcached_cas(memc, key, key_len, value, value_len, ...)
 *   memcached_delete / touch / increment / decrement(memc, key, key_len, ...)
 *   memcached_{increment,decrement}_with_initial(memc, key, key_len, ...)
 *       and the *_by_key form of each, which takes a group key first:
 *       (memc, group_key, group_key_len, key, key_len, ...)
 *   memcached_get(memc, key, key_len, &value_len, &flags, &rc)
 *   memcached_get_by_key(memc, group_key, group_key_len, key, key_len, &value_len, &flags, &rc)
 *       Return the value; the extension's session handler uses them.
 *   memcached_mget(memc, keys, key_lengths, n)
 *   memcached_mget_by_key(memc, group_key, group_key_len, keys, key_lengths, n)
 *       Only send the request; the extension then calls
 *   memcached_fetch_result(memc, result, &rc)
 *       until it returns NULL, and memcached_result_length(result) for every
 *       value it converts. A get therefore lasts from mget to the last fetch.
 *
 * Several of these call each other (memcached_delete calls
 * memcached_delete_by_key, for one), so a thread counts the probed calls in
 * progress and only the outermost one starts and ends the command.
 */

/* Command in flight on a thread. */
struct php_mc_pending {
	__u64 start_ns;
	__u64 last_ns;   /* when the latest call of the command returned */
	__u64 span_id;
	__u64 parent_span_id;
	__u64 value_len;
	__u64 rc_ptr;    /* rc out-parameter of memcached_get or memcached_fetch_result */
	__u64 len_ptr;   /* value_len out-parameter of memcached_get */
	__u32 key_len;
	__u32 nkeys;
	__u32 hits;
	__u32 depth;
	__u32 nest;      /* probed calls in progress */
	__u16 rc;
	__u8  cmd;
	__u8  fetching;  /* PHP_MC_GET: mget returned, results are being fetched */
	char  key[MAX_MC_KEY_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64); /* bpf_get_current_pid_tgid() */
	__type(value, struct php_mc_pending);
} mc_pending SEC(".maps");

/* struct php_mc_pending does not fit comfortably on the BPF stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct php_mc_pending);
} mc_scratch SEC(".maps");

/* Argument n (7 or 8) at function entry, past the six that x86_64 passes in
 * registers: on the stack above the return address. arm64 passes eight in
 * x0-x7. */
static __always_inline __u64 uprobe_stack_arg(struct pt_regs *ctx, int n)
{
#if defined(__TARGET_ARCH_x86)
	__u64 v = 0;

	bpf_probe_read_user(&v, sizeof(v),
			    (const void *)(PT_REGS_SP(ctx) + 8 * (n - 6)));
	return v;
#elif defined(__TARGET_ARCH_arm64)
	return n == 7 ? __PT_REGS_CAST(ctx)->regs[6] : __PT_REGS_CAST(ctx)->regs[7];
#else
	return 0;
#endif
}

/* Copies up to MAX_MC_KEY_LEN - 1 bytes of a length delimited key. */
static __always_inline void read_mc_key(char *dst, __u64 src, __u32 len)
{
	__u32 n = len;

	dst[0] = '\0';
	if (!src || !len)
		return;
	if (n > MAX_MC_KEY_LEN - 1)
		n = MAX_MC_KEY_LEN - 1;
	barrier_var(n);
	n &= MAX_MC_KEY_LEN - 1;
	if (bpf_probe_read_user(dst, n, (const void *)(unsigned long)src))
		n = 0;
	dst[n] = '\0';
}

/* Sends a finished command to userspace. The caller deletes it afterwards. */
static __always_inline void mc_emit(__u64 id, struct php_req_state *st,
				    const struct php_mc_pending *p, __u64 end_ns)
{
	struct php_memcached_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		st->dropped++;
		st->flags |= PHP_EV_F_TRUNCATED;
		return;
	}

	fill_hdr(&e->hdr, PHP_EV_MEMCACHED, id, st);
	e->hdr.ts_start = p->start_ns;
	e->hdr.ts_end = end_ns;
	e->hdr.span_id = p->span_id;
	e->hdr.parent_span_id = p->parent_span_id;
	e->cmd = p->cmd;
	e->pad0 = 0;
	e->rc = p->rc;
	e->depth = p->depth;
	e->key_len = p->key_len;
	e->nkeys = p->nkeys;
	e->hits = p->hits;
	e->pad1 = 0;
	e->value_len = p->value_len;
	__builtin_memcpy(e->key, p->key, MAX_MC_KEY_LEN);
	st->emitted++;
	bpf_ringbuf_submit(e, 0);
}

/* Ends a get whose results were not fetched to the end, e.g. after
 * Memcached::getDelayed, as of the last call that belonged to it. Returns
 * whether nothing is in flight any more. */
static __always_inline bool mc_flush(__u64 id, struct php_req_state *st)
{
	struct php_mc_pending *p;

	p = bpf_map_lookup_elem(&mc_pending, &id);
	if (!p)
		return true;
	if (p->nest)
		return false;
	if (p->fetching && st)
		mc_emit(id, st, p, p->last_ns);
	bpf_map_delete_elem(&mc_pending, &id);

	return true;
}

/* Called at both ends of a request: reports a get still being fetched, and
 * drops whatever else is left, such as a command PHP bailed out of. */
static __always_inline void mc_request_end(__u64 id, struct php_req_state *st)
{
	if (!mc_flush(id, st))
		bpf_map_delete_elem(&mc_pending, &id);
}

static __always_inline int mc_begin_get(__u8 cmd, __u64 key, __u64 key_len,
					__u64 value_len, __u64 nkeys,
					__u64 len_ptr, __u64 rc_ptr)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_mc_pending *p;
	struct php_req_state *st;
	__u32 zero = 0;

	st = bpf_map_lookup_elem(&requests, &id);

	if (!mc_flush(id, st)) {
		/* Called from within a command in progress. */
		p = bpf_map_lookup_elem(&mc_pending, &id);
		if (p)
			p->nest++;
		return 0;
	}
	if (!st)
		return 0; /* not inside a traced request */

	p = bpf_map_lookup_elem(&mc_scratch, &zero);
	if (!p)
		return 0;

	p->span_id = rand_u64();
	p->parent_span_id = current_parent(st);
	p->value_len = value_len;
	p->rc_ptr = rc_ptr;
	p->len_ptr = len_ptr;
	p->key_len = key_len > 0xffffffff ? 0xffffffff : (__u32)key_len;
	p->nkeys = nkeys > 0xffffffff ? 0xffffffff : (__u32)nkeys;
	p->hits = 0;
	p->depth = st->depth;
	p->nest = 1;
	p->rc = 0;
	p->cmd = cmd;
	p->fetching = 0;
	/* The caller owns the key until the call returns, but a get is only
	 * reported after later calls, so copy it now. */
	read_mc_key(p->key, key, p->key_len);
	p->start_ns = bpf_ktime_get_ns();
	p->last_ns = p->start_ns;
	bpf_map_update_elem(&mc_pending, &id, p, BPF_ANY);

	return 0;
}

static __always_inline int mc_begin(__u8 cmd, __u64 key, __u64 key_len,
				    __u64 value_len, __u64 nkeys)
{
	return mc_begin_get(cmd, key, key_len, value_len, nkeys, 0, 0);
}

/* Return of any probed call other than memcached_fetch_result. */
static __always_inline int mc_return(long rc)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	struct php_mc_pending *p;
	struct php_req_state *st;

	p = bpf_map_lookup_elem(&mc_pending, &id);
	if (!p || !p->nest)
		return 0;
	if (--p->nest)
		return 0;

	p->last_ns = now;
	p->rc = (__u16)rc;
	if (p->cmd == PHP_MC_GET) {
		/* The results are read by the fetches that follow. If the
		 * extension does not fetch them, the next command or the end
		 * of the request reports the get as it is now. */
		p->fetching = 1;
		return 0;
	}

	st = bpf_map_lookup_elem(&requests, &id);
	if (st)
		mc_emit(id, st, p, now);
	bpf_map_delete_elem(&mc_pending, &id);

	return 0;
}

#define MC_KEY_PROBE(name, cmd)                                                \
	SEC("uprobe")                                                          \
	int BPF_UPROBE(uprobe_mc_##name, void *memc, const char *key,          \
		       __u64 key_len)                                          \
	{                                                                      \
		return mc_begin(cmd, (__u64)key, key_len, 0, 1);               \
	}

#define MC_KEY_BY_KEY_PROBE(name, cmd)                                         \
	SEC("uprobe")                                                          \
	int BPF_UPROBE(uprobe_mc_##name##_by_key, void *memc,                  \
		       const char *group_key, __u64 group_key_len,             \
		       const char *key, __u64 key_len)                         \
	{                                                                      \
		return mc_begin(cmd, (__u64)key, key_len, 0, 1);               \
	}

#define MC_STORE_PROBE(name, cmd)                                              \
	SEC("uprobe")                                                          \
	int BPF_UPROBE(uprobe_mc_##name, void *memc, const char *key,          \
		       __u64 key_len, const char *value, __u64 value_len)      \
	{                                                                      \
		return mc_begin(cmd, (__u64)key, key_len, value_len, 1);       \
	}

#define MC_STORE_BY_KEY_PROBE(name, cmd)                                       \
	SEC("uprobe")                                                          \
	int BPF_UPROBE(uprobe_mc_##name##_by_key, void *memc,                  \
		       const char *group_key, __u64 group_key_len,             \
		       const char *key, __u64 key_len)                         \
	{                                                                      \
		return mc_begin(cmd, (__u64)key, key_len,                      \
				uprobe_stack_arg(ctx, 7), 1);                  \
	}

MC_STORE_PROBE(set, PHP_MC_SET)
MC_STORE_PROBE(add, PHP_MC_ADD)
MC_STORE_PROBE(replace, PHP_MC_REPLACE)
MC_STORE_PROBE(append, PHP_MC_APPEND)
MC_STORE_PROBE(prepend, PHP_MC_PREPEND)
MC_STORE_PROBE(cas, PHP_MC_CAS)
MC_STORE_BY_KEY_PROBE(set, PHP_MC_SET)
MC_STORE_BY_KEY_PROBE(add, PHP_MC_ADD)
MC_STORE_BY_KEY_PROBE(replace, PHP_MC_REPLACE)
MC_STORE_BY_KEY_PROBE(append, PHP_MC_APPEND)
MC_STORE_BY_KEY_PROBE(prepend, PHP_MC_PREPEND)
MC_STORE_BY_KEY_PROBE(cas, PHP_MC_CAS)
MC_KEY_PROBE(delete, PHP_MC_DELETE)
MC_KEY_PROBE(touch, PHP_MC_TOUCH)
MC_KEY_PROBE(increment, PHP_MC_INCREMENT)
MC_KEY_PROBE(decrement, PHP_MC_DECREMENT)
MC_KEY_BY_KEY_PROBE(delete, PHP_MC_DELETE)
MC_KEY_BY_KEY_PROBE(touch, PHP_MC_TOUCH)
MC_KEY_BY_KEY_PROBE(increment, PHP_MC_INCREMENT)
MC_KEY_BY_KEY_PROBE(decrement, PHP_MC_DECREMENT)

/* Multi get: the key reported is the first one. */
static __always_inline int mc_mget(const char *const *keys, const __u64 *key_lengths,
				   __u64 n)
{
	__u64 key = 0, key_len = 0;

	if (keys && key_lengths && n) {
		bpf_probe_read_user(&key, sizeof(key), keys);
		bpf_probe_read_user(&key_len, sizeof(key_len), key_lengths);
	}

	return mc_begin(PHP_MC_GET, key, key_len, 0, n);
}

SEC("uprobe")
int BPF_UPROBE(uprobe_mc_mget, void *memc, const char *const *keys,
	       const __u64 *key_lengths, __u64 n)
{
	return mc_mget(keys, key_lengths, n);
}

SEC("uprobe")
int BPF_UPROBE(uprobe_mc_mget_by_key, void *memc, const char *group_key,
	       __u64 group_key_len, const char *const *keys,
	       const __u64 *key_lengths, __u64 n)
{
	return mc_mget(keys, key_lengths, n);
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_mc_return, long rc)
{
	return mc_return(rc);
}

/* Single get. Reported when it returns, so it does not go through mc_return,
 * which would wait for fetches. */
SEC("uprobe")
int BPF_UPROBE(uprobe_mc_get, void *memc, const char *key, __u64 key_len,
	       __u64 *value_len, __u32 *flags, void *rc)
{
	return mc_begin_get(PHP_MC_GET, (__u64)key, key_len, 0, 1,
			    (__u64)value_len, (__u64)rc);
}

SEC("uprobe")
int BPF_UPROBE(uprobe_mc_get_by_key, void *memc, const char *group_key,
	       __u64 group_key_len, const char *key, __u64 key_len,
	       __u64 *value_len)
{
	return mc_begin_get(PHP_MC_GET, (__u64)key, key_len, 0, 1,
			    (__u64)value_len, uprobe_stack_arg(ctx, 8));
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_mc_get, void *value)
{
	__u64 id = bpf_get_current_pid_tgid();
	__u64 now = bpf_ktime_get_ns();
	struct php_mc_pending *p;
	struct php_req_state *st;
	__u64 len = 0;
	__u32 rc = 0;

	p = bpf_map_lookup_elem(&mc_pending, &id);
	if (!p || !p->nest || p->fetching)
		return 0;
	if (--p->nest)
		return 0;

	if (value) {
		p->hits = 1;
		if (p->len_ptr &&
		    !bpf_probe_read_user(&len, sizeof(len), (const void *)(unsigned long)p->len_ptr))
			p->value_len = len;
	}
	if (p->rc_ptr &&
	    !bpf_probe_read_user(&rc, sizeof(rc), (const void *)(unsigned long)p->rc_ptr))
		p->rc = (__u16)rc;

	st = bpf_map_lookup_elem(&requests, &id);
	if (st)
		mc_emit(id, st, p, now);
	bpf_map_delete_elem(&mc_pending, &id);

	return 0;
}

/* Returns the get whose results are being fetched on this thread, if any. */
static __always_inline struct php_mc_pending *mc_fetching(__u64 id)
{
	struct php_mc_pending *p;

	p = bpf_map_lookup_elem(&mc_pending, &id);
	if (!p || !p->fetching)
		return NULL;

	return p;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_mc_fetch_result, void *memc, void *result, void *rc)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_mc_pending *p = mc_fetching(id);

	if (!p || p->nest)
		return 0;
	/* Counted as a call in progress so mc_begin treats anything it calls as
	 * nested and memcached_result_length below skips its own calls. */
	p->nest = 1;
	p->rc_ptr = (__u64)rc;

	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_mc_fetch_result, void *result)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_mc_pending *p = mc_fetching(id);
	struct php_req_state *st;
	__u32 rc = 0;

	if (!p || p->nest != 1)
		return 0;
	p->nest = 0;
	p->last_ns = bpf_ktime_get_ns();

	if (result) {
		p->hits++;
		return 0;
	}

	/* No more results: the get is over. Keep an error mget reported. */
	if (!p->rc && p->rc_ptr &&
	    !bpf_probe_read_user(&rc, sizeof(rc), (const void *)(unsigned long)p->rc_ptr))
		p->rc = (__u16)rc;

	st = bpf_map_lookup_elem(&requests, &id);
	if (st)
		mc_emit(id, st, p, p->last_ns);
	bpf_map_delete_elem(&mc_pending, &id);

	return 0;
}

/* The extension calls memcached_result_length once for every value it turns
 * into a PHP value, outside memcached_fetch_result. */
SEC("uretprobe")
int BPF_URETPROBE(uretprobe_mc_result_length, __u64 len)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_mc_pending *p = mc_fetching(id);

	if (p && !p->nest)
		p->value_len += len;

	return 0;
}

/*
 * HTTP requests, from uprobes on libcurl, which the PHP curl extension (and so
 * Guzzle, Laravel's HTTP client...) is built on. Its API is exported:
 *
 *   curl_easy_setopt(handle, option, arg)
 *       The URL and the options that decide the method, kept per handle.
 *   curl_easy_perform(handle)
 *       curl_exec: the whole transfer.
 *   curl_multi_add_handle(multi, handle) ... curl_multi_info_read() -> CURLMsg
 *       curl_multi_exec: from adding the handle to the message that says it
 *       is done.
 *   curl_easy_getinfo(handle, CURLINFO_RESPONSE_CODE, &status)
 *       curl_getinfo: the response status, when PHP asks for it.
 *   curl_easy_reset, curl_easy_cleanup, curl_easy_duphandle
 *       Keep the per-handle state in step with the handle.
 *
 * A finished transfer waits for curl_getinfo to read its status, and is
 * reported then, or at the latest when its handle is reused, reset or freed.
 * PHP frees every handle before request__shutdown.
 *
 * curl_easy_perform drives the transfer through curl_multi_add_handle,
 * curl_multi_info_read and curl_multi_remove_handle itself, so those leave a
 * handle curl_easy_perform is running alone.
 */

/* From curl/curl.h and curl/multi.h; stable across libcurl 7 and 8. */
#define PHP_CURLOPT_URL             10002
#define PHP_CURLOPT_POSTFIELDS      10015
#define PHP_CURLOPT_HTTPPOST        10024
#define PHP_CURLOPT_CUSTOMREQUEST   10036
#define PHP_CURLOPT_COPYPOSTFIELDS  10165
#define PHP_CURLOPT_MIMEPOST        10269
#define PHP_CURLOPT_NOBODY          44
#define PHP_CURLOPT_UPLOAD          46
#define PHP_CURLOPT_POST            47
#define PHP_CURLOPT_PUT             54
#define PHP_CURLOPT_HTTPGET         80
#define PHP_CURLINFO_RESPONSE_CODE  0x200002
#define PHP_CURLMSG_DONE            1

enum php_curl_state {
	PHP_CURL_IDLE    = 0,
	PHP_CURL_RUNNING = 1,
	PHP_CURL_DONE    = 2, /* finished, not reported yet */
};

/* CURL * handles are only unique within a process. */
struct php_curl_key {
	__u64 tgid;
	__u64 handle;
};

struct php_curl_handle {
	/* The transfer in flight or waiting to be reported. */
	__u64 start_ns;
	__u64 end_ns;
	__u64 span_id;
	__u64 parent_span_id;
	__u64 trace_id_hi; /* request it belongs to */
	__u64 trace_id_lo;
	__u32 depth;
	__u32 result;
	__u16 status;
	__u8  state;  /* enum php_curl_state */
	__u8  multi;
	/* Options, from curl_easy_setopt. */
	__u8  method; /* enum php_http_method */
	__u8  url_truncated;
	__u8  pad[2];
	char  custom_method[MAX_HTTP_METHOD_LEN];
	char  url[MAX_HTTP_URL_LEN];
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct php_curl_key);
	__type(value, struct php_curl_handle);
} curl_handles SEC(".maps");

/* Zeroed template for new entries, too large for the stack. */
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, struct php_curl_handle);
} curl_scratch SEC(".maps");

/* Arguments a return probe needs, per thread (bpf_get_current_pid_tgid()). */
struct php_curl_call {
	__u64 handle;
	__u64 out; /* curl_easy_getinfo's status pointer */
};

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct php_curl_call);
} curl_perform_calls SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct php_curl_call);
} curl_getinfo_calls SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, __u64);
	__type(value, struct php_curl_call);
} curl_dup_calls SEC(".maps");

static __always_inline struct php_curl_key curl_key(__u64 handle)
{
	struct php_curl_key k = {
		.tgid = bpf_get_current_pid_tgid() >> 32,
		.handle = handle,
	};

	return k;
}

/* Returns the state of handle, creating it with the defaults when asked. */
static __always_inline struct php_curl_handle *curl_handle(__u64 handle, bool create)
{
	struct php_curl_key k = curl_key(handle);
	struct php_curl_handle *h;
	__u32 zero = 0;

	h = bpf_map_lookup_elem(&curl_handles, &k);
	if (h || !create || !handle)
		return h;

	h = bpf_map_lookup_elem(&curl_scratch, &zero);
	if (!h)
		return NULL;
	__builtin_memset(h, 0, sizeof(*h));
	h->method = PHP_HTTP_GET;
	bpf_map_update_elem(&curl_handles, &k, h, BPF_NOEXIST);

	return bpf_map_lookup_elem(&curl_handles, &k);
}

/* Reports a finished transfer, if it belongs to the request now running. */
static __always_inline void curl_report(struct php_curl_handle *h)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_http_event *e;
	struct php_req_state *st;

	if (h->state != PHP_CURL_DONE)
		return;
	h->state = PHP_CURL_IDLE;

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st || st->trace_id_hi != h->trace_id_hi || st->trace_id_lo != h->trace_id_lo)
		return;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e) {
		st->dropped++;
		st->flags |= PHP_EV_F_TRUNCATED;
		return;
	}

	fill_hdr(&e->hdr, PHP_EV_HTTP, id, st);
	e->hdr.ts_start = h->start_ns;
	e->hdr.ts_end = h->end_ns;
	e->hdr.span_id = h->span_id;
	e->hdr.parent_span_id = h->parent_span_id;
	e->result = h->result;
	e->status = h->status;
	e->method = h->method;
	e->flags = (h->url_truncated ? PHP_HTTP_F_URL_TRUNCATED : 0) |
		   (h->multi ? PHP_HTTP_F_MULTI : 0);
	e->depth = h->depth;
	e->pad0 = 0;
	__builtin_memcpy(e->custom_method, h->custom_method, MAX_HTTP_METHOD_LEN);
	__builtin_memcpy(e->url, h->url, MAX_HTTP_URL_LEN);
	st->emitted++;
	bpf_ringbuf_submit(e, 0);
}

/* Starts a transfer on h, reporting the previous one first. */
static __always_inline void curl_start(struct php_curl_handle *h, bool multi)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_req_state *st;

	curl_report(h);

	st = bpf_map_lookup_elem(&requests, &id);
	if (!st)
		return; /* not inside a traced request */

	h->span_id = rand_u64();
	h->parent_span_id = current_parent(st);
	h->trace_id_hi = st->trace_id_hi;
	h->trace_id_lo = st->trace_id_lo;
	h->depth = st->depth;
	h->result = 0;
	h->status = 0;
	h->multi = multi;
	h->state = PHP_CURL_RUNNING;
	h->start_ns = bpf_ktime_get_ns();
	h->end_ns = h->start_ns;
}

static __always_inline void curl_finish(struct php_curl_handle *h, long result)
{
	h->end_ns = bpf_ktime_get_ns();
	h->result = (__u32)result;
	h->state = PHP_CURL_DONE;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_curl_setopt, void *handle, long option, long arg)
{
	struct php_curl_handle *h;
	char c = 0;
	long n;

	switch (option) {
	case PHP_CURLOPT_URL:
	case PHP_CURLOPT_CUSTOMREQUEST:
	case PHP_CURLOPT_NOBODY:
	case PHP_CURLOPT_UPLOAD:
	case PHP_CURLOPT_PUT:
	case PHP_CURLOPT_POST:
	case PHP_CURLOPT_HTTPGET:
	case PHP_CURLOPT_POSTFIELDS:
	case PHP_CURLOPT_COPYPOSTFIELDS:
	case PHP_CURLOPT_HTTPPOST:
	case PHP_CURLOPT_MIMEPOST:
		break;
	default:
		return 0; /* most calls: PHP sets a dozen options per handle */
	}

	h = curl_handle((__u64)handle, true);
	if (!h)
		return 0;

	/* The method follows libcurl's own rules in setopt.c. */
	switch (option) {
	case PHP_CURLOPT_URL:
		h->url[0] = '\0';
		h->url_truncated = 0;
		if (!arg)
			break;
		n = bpf_probe_read_user_str(h->url, sizeof(h->url), (const void *)arg);
		if (n == sizeof(h->url) &&
		    !bpf_probe_read_user(&c, sizeof(c), (const void *)(arg + sizeof(h->url) - 1)) && c)
			h->url_truncated = 1;
		break;
	case PHP_CURLOPT_CUSTOMREQUEST:
		h->custom_method[0] = '\0';
		if (arg)
			bpf_probe_read_user_str(h->custom_method, sizeof(h->custom_method),
						(const void *)arg);
		break;
	case PHP_CURLOPT_NOBODY:
		if (arg)
			h->method = PHP_HTTP_HEAD;
		else if (h->method == PHP_HTTP_HEAD)
			h->method = PHP_HTTP_GET;
		break;
	case PHP_CURLOPT_UPLOAD:
	case PHP_CURLOPT_PUT:
		h->method = arg ? PHP_HTTP_PUT : PHP_HTTP_GET;
		break;
	case PHP_CURLOPT_POST:
		h->method = arg ? PHP_HTTP_POST : PHP_HTTP_GET;
		break;
	case PHP_CURLOPT_HTTPGET:
		if (arg)
			h->method = PHP_HTTP_GET;
		break;
	default: /* the options that set a request body */
		h->method = PHP_HTTP_POST;
		break;
	}

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_curl_perform, void *handle)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_call call = { .handle = (__u64)handle };
	struct php_curl_handle *h;

	if (!bpf_map_lookup_elem(&requests, &id))
		return 0;
	h = curl_handle(call.handle, true);
	if (!h)
		return 0;

	curl_start(h, false);
	bpf_map_update_elem(&curl_perform_calls, &id, &call, BPF_ANY);

	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_curl_perform, long result)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_handle *h;
	struct php_curl_call *call;

	call = bpf_map_lookup_elem(&curl_perform_calls, &id);
	if (!call)
		return 0;

	h = curl_handle(call->handle, false);
	if (h && h->state == PHP_CURL_RUNNING && !h->multi)
		curl_finish(h, result);
	bpf_map_delete_elem(&curl_perform_calls, &id);

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_curl_multi_add_handle, void *multi, void *handle)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_handle *h;

	if (!bpf_map_lookup_elem(&requests, &id))
		return 0;
	h = curl_handle((__u64)handle, true);
	if (!h || h->state == PHP_CURL_RUNNING)
		return 0; /* curl_easy_perform's own, or added twice */

	curl_start(h, true);

	return 0;
}

/* struct CURLMsg */
struct php_curl_msg {
	__u32 msg;
	__u32 pad;
	__u64 easy_handle;
	__u32 result; /* union { void *whatever; CURLcode result; } */
	__u32 pad1;
};

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_curl_multi_info_read, void *msg)
{
	struct php_curl_handle *h;
	struct php_curl_msg m;

	if (!msg || bpf_probe_read_user(&m, sizeof(m), msg) || m.msg != PHP_CURLMSG_DONE)
		return 0;

	/* PHP reads the message soon after curl_multi_exec has finished the
	 * transfer, which is as close as the probes get to its end. */
	h = curl_handle(m.easy_handle, false);
	if (h && h->state == PHP_CURL_RUNNING && h->multi)
		curl_finish(h, m.result);

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_curl_multi_remove_handle, void *multi, void *handle)
{
	struct php_curl_handle *h = curl_handle((__u64)handle, false);

	/* Removed before it finished: there is no result to report. */
	if (h && h->state == PHP_CURL_RUNNING && h->multi)
		h->state = PHP_CURL_IDLE;

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_curl_getinfo, void *handle, long info, void *out)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_call call = { .handle = (__u64)handle, .out = (__u64)out };
	struct php_curl_handle *h;

	if (info != PHP_CURLINFO_RESPONSE_CODE || !out)
		return 0;
	h = curl_handle(call.handle, false);
	if (!h || h->state != PHP_CURL_DONE)
		return 0;

	bpf_map_update_elem(&curl_getinfo_calls, &id, &call, BPF_ANY);

	return 0;
}

SEC("uretprobe")
int BPF_URETPROBE(uretprobe_curl_getinfo, long rc)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_handle *h;
	struct php_curl_call *call;
	long status = 0;

	call = bpf_map_lookup_elem(&curl_getinfo_calls, &id);
	if (!call)
		return 0;

	h = curl_handle(call->handle, false);
	if (h && h->state == PHP_CURL_DONE) {
		if (rc == 0 &&
		    !bpf_probe_read_user(&status, sizeof(status), (const void *)call->out))
			h->status = (__u16)status;
		curl_report(h);
	}
	bpf_map_delete_elem(&curl_getinfo_calls, &id);

	return 0;
}

/* curl_easy_reset and curl_easy_cleanup: both drop the options. */
SEC("uprobe")
int BPF_UPROBE(uprobe_curl_forget, void *handle)
{
	struct php_curl_key k = curl_key((__u64)handle);
	struct php_curl_handle *h;

	h = bpf_map_lookup_elem(&curl_handles, &k);
	if (!h)
		return 0;
	curl_report(h);
	bpf_map_delete_elem(&curl_handles, &k);

	return 0;
}

SEC("uprobe")
int BPF_UPROBE(uprobe_curl_duphandle, void *handle)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_call call = { .handle = (__u64)handle };

	bpf_map_update_elem(&curl_dup_calls, &id, &call, BPF_ANY);

	return 0;
}

/* curl_copy_handle: the copy starts with the options of the original. */
SEC("uretprobe")
int BPF_URETPROBE(uretprobe_curl_duphandle, void *copy)
{
	__u64 id = bpf_get_current_pid_tgid();
	struct php_curl_handle *src, *dst;
	struct php_curl_call *call;
	struct php_curl_key k;

	call = bpf_map_lookup_elem(&curl_dup_calls, &id);
	if (!call)
		return 0;

	src = curl_handle(call->handle, false);
	if (copy && src) {
		k = curl_key((__u64)copy);
		bpf_map_update_elem(&curl_handles, &k, src, BPF_ANY);
		dst = bpf_map_lookup_elem(&curl_handles, &k);
		if (dst)
			dst->state = PHP_CURL_IDLE;
	}
	bpf_map_delete_elem(&curl_dup_calls, &id);

	return 0;
}
