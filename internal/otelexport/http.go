package otelexport

import (
	"net/url"
	"strconv"
	"strings"

	"go.opentelemetry.io/otel/attribute"

	"github.com/egmc/php-ebpf-tracer/internal/pipeline"
)

// curlCodes names CURLcode, in the order of curl/curl.h.
var curlCodes = [...]string{
	"CURLE_OK", "CURLE_UNSUPPORTED_PROTOCOL", "CURLE_FAILED_INIT", "CURLE_URL_MALFORMAT",
	"CURLE_NOT_BUILT_IN", "CURLE_COULDNT_RESOLVE_PROXY", "CURLE_COULDNT_RESOLVE_HOST",
	"CURLE_COULDNT_CONNECT", "CURLE_WEIRD_SERVER_REPLY", "CURLE_REMOTE_ACCESS_DENIED",
	"CURLE_FTP_ACCEPT_FAILED", "CURLE_FTP_WEIRD_PASS_REPLY", "CURLE_FTP_ACCEPT_TIMEOUT",
	"CURLE_FTP_WEIRD_PASV_REPLY", "CURLE_FTP_WEIRD_227_FORMAT", "CURLE_FTP_CANT_GET_HOST",
	"CURLE_HTTP2", "CURLE_FTP_COULDNT_SET_TYPE", "CURLE_PARTIAL_FILE", "CURLE_FTP_COULDNT_RETR_FILE",
	"CURLE_OBSOLETE20", "CURLE_QUOTE_ERROR", "CURLE_HTTP_RETURNED_ERROR", "CURLE_WRITE_ERROR",
	"CURLE_OBSOLETE24", "CURLE_UPLOAD_FAILED", "CURLE_READ_ERROR", "CURLE_OUT_OF_MEMORY",
	"CURLE_OPERATION_TIMEDOUT", "CURLE_OBSOLETE29", "CURLE_FTP_PORT_FAILED",
	"CURLE_FTP_COULDNT_USE_REST", "CURLE_OBSOLETE32", "CURLE_RANGE_ERROR", "CURLE_OBSOLETE34",
	"CURLE_SSL_CONNECT_ERROR", "CURLE_BAD_DOWNLOAD_RESUME", "CURLE_FILE_COULDNT_READ_FILE",
	"CURLE_LDAP_CANNOT_BIND", "CURLE_LDAP_SEARCH_FAILED", "CURLE_OBSOLETE40", "CURLE_OBSOLETE41",
	"CURLE_ABORTED_BY_CALLBACK", "CURLE_BAD_FUNCTION_ARGUMENT", "CURLE_OBSOLETE44",
	"CURLE_INTERFACE_FAILED", "CURLE_OBSOLETE46", "CURLE_TOO_MANY_REDIRECTS", "CURLE_UNKNOWN_OPTION",
	"CURLE_SETOPT_OPTION_SYNTAX", "CURLE_OBSOLETE50", "CURLE_OBSOLETE51", "CURLE_GOT_NOTHING",
	"CURLE_SSL_ENGINE_NOTFOUND", "CURLE_SSL_ENGINE_SETFAILED", "CURLE_SEND_ERROR", "CURLE_RECV_ERROR",
	"CURLE_OBSOLETE57", "CURLE_SSL_CERTPROBLEM", "CURLE_SSL_CIPHER", "CURLE_PEER_FAILED_VERIFICATION",
	"CURLE_BAD_CONTENT_ENCODING", "CURLE_OBSOLETE62", "CURLE_FILESIZE_EXCEEDED", "CURLE_USE_SSL_FAILED",
	"CURLE_SEND_FAIL_REWIND", "CURLE_SSL_ENGINE_INITFAILED", "CURLE_LOGIN_DENIED", "CURLE_TFTP_NOTFOUND",
	"CURLE_TFTP_PERM", "CURLE_REMOTE_DISK_FULL", "CURLE_TFTP_ILLEGAL", "CURLE_TFTP_UNKNOWNID",
	"CURLE_REMOTE_FILE_EXISTS", "CURLE_TFTP_NOSUCHUSER", "CURLE_OBSOLETE75", "CURLE_OBSOLETE76",
	"CURLE_SSL_CACERT_BADFILE", "CURLE_REMOTE_FILE_NOT_FOUND", "CURLE_SSH", "CURLE_SSL_SHUTDOWN_FAILED",
	"CURLE_AGAIN", "CURLE_SSL_CRL_BADFILE", "CURLE_SSL_ISSUER_ERROR", "CURLE_FTP_PRET_FAILED",
	"CURLE_RTSP_CSEQ_ERROR", "CURLE_RTSP_SESSION_ERROR", "CURLE_FTP_BAD_FILE_LIST", "CURLE_CHUNK_FAILED",
	"CURLE_NO_CONNECTION_AVAILABLE", "CURLE_SSL_PINNEDPUBKEYNOTMATCH", "CURLE_SSL_INVALIDCERTSTATUS",
	"CURLE_HTTP2_STREAM", "CURLE_RECURSIVE_API_CALL", "CURLE_AUTH_ERROR", "CURLE_HTTP3",
	"CURLE_QUIC_CONNECT_ERROR", "CURLE_PROXY", "CURLE_SSL_CLIENTCERT", "CURLE_UNRECOVERABLE_POLL",
	"CURLE_TOO_LARGE", "CURLE_ECH_REQUIRED",
}

func curlCodeName(code uint32) string {
	if int(code) < len(curlCodes) {
		return curlCodes[code]
	}

	return "CURLE_" + strconv.FormatUint(uint64(code), 10)
}

// knownMethods are the methods the HTTP conventions name; any other is
// reported as _OTHER.
var knownMethods = map[string]bool{
	"GET": true, "HEAD": true, "POST": true, "PUT": true, "DELETE": true,
	"CONNECT": true, "OPTIONS": true, "TRACE": true, "PATCH": true,
}

// redacted replaces credentials and, unless raw, query values in URLs.
const redacted = "REDACTED"

// parseRequestURL parses a URL as libcurl takes it, which may lack the scheme:
// libcurl then assumes http.
func parseRequestURL(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}

	return url.Parse(raw)
}

// sanitizeURL removes the credentials from u, as the conventions require, and
// unless raw also the values of its query, which often carry tokens.
func sanitizeURL(u *url.URL, raw bool) string {
	c := *u
	if c.User != nil {
		c.User = url.UserPassword(redacted, redacted)
	}
	if !raw && c.RawQuery != "" {
		c.RawQuery = redactQuery(c.RawQuery)
	}

	return c.String()
}

// redactQuery replaces the value of every key=value pair of a query string
// with REDACTED, keeping the keys.
func redactQuery(q string) string {
	parts := strings.Split(q, "&")
	for i, p := range parts {
		if k, _, ok := strings.Cut(p, "="); ok {
			parts[i] = k + "=" + redacted
		}
	}

	return strings.Join(parts, "&")
}

// httpFailed reports whether a transfer failed: libcurl gave up, or the
// server answered with an error status.
func httpFailed(h *pipeline.HTTPRequest) (bool, string) {
	if h.Result != 0 {
		return true, curlCodeName(h.Result)
	}
	if h.Status >= 400 {
		return true, strconv.Itoa(int(h.Status))
	}

	return false, ""
}

// httpNameAndAttributes describes a libcurl transfer following the OTel HTTP
// client conventions. The name adds the host to the method the conventions
// ask for, so the destination shows in a trace view.
func (e *Exporter) httpNameAndAttributes(s *pipeline.Span) (string, []attribute.KeyValue) {
	h := s.HTTP
	attrs := []attribute.KeyValue{
		attribute.Int("php.call.depth", int(s.Depth)),
	}

	method := h.Method
	if method == "" {
		method = "GET"
	}
	if knownMethods[method] {
		attrs = append(attrs, attribute.String("http.request.method", method))
	} else {
		attrs = append(attrs,
			attribute.String("http.request.method", "_OTHER"),
			attribute.String("http.request.method_original", method))
	}

	name := method
	if u, err := parseRequestURL(h.URL); err == nil && u.Host != "" {
		attrs = append(attrs,
			attribute.String("url.full", sanitizeURL(u, e.cfg.RawURLs)),
			attribute.String("url.scheme", u.Scheme),
			attribute.String("server.address", u.Hostname()))
		if port := urlPort(u); port > 0 {
			attrs = append(attrs, attribute.Int("server.port", port))
		}
		name += " " + u.Hostname()
	}
	if h.URLTruncated {
		attrs = append(attrs, attribute.Bool("php.http.url.truncated", true))
	}
	if h.Status != 0 {
		attrs = append(attrs, attribute.Int("http.response.status_code", int(h.Status)))
	}
	if failed, errType := httpFailed(h); failed {
		attrs = append(attrs, attribute.String("error.type", errType))
	}
	if h.Multi {
		attrs = append(attrs, attribute.Bool("php.curl.multi", true))
	}

	return name, attrs
}

// urlPort is the port the request goes to, explicit or the scheme's default.
func urlPort(u *url.URL) int {
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return 0
		}
		return n
	}
	switch u.Scheme {
	case "http":
		return 80
	case "https":
		return 443
	}

	return 0
}
