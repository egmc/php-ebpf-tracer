// Package libcurl lists the libcurl functions the HTTP probes attach to.
//
// The PHP curl extension, and the HTTP clients built on it such as Guzzle,
// does its work through libcurl, whose API is exported from libcurl.so.
package libcurl

import "github.com/egmc/php-ebpf-tracer/internal/elfsym"

// Functions lists what the extension calls, see bpf/php_tracer.bpf.c.
var Functions = []elfsym.Function{
	{Symbol: "curl_easy_setopt", Entry: "uprobe_curl_setopt", Required: true},
	{Symbol: "curl_easy_perform", Entry: "uprobe_curl_perform", Return: "uretprobe_curl_perform", Required: true},
	{Symbol: "curl_easy_getinfo", Entry: "uprobe_curl_getinfo", Return: "uretprobe_curl_getinfo", Required: true},
	{Symbol: "curl_easy_reset", Entry: "uprobe_curl_forget", Required: true},
	{Symbol: "curl_easy_cleanup", Entry: "uprobe_curl_forget", Required: true},
	{Symbol: "curl_easy_duphandle", Entry: "uprobe_curl_duphandle", Return: "uretprobe_curl_duphandle", Required: true},
	{Symbol: "curl_multi_add_handle", Entry: "uprobe_curl_multi_add_handle", Required: true},
	{Symbol: "curl_multi_info_read", Return: "uretprobe_curl_multi_info_read", Required: true},
	{Symbol: "curl_multi_remove_handle", Entry: "uprobe_curl_multi_remove_handle", Required: true},
}

// searchPatterns are where distributions install libcurl. Debian and Ubuntu
// also ship libcurl-gnutls.so, which the PHP extension does not use.
var searchPatterns = []string{
	"/usr/lib/*-linux-gnu/libcurl.so.*", // Debian, Ubuntu
	"/usr/lib64/libcurl.so.*",           // Fedora, RHEL
	"/usr/lib/libcurl.so.*",             // Alpine, Arch
	"/usr/local/lib/libcurl.so.*",       // built from source
}

// Resolve looks the probed functions up in path, normally libcurl.so.
func Resolve(path string) (*elfsym.Offsets, error) { return elfsym.Resolve(path, Functions) }

// Find locates libcurl in the usual directories.
func Find() (string, error) { return elfsym.Find("libcurl.so", searchPatterns) }
