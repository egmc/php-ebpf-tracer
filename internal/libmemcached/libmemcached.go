// Package libmemcached lists the libmemcached functions the memcached probes
// attach to.
//
// The PHP memcached extension (pecl memcached) does its work through
// libmemcached, whose API is exported from libmemcached.so, so its functions
// are found by symbol name even when the library is stripped.
package libmemcached

import "github.com/egmc/php-ebpf-tracer/internal/elfsym"

// retCommand is the return probe shared by every command.
const retCommand = "uretprobe_mc_return"

// Functions lists what the extension calls, see bpf/php_tracer.bpf.c.
var Functions = func() []elfsym.Function {
	fns := []elfsym.Function{
		{Symbol: "memcached_get", Entry: "uprobe_mc_get", Return: "uretprobe_mc_get", Required: true},
		{Symbol: "memcached_get_by_key", Entry: "uprobe_mc_get_by_key", Return: "uretprobe_mc_get", Required: true},
		{Symbol: "memcached_mget", Entry: "uprobe_mc_mget", Return: retCommand, Required: true},
		{Symbol: "memcached_mget_by_key", Entry: "uprobe_mc_mget_by_key", Return: retCommand, Required: true},
		{Symbol: "memcached_fetch_result", Entry: "uprobe_mc_fetch_result", Return: "uretprobe_mc_fetch_result", Required: true},
		{Symbol: "memcached_result_length", Return: "uretprobe_mc_result_length", Required: true},
	}
	for _, c := range []struct {
		name     string
		required bool
	}{
		{"set", true}, {"add", true}, {"replace", true}, {"append", true},
		{"prepend", true}, {"cas", true}, {"delete", true}, {"increment", true},
		{"decrement", true},
		// Added in libmemcached 1.0.
		{"touch", false},
	} {
		fns = append(fns,
			elfsym.Function{Symbol: "memcached_" + c.name, Entry: "uprobe_mc_" + c.name,
				Return: retCommand, Required: c.required},
			elfsym.Function{Symbol: "memcached_" + c.name + "_by_key", Entry: "uprobe_mc_" + c.name + "_by_key",
				Return: retCommand, Required: c.required},
		)
	}
	// Only the key is read, which comes at the same place as in
	// memcached_increment and memcached_increment_by_key.
	for _, c := range []string{"increment", "decrement"} {
		fns = append(fns,
			elfsym.Function{Symbol: "memcached_" + c + "_with_initial", Entry: "uprobe_mc_" + c, Return: retCommand},
			elfsym.Function{Symbol: "memcached_" + c + "_with_initial_by_key", Entry: "uprobe_mc_" + c + "_by_key",
				Return: retCommand},
		)
	}

	return fns
}()

// searchPatterns are where distributions install libmemcached. The runtime
// packages only ship the versioned name.
var searchPatterns = []string{
	"/usr/lib/*-linux-gnu/libmemcached.so.*", // Debian, Ubuntu
	"/usr/lib64/libmemcached.so.*",           // Fedora, RHEL
	"/usr/lib/libmemcached.so.*",             // Alpine, Arch
	"/usr/local/lib/libmemcached.so.*",       // built from source
}

// Resolve looks the probed functions up in path, normally libmemcached.so.
func Resolve(path string) (*elfsym.Offsets, error) { return elfsym.Resolve(path, Functions) }

// Find locates libmemcached in the usual directories.
func Find() (string, error) { return elfsym.Find("libmemcached.so", searchPatterns) }
