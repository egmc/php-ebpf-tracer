// Package requesturi lists the PHP function the request URI probe attaches
// to.
//
// Every SAPI fills $_SERVER through php_register_variable_ex(), which PHP
// exports for extensions, so the REQUEST_URI the web server passed can be
// read there even when the PHP binary is stripped. Its usual caller,
// php_register_variable_safe(), is built inlined by distributions and cannot
// be probed.
package requesturi

import "github.com/egmc/php-ebpf-tracer/internal/elfsym"

// Functions lists what the probe attaches to, see bpf/php_tracer.bpf.c.
var Functions = []elfsym.Function{
	{Symbol: "php_register_variable_ex", Entry: "uprobe_register_variable", Required: true},
}

// Resolve looks the probed function up in path, a PHP binary such as
// php-fpm or libphp.so.
func Resolve(path string) (*elfsym.Offsets, error) { return elfsym.Resolve(path, Functions) }
