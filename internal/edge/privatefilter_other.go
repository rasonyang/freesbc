//go:build !linux

package edge

import "syscall"

// privateSocketFilter is a no-op where the kernel has no SO_ATTACH_FILTER: the
// host settings (strict rp_filter or a firewall rule) are the mitigation, and
// openListener logs a warning.
var privateSocketFilter = func(string) (func(network, address string, c syscall.RawConn) error, error) {
	return nil, nil
}
