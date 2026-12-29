//go:build !linux

package gateway

import "net"

// Only the in-process loopback lab runs a gateway on other systems.
func dontFragment(net.Conn) error { return nil }
func tooBig(error) bool           { return false }
