//go:build !linux

package main

import (
	"net"
	"syscall"
)

func derpSocketControl(_, _ string, _ syscall.RawConn) error {
	return nil
}

func tuneDERPConn(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(derpTCPKeepAlive)
	}
}
