//go:build linux

package main

import (
	"net"
	"syscall"
	"time"
)

// tcpUserTimeout is Linux's TCP_USER_TIMEOUT socket option (<linux/tcp.h>).
// When a peer vanishes without FIN/RST (mobile suspend, NAT rebind), Linux
// otherwise retransmits unacked Send-Q bytes for ~15 minutes (tcp_retries2)
// while the half-open socket still occupies a limitListener slot.
const tcpUserTimeout = 0x12

func derpSocketControl(_, _ string, rc syscall.RawConn) error {
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		sockErr = syscall.SetsockoptInt(int(fd), syscall.IPPROTO_TCP, tcpUserTimeout, int(derpTCPUserTimeout/time.Millisecond))
	}); err != nil {
		return err
	}
	return sockErr
}

func tuneDERPConn(c net.Conn) {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	_ = tc.SetKeepAlive(true)
	_ = tc.SetKeepAlivePeriod(derpTCPKeepAlive)
	if rc, err := tc.SyscallConn(); err == nil {
		_ = derpSocketControl("", "", rc)
	}
}
