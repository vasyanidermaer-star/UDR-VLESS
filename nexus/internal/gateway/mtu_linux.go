//go:build linux

package gateway

import (
	"errors"
	"golang.org/x/sys/unix"
	"net"
)

// RFC 9298, section 3. Do not fragment packets sent to a UDP target.
// Keep the association open when the kernel drops an oversized datagram.
func dontFragment(c net.Conn) error {
	socket, ok := c.(*net.UDPConn)
	if !ok {
		return errors.New("expected a UDP socket")
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return err
	}
	target := socket.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	var result error
	if err = raw.Control(func(fd uintptr) {
		if target.Is4() {
			result = unix.SetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_DO)
		} else {
			result = unix.SetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_DO)
		}
	}); err != nil {
		return err
	}
	return result
}

func tooBig(err error) bool { return errors.Is(err, unix.EMSGSIZE) }
