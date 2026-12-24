//go:build !windows

package discovery

import (
	"context"
	"fmt"
	"net"
	"syscall"
)

func openMulticastSocket(hostIP net.IP, mcastIP net.IP, port int, rcvBuf int) (*net.UDPConn, error) {
	ip4 := hostIP.To4()
	m4 := mcastIP.To4()
	if ip4 == nil || m4 == nil {
		return nil, fmt.Errorf("IPv4 addresses required")
	}

	var ipArr, mArr [4]byte
	copy(ipArr[:], ip4)
	copy(mArr[:], m4)

	lc := net.ListenConfig{
		Control: func(network, address string, c syscall.RawConn) error {
			var sockErr error
			if err := c.Control(func(fd uintptr) {
				sfd := int(fd)
				_ = syscall.SetsockoptInt(sfd, syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				_ = syscall.SetsockoptInt(sfd, syscall.SOL_SOCKET, syscall.SO_RCVBUF, rcvBuf)
				_ = syscall.SetsockoptInt(sfd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL, 1)
				_ = syscall.SetsockoptInt(sfd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP, 1)
				if err := syscall.SetsockoptInet4Addr(sfd, syscall.IPPROTO_IP, syscall.IP_MULTICAST_IF, ipArr); err != nil {
					sockErr = fmt.Errorf("IP_MULTICAST_IF(%s): %w", ip4.String(), err)
					return
				}
				mreq := &syscall.IPMreq{
					Multiaddr: mArr,
					Interface: ipArr,
				}
				if err := syscall.SetsockoptIPMreq(sfd, syscall.IPPROTO_IP, syscall.IP_ADD_MEMBERSHIP, mreq); err != nil {
					sockErr = fmt.Errorf("IP_ADD_MEMBERSHIP(%s on %s): %w", m4.String(), ip4.String(), err)
					return
				}
			}); err != nil {
				return err
			}
			return sockErr
		},
	}

	pc, err := lc.ListenPacket(context.Background(), "udp4", fmt.Sprintf("0.0.0.0:%d", port))
	if err != nil {
		return nil, err
	}
	conn, ok := pc.(*net.UDPConn)
	if !ok {
		_ = pc.Close()
		return nil, fmt.Errorf("unexpected packet conn type")
	}
	return conn, nil
}
