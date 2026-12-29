package main

import (
	"context"
	"io"
	"net/netip"
	"os"
	"slices"
	"time"

	"golang.org/x/sys/unix"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"nexustunnel/internal/transport"
	"nexustunnel/internal/wire"
)

func openTun(name string) (*os.File, error) {
	req, e := unix.NewIfreq(name)
	if e != nil {
		return nil, e
	}
	req.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI | unix.IFF_TUN_EXCL)
	fd, e := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if e != nil {
		return nil, e
	}
	if e = unix.IoctlIfreq(fd, unix.TUNSETIFF, req); e != nil {
		unix.Close(fd)
		return nil, e
	}
	return os.NewFile(uintptr(fd), name), nil
}

var (
	peer4 = netip.MustParseAddr(wire.IPv4)
	peer6 = netip.MustParseAddr(wire.IPv6)
)

// UDR already performs conntrack and MASQUERADE per TUN. Translate its single
// address to the address assigned by CONNECT-IP without touching port mappings.
// TUN offload is disabled, so all checksums are complete. Preserve UDPv4 with
// omitted checksums and skip the transport header on non-initial fragments.
func translate(b []byte, local netip.Addr, upload bool) bool {
	if len(b) < 20 || len(b) > wire.MTU {
		return false
	}
	var src, dst, remote netip.Addr
	var proto, offset int
	var later, more bool
	switch b[0] >> 4 {
	case 4:
		ip := header.IPv4(b)
		if !local.Is4() || !ip.IsValid(len(b)) || int(ip.TotalLength()) != len(b) {
			return false
		}
		src, dst, remote = ip.SourceAddress(), ip.DestinationAddress(), peer4
		proto, offset = int(ip.Protocol()), int(ip.HeaderLength())
		later, more = ip.FragmentOffset() != 0, ip.Flags()&header.IPv4FlagMoreFragments != 0
	case 6:
		if len(b) < 40 || !local.Is6() {
			return false
		}
		ip := header.IPv6(b)
		if !ip.IsValid(len(b)) || int(ip.PayloadLength())+40 != len(b) {
			return false
		}
		src, dst, remote = ip.SourceAddress(), ip.DestinationAddress(), peer6
		proto, offset = int(ip.NextHeader()), 40
		if proto == 44 {
			if len(b) < 48 {
				return false
			}
			later, more = b[42] != 0 || b[43]&0xf8 != 0, b[43]&1 != 0
			proto, offset = int(b[40]), 48
		}
	default:
		return false
	}
	old, repl := remote, local
	if upload {
		if src != local {
			return false
		}
		old, repl = local, remote
	} else if dst != remote {
		return false
	}
	if offset >= len(b) || (proto != 6 && proto != 17) {
		return false
	}
	if !later {
		part := b[offset:]
		switch proto {
		case 6:
			tcp := header.TCP(part)
			if len(part) < header.TCPMinimumSize || tcp.DataOffset() < header.TCPMinimumSize || int(tcp.DataOffset()) > len(part) {
				return false
			}
			tcp.UpdateChecksumPseudoHeaderAddress(old, repl, true)
		case 17:
			udp := header.UDP(part)
			if len(part) < header.UDPMinimumSize || int(udp.Length()) < len(part) || !more && int(udp.Length()) != len(part) {
				return false
			}
			if udp.Checksum() != 0 {
				udp.UpdateChecksumPseudoHeaderAddress(old, repl, true)
				if udp.Checksum() == 0 {
					udp.SetChecksum(0xffff)
				}
			} else if local.Is6() {
				return false
			}
		}
	}
	if local.Is4() {
		ip := header.IPv4(b)
		if upload {
			ip.SetSourceAddressWithChecksumUpdate(repl)
		} else {
			ip.SetDestinationAddressWithChecksumUpdate(repl)
		}
	} else {
		ip := header.IPv6(b)
		if upload {
			ip.SetSourceAddress(repl)
		} else {
			ip.SetDestinationAddress(repl)
		}
	}
	return true
}

func down(dev io.Writer, pkt wire.Packet, v4, v6 netip.Addr) error {
	buf := make([]byte, 65536)
	for {
		n, err := pkt.ReadPacket(buf)
		if err != nil {
			return err
		}
		if n < 20 || n > wire.MTU {
			continue
		}
		local := v4
		if buf[0]>>4 == 6 {
			local = v6
		}
		if !translate(buf[:n], local, false) {
			continue
		}
		wrote, err := dev.Write(buf[:n])
		if err != nil {
			return err
		}
		if wrote != n {
			return io.ErrShortWrite
		}
	}
}

// An additional IPv6 SNAT address needs an independent return path. Nexus
// v1 servers can enforce a per-token CONNECT-IP quota. Admission, backoff
// and teardown of a borrowed stream must never stop the owner's tunnel.
type activityWriter struct {
	io.Writer
	active chan struct{}
}

func (w activityWriter) Write(b []byte) (int, error) {
	select {
	case w.active <- struct{}{}:
	default:
	}
	return w.Writer.Write(b)
}

func borrowed(ctx context.Context, dev io.Writer, s *transport.Session, local netip.Addr, up <-chan []byte) {
	for {
		var first []byte
		select {
		case <-ctx.Done():
			return
		case first = <-up:
		}
		if borrow(ctx, dev, s, local, first, up) {
			continue // idle stream released cleanly
		}
		// Drop traffic during backoff instead of replaying expired packets.
		timer := time.NewTimer(10 * time.Second)
	retry:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-timer.C:
				break retry
			case <-up:
			}
		}
	}
}

func borrow(ctx context.Context, dev io.Writer, s *transport.Session, local netip.Addr, first []byte, up <-chan []byte) bool {
	link, err := s.IP(ctx)
	if err != nil {
		return false
	}
	defer link.Close()
	active, done := make(chan struct{}, 1), make(chan struct{})
	go func() {
		defer close(done)
		down(activityWriter{dev, active}, link, netip.Addr{}, local)
	}()
	const idle = 2 * time.Minute
	timer := time.NewTimer(idle)
	defer timer.Stop()
	send := func(b []byte) bool {
		icmp, err := link.WritePacket(b)
		return err == nil && len(icmp) == 0
	}
	if !send(first) {
		return false
	}
	for {
		select {
		case <-ctx.Done():
			return false
		case <-done:
			return false
		case <-timer.C:
			return true
		case <-active:
			timer.Reset(idle)
		case b := <-up:
			if !send(b) {
				return false
			}
			timer.Reset(idle)
		}
	}
}

func pump(ctx context.Context, dev io.ReadWriteCloser, s *transport.Session, first wire.Packet, cfg fileConfig) error {
	// One primary IP stream for IPv4 and the owning policy's IPv6. Distinct
	// IPv6 SNAT addresses of shared policies require independent return paths.
	// Allocate them lazily, bounded by the router's fixed list of profiles.
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	failures := make(chan error, 1)
	finish := func(err error) {
		select {
		case failures <- err:
		default:
		}
	}
	v6 := netip.Addr{}
	if s.Info.IPv6 {
		v6 = cfg.Local6[0]
	}
	go func() { finish(down(dev, first, cfg.Local4, v6)) }()
	go func() {
		queues := make(map[netip.Addr]chan []byte)
		buf := make([]byte, 65536)
		for ctx.Err() == nil {
			n, err := dev.Read(buf)
			if err != nil {
				finish(err)
				return
			}
			if n < 20 || n > wire.MTU {
				continue
			}
			local := cfg.Local4
			if buf[0]>>4 == 6 {
				if !s.Info.IPv6 || n < 40 {
					continue
				}
				local = netip.AddrFrom16([16]byte(buf[8:24]))
				if !slices.Contains(cfg.Local6, local) {
					continue
				}
			}
			if !translate(buf[:n], local, true) {
				continue
			}
			if local != cfg.Local4 && local != v6 {
				up := queues[local]
				if up == nil {
					up = make(chan []byte, 32)
					queues[local] = up
					go borrowed(ctx, dev, s, local, up)
				}
				select {
				case up <- slices.Clone(buf[:n]):
				default:
				}
				continue
			}
			icmp, err := first.WritePacket(buf[:n])
			if err != nil {
				finish(err)
				return
			}
			// A path that shrank below the verified MTU must be re-probed.
			if len(icmp) > 0 {
				finish(transport.ErrOffline)
				return
			}
		}
	}()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case err := <-failures:
		return err
	}
}
