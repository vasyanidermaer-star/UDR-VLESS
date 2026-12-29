package ipstack

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"nexustunnel/internal/lab"
	"nexustunnel/internal/wire"
)

func TestIP(t *testing.T) {
	for _, mode := range []string{"h2", "h3"} {
		t.Run(mode, func(t *testing.T) {
			l, err := lab.New("ip-test", true, Serve)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
			defer cancel()
			session, err := l.Dial(ctx, mode)
			if err != nil {
				t.Fatal(err)
			}
			defer session.Close()
			pkt, e := session.IP(ctx)
			if e != nil {
				t.Fatal("IP", e)
			}
			defer pkt.Close()
			if e = wire.CheckPath(ctx, pkt, l.Server.Node, true); e != nil {
				t.Fatal("DNS probe", e)
			}
			t.Log("verified IP DNS probe", session.Info.Features)
			s, shutdown := remoteStack(ctx, pkt)
			defer shutdown()
			for _, v6 := range []bool{false, true} {
				proto := ipv4.ProtocolNumber
				local := netip.MustParsePrefix(wire.IPv4 + "/32")
				dst := netip.MustParseAddr("198.18.0.2")
				if v6 {
					proto = ipv6.ProtocolNumber
					local = netip.MustParsePrefix(wire.IPv6 + "/128")
					dst = netip.MustParseAddr("2001:db8::2")
				}
				if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: proto, AddressWithPrefix: local}, stack.AddressProperties{}); e != nil {
					t.Fatal(e)
				}
				target := tcpip.FullAddress{NIC: 1, Addr: dst, Port: l.Targets[0].Port()}
				conn, e := gonet.DialContextTCP(ctx, s, target, proto)
				if e != nil {
					t.Fatal("tcp over ip", e)
				}
				b := bytes.Repeat([]byte{0x41, 0x56, 0x00, 0xff}, 4096)
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				if _, e = conn.Write(b); e != nil {
					t.Fatal(e)
				}
				if e = conn.CloseWrite(); e != nil {
					t.Fatal(e)
				}
				out, e := io.ReadAll(conn)
				conn.Close()
				if e != nil || !bytes.Equal(b, out) {
					t.Fatal("tcp", v6, e, len(out))
				}
				target.Port = l.Targets[1].Port()
				udp, e := gonet.DialUDP(s, nil, &target, proto)
				if e != nil {
					t.Fatal(e)
				}
				_ = udp.SetDeadline(time.Now().Add(3 * time.Second))
				if _, e = udp.Write(b[:900]); e != nil {
					t.Fatal(e)
				}
				reply := make([]byte, 2048)
				n, e := udp.Read(reply)
				udp.Close()
				if e != nil || !bytes.Equal(b[:900], reply[:n]) {
					t.Fatal("udp", v6, e, n)
				}
				if _, err = session.Probe(ctx); err != nil || session.IPFlows() < 1 {
					t.Fatal("missing IP transport flow count", session.IPFlows(), err)
				}
				t.Logf("IPv%d TCP=%d UDP=%d OK", dst.BitLen()/32+3+map[bool]int{true: -1}[v6], len(out), n)
			}
		})
	}
}

func remoteStack(ctx context.Context, pkt wire.Packet) (*stack.Stack, func()) {
	s, link := newStack()
	before, stop := context.WithCancel(ctx)
	tx := make(chan struct{})
	rx := make(chan struct{})
	go func() {
		defer close(tx)
		for {
			p := link.ReadContext(before)
			if p == nil {
				return
			}
			v := p.ToView()
			p.DecRef()
			icmp, e := pkt.WritePacket(v.AsSlice())
			v.Release()
			if e != nil {
				return
			}
			if len(icmp) > 0 {
				inject(link, icmp)
			}
		}
	}()
	go func() {
		defer close(rx)
		b := make([]byte, 65535)
		for {
			n, e := pkt.ReadPacket(b)
			if e != nil {
				return
			}
			inject(link, b[:n])
		}
	}()
	return s, func() { stop(); pkt.Close(); <-tx; <-rx; s.Destroy() }
}

// Resolvers commonly use a fresh UDP source port per query. Answered
// requests must never consume the application's entire stream budget.
func TestVirtualDNSBurst(t *testing.T) {
	l, err := lab.New("dns-burst", false, Serve)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	session, err := l.Dial(ctx, "h2")
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()
	pkt, err := session.IP(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s, shutdown := remoteStack(ctx, pkt)
	defer shutdown()
	client := netip.MustParsePrefix(wire.IPv4 + "/32")
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: client}, stack.AddressProperties{}); e != nil {
		t.Fatal(e)
	}
	target := tcpip.FullAddress{NIC: 1, Addr: resolver.Addr(), Port: 53}
	count := l.Server.MaxStreams*2 + 10
	for i := 0; i < count; i++ {
		local := tcpip.FullAddress{NIC: 1, Addr: client.Addr(), Port: uint16(34000 + i)}
		c, err := gonet.DialUDP(s, &local, &target, ipv4.ProtocolNumber)
		if err != nil {
			t.Fatal(err)
		}
		req := new(dns.Msg).SetQuestion(wire.ProbeName, dns.TypeTXT)
		b, err := req.Pack()
		if err != nil {
			t.Fatal(err)
		}
		_ = c.SetDeadline(time.Now().Add(time.Second))
		if _, err = c.Write(b); err != nil {
			c.Close()
			t.Fatalf("request %d: %v", i+1, err)
		}
		buf := make([]byte, 512)
		n, err := c.Read(buf)
		c.Close()
		if err != nil {
			t.Fatalf("reply %d of %d (stream limit %d): %v", i+1, count, l.Server.MaxStreams, err)
		}
		answer := new(dns.Msg)
		if answer.Unpack(buf[:n]) != nil || !answer.Response || answer.Id != req.Id || len(answer.Answer) != 1 {
			t.Fatalf("invalid reply %d", i+1)
		}
	}
	t.Logf("%d DNS source ports with stream limit %d", count, l.Server.MaxStreams)

	// A browser may issue paired queries on the same socket. Match by ID,
	// allowing replies from DNS workers to arrive in either order.
	sock, err := gonet.DialUDP(s, nil, &target, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer sock.Close()
	_ = sock.SetDeadline(time.Now().Add(3 * time.Second))
	pending := map[uint16]bool{}
	for i := 1; i <= 8; i++ {
		req := new(dns.Msg).SetQuestion(wire.ProbeName, dns.TypeTXT)
		req.Id = uint16(i)
		data, e := req.Pack()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = sock.Write(data); e != nil {
			t.Fatal(e)
		}
		pending[req.Id] = true
	}
	var buf [2048]byte
	for len(pending) > 0 {
		n, e := sock.Read(buf[:])
		if e != nil {
			t.Fatal(e)
		}
		r := new(dns.Msg)
		if r.Unpack(buf[:n]) != nil || !r.Response || !pending[r.Id] || len(r.Answer) != 1 {
			t.Fatal("mismatched or duplicate DNS answer")
		}
		delete(pending, r.Id)
	}
	dc, err := gonet.DialContextTCP(ctx, s, target, ipv4.ProtocolNumber)
	if err != nil {
		t.Fatal(err)
	}
	defer dc.Close()
	_ = dc.SetDeadline(time.Now().Add(3 * time.Second))
	for i := 0; i < 2; i++ {
		req := new(dns.Msg).SetQuestion(wire.ProbeName, dns.TypeTXT)
		data, e := req.Pack()
		if e != nil {
			t.Fatal(e)
		}
		if _, e = dc.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(data))), data...)); e != nil {
			t.Fatal(e)
		}
		if _, e = io.ReadFull(dc, buf[:2]); e != nil {
			t.Fatal(e)
		}
		length := int(binary.BigEndian.Uint16(buf[:2]))
		if length < 12 || length > len(buf) {
			t.Fatal("bad DNS frame")
		}
		if _, e = io.ReadFull(dc, buf[:length]); e != nil {
			t.Fatal(e)
		}
		r := new(dns.Msg)
		if r.Unpack(buf[:length]) != nil || !r.Response || r.Id != req.Id || len(r.Answer) != 1 {
			t.Fatal("invalid DNS over TCP")
		}
	}
	t.Log("8 pipelined UDP replies and two messages on one TCP connection")
}
