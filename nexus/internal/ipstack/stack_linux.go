//go:build linux

// Package ipstack terminates one independent virtual IP network per tunnel.
// No host routes, kernel forwarding, raw sockets or netfilter changes are needed.
package ipstack

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"

	"nexustunnel/internal/config"
	"nexustunnel/internal/egress"
	"nexustunnel/internal/wire"
)

type network struct {
	ctx    context.Context
	policy *egress.Policy
	config config.Server
	slots  chan struct{}
	dnsTCP chan struct{}
}

var resolver = netip.MustParseAddrPort(wire.DNS + ":53")

func newStack() (*stack.Stack, *channel.Endpoint) {
	s := stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol}})
	link := channel.New(256, wire.MTU, "")
	if e := s.CreateNIC(1, link); e != nil {
		panic(e)
	}
	s.SetRouteTable([]tcpip.Route{{Destination: header.IPv4EmptySubnet, NIC: 1}, {Destination: header.IPv6EmptySubnet, NIC: 1}})
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPReceiveBufferSizeRangeOption{Min: 4096, Default: 65536, Max: 262144})
	_ = s.SetTransportProtocolOption(tcp.ProtocolNumber, &tcpip.TCPSendBufferSizeRangeOption{Min: 4096, Default: 65536, Max: 262144})
	return s, link
}
func Serve(ctx context.Context, pkt wire.Packet, policy *egress.Policy, cfg config.Server) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	n := network{ctx: ctx, policy: policy, config: cfg, slots: make(chan struct{}, cfg.MaxStreams), dnsTCP: make(chan struct{}, min(8, cfg.MaxStreams))}
	s, link := newStack()
	defer s.Destroy()
	_ = s.SetPromiscuousMode(1, true)
	_ = s.SetSpoofing(1, true)
	// Reserve the internal destination before handling public UDP flows.
	// A UDP source port is not a persistent DNS connection.
	if e := s.AddProtocolAddress(1, tcpip.ProtocolAddress{Protocol: ipv4.ProtocolNumber, AddressWithPrefix: netip.PrefixFrom(resolver.Addr(), 32)}, stack.AddressProperties{}); e != nil {
		_ = pkt.Close()
		return
	}
	dnsSocket, err := gonet.DialUDP(s, &tcpip.FullAddress{NIC: 1, Addr: resolver.Addr(), Port: resolver.Port()}, nil, ipv4.ProtocolNumber)
	if err != nil {
		_ = pkt.Close()
		return
	}
	dnsDone := make(chan struct{})
	go func() {
		defer close(dnsDone)
		n.serveDNS(dnsSocket)
	}()

	s.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(s, 65536, cfg.MaxStreams, n.tcp).HandlePacket)
	s.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(s, n.udp).HandlePacket)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			p := link.ReadContext(ctx)
			if p == nil {
				return
			}
			view := p.ToView()
			p.DecRef()
			icmp, e := pkt.WritePacket(view.AsSlice())
			view.Release()
			if e != nil {
				_ = pkt.Close()
				return
			}
			if len(icmp) > 0 {
				inject(link, icmp)
			}
		}
	}()
	b := make([]byte, 65536)
	for {
		size, e := pkt.ReadPacket(b)
		if e != nil {
			break
		}
		if size > wire.MTU || size < 20 {
			continue
		}
		data := b[:size]
		var src netip.Addr
		switch data[0] >> 4 {
		case 4:
			src = netip.AddrFrom4([4]byte(data[12:16]))
		case 6:
			if !cfg.IPv6 || size < 40 {
				continue
			}
			src = netip.AddrFrom16([16]byte(data[8:24]))
		default:
			continue
		}
		if !wire.ValidSource(src) {
			continue
		}
		inject(link, data)
	}
	cancel()
	_ = dnsSocket.Close()
	_ = pkt.Close()
	<-dnsDone
	<-done
}
func inject(link *channel.Endpoint, b []byte) {
	if len(b) == 0 {
		return
	}
	protocol := ipv4.ProtocolNumber
	if b[0]>>4 == 6 {
		protocol = ipv6.ProtocolNumber
	}
	p := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(append([]byte(nil), b...))})
	link.InjectInbound(protocol, p)
	p.DecRef()
}
func (n *network) acquire(id stack.TransportEndpointID) chan struct{} {
	if !wire.ValidSource(id.Remote.Addr()) {
		return nil
	}
	slots := n.slots
	if id.Local == resolver {
		slots = n.dnsTCP
	} else if !n.policy.Allowed(id.Local) {
		return nil
	}
	select {
	case slots <- struct{}{}:
		return slots
	default:
		return nil
	}
}
func (n *network) dial(proto string, dst netip.AddrPort) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(n.ctx, n.config.Dial())
	defer cancel()
	return n.policy.Dial(ctx, proto, dst.String())
}
func (n *network) tcp(req *tcp.ForwarderRequest) {
	id := req.ID()
	slots := n.acquire(id)
	if slots == nil {
		req.Complete(true)
		return
	}
	defer func() { <-slots }()
	var out net.Conn
	if id.Local != resolver {
		var err error
		out, err = n.dial("tcp", id.Local)
		if err != nil {
			req.Complete(true)
			return
		}
		defer out.Close()
	}
	var wq waiter.Queue
	ep, e := req.CreateEndpoint(&wq)
	req.Complete(e != nil)
	if e != nil {
		return
	}
	client := gonet.NewTCPConn(&wq, ep)
	defer client.Close()
	if id.Local == resolver {
		n.tcpDNS(client)
		return
	}
	defer wire.CountFlow(n.ctx)()
	stop := context.AfterFunc(n.ctx, func() { _ = out.Close(); _ = client.Close() })
	defer stop()
	remote := &wire.IdleConn{Conn: out, Idle: n.config.Idle()}
	local := &wire.IdleConn{Conn: client, Idle: n.config.Idle()}
	done := make(chan struct{})
	go func() { defer close(done); _, _ = wire.Transfer(remote, local); _ = remote.CloseWrite() }()
	_, _ = wire.Transfer(local, remote)
	_ = local.CloseWrite()
	select {
	case <-done:
		return
	case <-n.ctx.Done():
	case <-time.After(5 * time.Second):
	}
	_ = local.Close()
	_ = remote.Close()
	<-done
}
func (n *network) udp(req *udp.ForwarderRequest) bool {
	id := req.ID()
	if id.Local == resolver {
		return false
	}
	slots := n.acquire(id)
	if slots == nil {
		return false
	}
	var wq waiter.Queue
	ep, e := req.CreateEndpoint(&wq)
	if e != nil {
		<-slots
		return false
	}
	local := gonet.NewUDPConn(&wq, ep)
	go func() {
		defer func() { <-slots }()
		defer local.Close()
		up, e := n.dial("udp", id.Local)
		if e != nil {
			return
		}
		defer up.Close()
		defer wire.CountFlow(n.ctx)()
		stop := context.AfterFunc(n.ctx, func() { _ = up.Close(); _ = local.Close() })
		defer stop()
		done := make(chan struct{})
		copyDgrams := func(dst, src net.Conn) {
			buf := make([]byte, 65535)
			for {
				_ = src.SetReadDeadline(time.Now().Add(60 * time.Second))
				size, e := src.Read(buf)
				if e != nil {
					return
				}
				if _, e = dst.Write(buf[:size]); e != nil {
					return
				}
			}
		}
		go func() { defer close(done); defer up.Close(); copyDgrams(up, local) }()
		copyDgrams(local, up)
		_ = local.Close()
		<-done
	}()
	return true
}

type dnsJob struct {
	peer net.Addr
	data []byte
}

// UDP is connectionless. Bound the outstanding work per tunnel instead of
// allocating an endpoint and an idle timer for every resolver source port.
func (n *network) serveDNS(c net.PacketConn) {
	parallel := min(8, n.config.MaxStreams)
	jobs := make(chan dnsJob, 2*parallel)
	var workers sync.WaitGroup
	for range parallel {
		workers.Go(func() {
			for job := range jobs {
				if n.ctx.Err() != nil {
					return
				}
				reply := n.dnsAnswer(job.data, false)
				if reply != nil {
					_, _ = c.WriteTo(reply, job.peer)
				}
			}
		})
	}
	defer func() { close(jobs); workers.Wait() }()
	buf := make([]byte, 65535)
	for {
		size, peer, err := c.ReadFrom(buf)
		if err != nil || n.ctx.Err() != nil {
			return
		}
		addr, ok := peer.(*net.UDPAddr)
		if !ok || addr.Port == 0 || !wire.ValidSource(addr.AddrPort().Addr().Unmap()) || size < 12 || len(jobs) == cap(jobs) {
			continue
		}
		jobs <- dnsJob{peer: peer, data: append([]byte(nil), buf[:size]...)}
	}
}

func (n *network) tcpDNS(c net.Conn) {
	stop := context.AfterFunc(n.ctx, func() { _ = c.Close() })
	defer stop()
	b := make([]byte, 65535)
	for {
		_ = c.SetDeadline(time.Now().Add(30 * time.Second))
		if _, err := io.ReadFull(c, b[:2]); err != nil {
			return
		}
		size := int(binary.BigEndian.Uint16(b[:2]))
		if _, err := io.ReadFull(c, b[:size]); err != nil {
			return
		}
		reply := n.dnsAnswer(b[:size], true)
		if len(reply) == 0 || len(reply) > 65535 {
			return
		}
		frame := append(binary.BigEndian.AppendUint16(nil, uint16(len(reply))), reply...)
		if n, err := c.Write(frame); err != nil || n != len(frame) {
			return
		}
	}
}

func (n *network) dnsAnswer(b []byte, tcpMode bool) []byte {
	size := len(b)
	req := new(dns.Msg)
	if req.Unpack(b) != nil || len(req.Question) != 1 || req.Opcode != dns.OpcodeQuery || req.Response || req.Question[0].Qclass != dns.ClassINET {
		return nil
	}
	var err error
	var reply *dns.Msg
	fullProbe := false
	if q := req.Question[0]; q.Name == wire.ProbeName && q.Qtype == dns.TypeTXT {
		reply = new(dns.Msg).SetReply(req)
		reply.Answer = []dns.RR{&dns.TXT{Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{n.config.Node}}}
		if !tcpMode && size == wire.MTU-28 && req.IsEdns0() != nil && req.IsEdns0().UDPSize() >= wire.MTU-28 {
			// A padded reply is only sent to a full-size authenticated probe.
			// Keep this private response on the virtual link, never upstream.
			reply.SetEdns0(wire.MTU-28, false)
			padding := &dns.EDNS0_PADDING{}
			reply.IsEdns0().Option = []dns.EDNS0{padding}
			if pad := size - reply.Len(); pad >= 0 {
				padding.Padding = make([]byte, pad)
				fullProbe = true
			}
		}
	} else if n.policy.Resolver != nil {
		ctx, cancel := context.WithTimeout(n.ctx, n.config.Dial())
		reply, err = n.policy.Resolver.Query(ctx, req)
		cancel()
	}
	if err != nil || reply == nil {
		reply = new(dns.Msg).SetRcode(req, dns.RcodeServerFailure)
	}
	if !tcpMode && !fullProbe {
		limit := 512
		if opt := req.IsEdns0(); opt != nil {
			limit = min(int(opt.UDPSize()), 1232)
		}
		reply.Truncate(limit)
	}
	data, e := reply.Pack()
	if e != nil {
		return nil
	}

	return data
}
