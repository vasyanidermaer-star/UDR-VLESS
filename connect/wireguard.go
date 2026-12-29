package main

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"

	ac "github.com/amnezia-vpn/amneziawg-go/v3/conn"
	ad "github.com/amnezia-vpn/amneziawg-go/v3/device"
	an "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	wc "golang.zx2c4.com/wireguard/conn"
	wd "golang.zx2c4.com/wireguard/device"
	wn "golang.zx2c4.com/wireguard/tun/netstack"
)

type endpoint struct{ netip.AddrPort }

func (e endpoint) ClearSrc()           {}
func (e endpoint) SrcToString() string { return "" }
func (e endpoint) SrcIP() netip.Addr   { return netip.Addr{} }
func (e endpoint) DstIP() netip.Addr   { return e.Addr() }
func (e endpoint) DstToString() string { return e.String() }
func (e endpoint) DstToBytes() []byte  { b, _ := e.MarshalBinary(); return b }

// The encrypted UDP socket is always bound to the selected physical WAN.
// Neither backend uses wg-quick, host route tables, or hooks from a file.
type wgSocket struct {
	dev string
	mu  sync.RWMutex
	udp *net.UDPConn
}

func (b *wgSocket) open(port uint16) (*net.UDPConn, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil {
		return nil, 0, unavailable
	}
	lc := net.ListenConfig{Control: restrict(b.dev)}
	p, e := lc.ListenPacket(context.Background(), "udp", ":"+strconv.Itoa(int(port)))
	if e != nil {
		return nil, 0, e
	}
	b.udp = p.(*net.UDPConn)
	return b.udp, uint16(p.LocalAddr().(*net.UDPAddr).Port), nil
}
func (b *wgSocket) send(bufs [][]byte, remote string) error {
	addr, e := netip.ParseAddrPort(remote)
	if e != nil {
		return invalid
	}
	b.mu.RLock()
	p := b.udp
	b.mu.RUnlock()
	if p == nil {
		return net.ErrClosed
	}
	for _, buf := range bufs {
		if _, e = p.WriteToUDPAddrPort(buf, addr); e != nil {
			return e
		}
	}
	return nil
}
func (b *wgSocket) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp == nil {
		return nil
	}
	e := b.udp.Close()
	b.udp = nil
	return e
}
func (b *wgSocket) BatchSize() int { return 1 }
func (b *wgSocket) SetMark(mark uint32) error {
	if mark != 0 {
		return refused
	}
	return nil
}
func receive(c *net.UDPConn, bufs [][]byte, sizes []int) (endpoint, error) {
	n, a, err := c.ReadFromUDPAddrPort(bufs[0])
	if err != nil {
		return endpoint{}, err
	}
	sizes[0] = n
	return endpoint{netip.AddrPortFrom(a.Addr().Unmap(), a.Port())}, nil
}

type awgBind struct{ *wgSocket }

func (b awgBind) Open(port uint16) ([]ac.ReceiveFunc, uint16, error) {
	p, actual, e := b.open(port)
	if e != nil {
		return nil, 0, e
	}
	return []ac.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []ac.Endpoint) (int, error) {
		ep, e := receive(p, bufs, sizes)
		if e != nil {
			return 0, e
		}
		eps[0] = ep
		return 1, nil
	}}, actual, nil
}
func (b awgBind) Send(bufs [][]byte, ep ac.Endpoint) error { return b.send(bufs, ep.DstToString()) }
func (b awgBind) ParseEndpoint(s string) (ac.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	return endpoint{a}, e
}

type wgBind struct{ *wgSocket }

func (b wgBind) Open(port uint16) ([]wc.ReceiveFunc, uint16, error) {
	p, actual, e := b.open(port)
	if e != nil {
		return nil, 0, e
	}
	return []wc.ReceiveFunc{func(bufs [][]byte, sizes []int, eps []wc.Endpoint) (int, error) {
		ep, e := receive(p, bufs, sizes)
		if e != nil {
			return 0, e
		}
		eps[0] = ep
		return 1, nil
	}}, actual, nil
}
func (b wgBind) Send(bufs [][]byte, ep wc.Endpoint) error { return b.send(bufs, ep.DstToString()) }
func (b wgBind) ParseEndpoint(s string) (wc.Endpoint, error) {
	a, e := netip.ParseAddrPort(s)
	return endpoint{a}, e
}

func checkUAPI(c *Config) error {
	if len(c.Addresses) == 0 || len(c.Addresses) > 16 || c.MTU < 576 || c.MTU > 9000 || len(c.UAPI) > 65536 {
		return invalid
	}
	for _, ip := range c.Addresses {
		a, e := netip.ParseAddr(ip)
		if e != nil || a.Zone() != "" || a.IsUnspecified() || a.IsMulticast() {
			return invalid
		}
	}
	private, peers, endpoints := 0, 0, 0
	for _, line := range strings.Split(strings.TrimSuffix(c.UAPI, "\n"), "\n") {
		key, s, ok := strings.Cut(line, "=")
		if !ok || s == "" || strings.ContainsAny(s, "\r\x00") {
			return invalid
		}
		switch key {
		case "private_key", "public_key", "preshared_key":
			decoded, e := hex.DecodeString(s)
			if e != nil || len(decoded) != 32 {
				return invalid
			}
			if key == "private_key" {
				private++
			}
			if key == "public_key" {
				peers++
			}
		case "endpoint":
			a, e := netip.ParseAddrPort(s)
			if e != nil || a.Port() == 0 || !public(a.Addr()) {
				return refused
			}
			endpoints++
		case "allowed_ip":
			if _, e := netip.ParsePrefix(s); e != nil {
				return invalid
			}
		case "listen_port", "persistent_keepalive_interval":
			v, e := strconv.ParseUint(s, 10, 16)
			if e != nil || key == "listen_port" && v != 0 && v < 1024 {
				return invalid
			}
		case "jc", "jmin", "jmax", "s1", "s2", "s3", "s4", "h1", "h2", "h3", "h4", "i1", "i2", "i3", "i4", "i5":
			if c.Kind != "amneziawg" || len(s) > 2048 {
				return invalid
			}
			if key[0] == 's' || key[0] == 'j' {
				n, e := strconv.ParseUint(s, 10, 16)
				if e != nil || n > 2048 || key == "jc" && n > 128 {
					return invalid
				}
			}
		default:
			return invalid
		}
	}
	if private != 1 || peers == 0 || peers > 16 || peers != endpoints {
		return invalid
	}
	return nil
}

type wgDevice interface {
	Close()
	Up() error
	IpcGet() (string, error)
	IpcSet(string) error
}
type netStack interface {
	DialContext(context.Context, string, string) (net.Conn, error)
}
type wgClient struct {
	device wgDevice
	stack  netStack
	socket *wgSocket
}

func newWG(c *Config) (Egress, error) {
	ips := []netip.Addr{}
	for _, ip := range c.Addresses {
		addr, e := netip.ParseAddr(ip)
		if e != nil {
			return nil, invalid
		}
		ips = append(ips, addr)
	}
	b := &wgSocket{dev: c.WAN}
	out := &wgClient{socket: b}
	if c.Kind == "amneziawg" {
		nic, ns, e := an.CreateNetTUN(ips, nil, c.MTU)
		if e != nil {
			return nil, unavailable
		}
		out.stack = ns
		out.device = ad.NewDevice(nic, awgBind{b}, ad.NewLogger(ad.LogLevelSilent, ""))
	} else {
		nic, ns, e := wn.CreateNetTUN(ips, nil, c.MTU)
		if e != nil {
			return nil, unavailable
		}
		out.stack = ns
		out.device = wd.NewDevice(nic, wgBind{b}, wd.NewLogger(wd.LogLevelSilent, ""))
	}
	if out.device.IpcSet(c.UAPI) != nil || out.device.Up() != nil {
		out.Close()
		return nil, invalid
	}
	return out, nil
}
func (c *wgClient) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if _, e := netip.ParseAddrPort(addr); e != nil {
		return nil, invalid
	}
	return c.stack.DialContext(ctx, network, addr)
}
func (c *wgClient) Close() error { c.device.Close(); return nil }

type PeerStats struct {
	Last int64 `json:"handshake"`
	Rx   int64 `json:"rx"`
	Tx   int64 `json:"tx"`
}

func (c *wgClient) stats() []PeerStats {
	raw, e := c.device.IpcGet()
	if e != nil {
		return nil
	}
	var peers []PeerStats
	for _, line := range strings.Split(raw, "\n") {
		field, value, _ := strings.Cut(line, "=")
		if field == "public_key" {
			peers = append(peers, PeerStats{})
			continue
		}
		if len(peers) == 0 {
			continue
		}
		p := &peers[len(peers)-1]
		n, _ := strconv.ParseInt(value, 10, 64)
		switch field {
		case "rx_bytes":
			p.Rx = n
		case "tx_bytes":
			p.Tx = n
		case "last_handshake_time_sec":
			p.Last = n
		}
	}
	return peers
}
