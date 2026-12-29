package main

import (
	"bufio"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func (p Listener) addr() string { return net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) }
func (p Listener) validate() error {
	bind, e := netip.ParseAddr(p.Host)
	if e != nil || !bind.Is4() || (!bind.IsPrivate() && !bind.IsLoopback()) || p.Port < 1024 || p.Port > 65535 ||
		!iface.MatchString(p.Device) || len(p.Allow) == 0 || len(p.Allow) > 32 || len(p.User) > 128 ||
		(p.User == "") != (p.Password == "") || p.Password != "" && len(p.Password) < 12 || len(p.Password) > 255 {
		return invalid
	}
	if p.Mode != "socks5" && p.Mode != "mixed" && p.Mode != "http" || p.UDP && p.Mode == "http" {
		return invalid
	}
	if strings.ContainsAny(p.User, ":\r\n") || strings.ContainsAny(p.Password, "\r\n") {
		return invalid
	}
	nic, e := net.InterfaceByName(p.Device)
	if e != nil {
		return invalid
	}
	addrs, e := nic.Addrs()
	if e != nil {
		return invalid
	}
	local := false
	for _, a := range addrs {
		if n, e := netip.ParsePrefix(a.String()); e == nil && n.Addr() == bind {
			local = true
			break
		}
	}
	if !local {
		return refused
	}
	for _, prefix := range p.Allow {
		block, e := netip.ParsePrefix(prefix)
		if e != nil || block != block.Masked() || !block.Addr().Is4() || bind.IsLoopback() != block.Addr().IsLoopback() {
			return invalid
		}
		good := false
		for _, n := range parseNets("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8") {
			if n.Contains(block.Addr()) && n.Bits() <= block.Bits() {
				good = true
			}
		}
		if !good {
			return refused
		}
	}
	return nil
}
func (p Listener) allowed(ip netip.Addr) bool {
	for _, s := range p.Allow {
		if n, e := netip.ParsePrefix(s); e == nil && n.Contains(ip.Unmap()) {
			return true
		}
	}
	return false
}

type counts struct {
	tx, rx, attempts, accepted, failed, udp, live atomic.Int64
}
type proxy struct {
	cfg        Listener
	route      *resolver
	counts     *counts
	udpTimeout time.Duration
	sessions   chan struct{}
	flows      chan struct{}
	limitsMu   sync.Mutex
	limits     map[netip.Addr]counter
}
type counter struct {
	minute int64
	total  int
}

func (p *proxy) access(ip netip.Addr) bool {
	if !p.cfg.allowed(ip) {
		return false
	}
	if p.cfg.User == "" {
		return true
	}
	p.limitsMu.Lock()
	defer p.limitsMu.Unlock()
	now := time.Now().Unix() / 60
	item := p.limits[ip]
	if item.minute != now {
		item = counter{minute: now}
	}
	if item.total >= 32 {
		return false
	}
	if len(p.limits) >= 1024 {
		for addr, row := range p.limits {
			if row.minute != now {
				delete(p.limits, addr)
			}
		}
		if len(p.limits) >= 1024 {
			return false
		}
	}
	return true
}
func (p *proxy) badAuth(ip netip.Addr) {
	p.limitsMu.Lock()
	defer p.limitsMu.Unlock()
	now := time.Now().Unix() / 60
	row := p.limits[ip]
	if row.minute != now {
		row = counter{minute: now}
	}
	row.total++
	p.limits[ip] = row
}
func (p *proxy) listen(ctx context.Context) (net.Listener, error) {
	cfg := p.cfg
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	lc := net.ListenConfig{Control: restrict(cfg.Device)}
	l, e := lc.Listen(ctx, "tcp4", cfg.addr())
	if e != nil {
		return nil, unavailable
	}
	p.limits = map[netip.Addr]counter{}
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	go func() {
		for {
			c, e := l.Accept()
			if e != nil {
				return
			}
			ip := c.RemoteAddr().(*net.TCPAddr).AddrPort().Addr().Unmap()
			p.counts.attempts.Add(1)
			if !p.access(ip) {
				c.Close()
				continue
			}
			select {
			case p.sessions <- struct{}{}:
				go func() { defer func() { <-p.sessions }(); p.handle(ctx, c, ip) }()
			default:
				c.Close()
			}
		}
	}()
	return l, nil
}
func auth(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }
func (p *proxy) socksAuth(r *bufio.Reader, w io.Writer) error {
	hello, e := take(r, 2)
	if e != nil || hello[0] != 5 || hello[1] == 0 {
		return invalid
	}
	methods, e := take(r, int(hello[1]))
	if e != nil {
		return e
	}
	selected := byte(0)
	if p.cfg.User != "" {
		selected = 2
	}
	match := false
	for _, m := range methods {
		if m == selected {
			match = true
		}
	}
	if !match {
		w.Write([]byte{5, 255})
		return refused
	}
	if _, e = w.Write([]byte{5, selected}); e != nil {
		return e
	}
	if selected == 0 {
		return nil
	}
	hdr, e := take(r, 2)
	if e != nil || hdr[0] != 1 || hdr[1] == 0 {
		return invalid
	}
	user, e := take(r, int(hdr[1]))
	if e != nil {
		return invalid
	}
	size, e := take(r, 1)
	if e != nil || size[0] == 0 {
		return invalid
	}
	pass, e := take(r, int(size[0]))
	if e != nil {
		return invalid
	}
	if !auth(string(user), p.cfg.User) || !auth(string(pass), p.cfg.Password) {
		w.Write([]byte{1, 1})
		return refused
	}
	_, e = w.Write([]byte{1, 0})
	return e
}
func (p *proxy) handle(ctx context.Context, c net.Conn, ip netip.Addr) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(10 * time.Second))
	limited := &io.LimitedReader{R: c, N: 32768}
	r := bufio.NewReader(limited)
	first, e := r.Peek(1)
	if e != nil {
		return
	}
	cfg := p.cfg
	isSOCKS := first[0] == 5
	var addr string
	var req *http.Request
	if isSOCKS {
		if cfg.Mode == "http" {
			return
		}
		if e := p.socksAuth(r, c); e != nil {
			p.badAuth(ip)
			return
		}
		hdr, err := take(r, 3)
		if err != nil || hdr[0] != 5 || hdr[2] != 0 {
			return
		}
		addr, err = decodeAddr(r)
		if err != nil {
			return
		}
		if hdr[1] == 3 && p.cfg.UDP {
			limited.N = 1 << 62
			p.associate(ctx, c, r, ip, addr)
			return
		}
		if hdr[1] != 1 {
			c.Write([]byte{5, 7, 0, 1, 0, 0, 0, 0, 0, 0})
			return
		}
	} else {
		if cfg.Mode == "socks5" {
			return
		}
		var err error
		req, err = http.ReadRequest(r)
		if err != nil || req.ProtoMajor != 1 {
			return
		}
		if cfg.User != "" && !auth(req.Header.Get("Proxy-Authorization"), "Basic "+base64.StdEncoding.EncodeToString([]byte(cfg.User+":"+cfg.Password))) {
			p.badAuth(ip)
			io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"UDR-VLESS\"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
			return
		}
		addr = req.Host
		if req.Method != "CONNECT" {
			if req.URL.Scheme != "http" || req.URL.Host == "" || req.URL.User != nil {
				return
			}
			addr = req.URL.Host
			if req.URL.Port() == "" {
				addr = net.JoinHostPort(req.URL.Hostname(), "80")
			}
			for _, k := range []string{"Proxy-Authorization", "Proxy-Connection", "Connection", "Keep-Alive", "Upgrade", "Trailer"} {
				req.Header.Del(k)
			}
			req.Close = true
		}
	}
	limited.N = 1 << 62
	parent, cancel := context.WithTimeout(ctx, 12*time.Second)
	remote, err := p.route.dial(parent, "tcp", addr)
	cancel()
	if err != nil {
		p.counts.failed.Add(1)
		if isSOCKS {
			c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		} else {
			io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
		}
		return
	}
	defer remote.Close()
	finish := context.AfterFunc(ctx, func() { remote.Close() })
	defer finish()
	p.counts.accepted.Add(1)
	p.counts.live.Add(1)
	defer p.counts.live.Add(-1)
	c.SetDeadline(time.Time{})
	if isSOCKS {
		if _, e := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); e != nil {
			return
		}
	} else if req.Method == "CONNECT" {
		if _, e := io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n"); e != nil {
			return
		}
	} else {
		c.SetDeadline(time.Now().Add(2 * time.Minute))
		remote.SetDeadline(time.Now().Add(2 * time.Minute))
		if req.Write(counting{remote, &p.counts.tx}) != nil {
			return
		}
		io.Copy(counting{c, &p.counts.rx}, remote)
		return
	}
	up := make(chan struct{})
	go func() {
		defer close(up)
		io.Copy(counting{remote, &p.counts.tx}, r)
		if dst, ok := remote.(interface{ CloseWrite() error }); ok {
			dst.CloseWrite()
		}
		remote.SetReadDeadline(time.Now().Add(30 * time.Second))
	}()
	io.Copy(counting{c, &p.counts.rx}, remote)
	c.Close()
	remote.Close()
	<-up
}

type counting struct {
	w     io.Writer
	total *atomic.Int64
}

func (w counting) Write(b []byte) (int, error) {
	n, e := w.w.Write(b)
	w.total.Add(int64(n))
	return n, e
}

// The UDP relay inherits the TCP peer and ingress interface. It lives only
// as long as that authenticated control connection and never listens on WAN.
func (p *proxy) associate(parent context.Context, control net.Conn, r *bufio.Reader, ip netip.Addr, requested string) {
	peer, e := netip.ParseAddrPort(requested)
	if e != nil || !peer.Addr().IsUnspecified() && peer.Addr().Unmap() != ip {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	lc := net.ListenConfig{Control: restrict(p.cfg.Device)}
	relay, e := lc.ListenPacket(ctx, "udp4", net.JoinHostPort(p.cfg.Host, "0"))
	if e != nil {
		return
	}
	defer relay.Close()
	resp, e := encodeAddr(relay.LocalAddr().String())
	if e != nil {
		return
	}
	if _, e = control.Write(append([]byte{5, 0, 0}, resp...)); e != nil {
		return
	}
	control.SetDeadline(time.Time{})
	p.counts.udp.Add(1)
	p.counts.live.Add(1)
	defer p.counts.live.Add(-1)
	go func() { io.Copy(io.Discard, r); cancel(); relay.Close() }()
	var mu sync.Mutex
	routes := map[string]net.Conn{}
	defer func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range routes {
			c.Close()
		}
	}()
	pkt := make([]byte, 65535)
	port := peer.Port()
	for {
		relay.SetReadDeadline(time.Now().Add(p.udpTimeout))
		n, client, e := relay.ReadFrom(pkt)
		if e != nil {
			return
		}
		src := client.(*net.UDPAddr).AddrPort()
		if src.Addr().Unmap() != ip || port != 0 && src.Port() != port {
			continue
		}
		target, payload, e := decodeDatagram(pkt[:n])
		if e != nil || len(payload) > 65507 {
			continue
		}
		port = src.Port()
		mu.Lock()
		flow := routes[target]
		size := len(routes)
		mu.Unlock()
		if flow == nil {
			if size >= 24 {
				continue
			}
			select {
			case p.flows <- struct{}{}:
			default:
				continue
			}
			child, stop := context.WithTimeout(ctx, 6*time.Second)
			flow, e = p.route.dial(child, "udp", target)
			stop()
			if e != nil {
				<-p.flows
				p.counts.failed.Add(1)
				continue
			}
			mu.Lock()
			routes[target] = flow
			mu.Unlock()
			go func(key string, stream net.Conn, who net.Addr) {
				defer func() {
					mu.Lock()
					delete(routes, key)
					mu.Unlock()
					stream.Close()
					<-p.flows
				}()
				header, e := front(key)
				if e != nil {
					return
				}
				buffer := make([]byte, 65535)
				copy(buffer, header)
				for {
					stream.SetReadDeadline(time.Now().Add(p.udpTimeout))
					n, e := stream.Read(buffer[len(header):])
					if e != nil {
						return
					}
					if _, e = relay.WriteTo(buffer[:len(header)+n], who); e != nil {
						return
					}
					p.counts.rx.Add(int64(n))
				}
			}(target, flow, client)
		}
		flow.SetWriteDeadline(time.Now().Add(p.udpTimeout))
		if n, e := flow.Write(payload); e == nil {
			p.counts.tx.Add(int64(n))
		} else {
			p.counts.failed.Add(1)
		}
	}
}
