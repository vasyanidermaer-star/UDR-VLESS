package gateway

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	connectip "github.com/quic-go/connect-ip-go"
	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/netutil"
	"nexustunnel/internal/config"
	"nexustunnel/internal/egress"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/wire"
)

type IPHandler func(context.Context, wire.Packet, *egress.Policy, config.Server)
type account struct {
	user  config.User
	slots chan struct{}
	ip    chan struct{}
}
type Gateway struct {
	Config   config.Server
	Policy   *egress.Policy
	IP       IPHandler
	users    []*account
	listener net.Listener
	serveWG  sync.WaitGroup
	tcp      *http.Server
	udp      *http3.Server
	conn     net.PacketConn
	errors   chan error
	closing  atomic.Bool
	once     sync.Once
}

func New(s config.Server, p *egress.Policy, ip IPHandler) *Gateway {
	g := &Gateway{Config: s, Policy: p, IP: ip, errors: make(chan error, 2)}
	for _, u := range s.Users {
		g.users = append(g.users, &account{u, make(chan struct{}, s.MaxStreams), make(chan struct{}, 2)})
	}
	return g
}
func (g *Gateway) Start(tcp net.Listener, udp net.PacketConn, tc *tls.Config) {
	g.listener = tcp
	proto := &http.Protocols{}
	proto.SetHTTP2(true)
	g.tcp = &http.Server{Handler: g, TLSConfig: tc.Clone(), Protocols: proto,
		ConnContext:       func(ctx context.Context, _ net.Conn) context.Context { return wire.WithFlows(ctx) },
		ReadHeaderTimeout: 10 * time.Second, IdleTimeout: g.Config.Idle(), MaxHeaderBytes: 16384,
		HTTP2:    &http.HTTP2Config{MaxConcurrentStreams: g.Config.MaxStreams + 4, MaxReceiveBufferPerConnection: 3 << 20, MaxReceiveBufferPerStream: 256 << 10},
		ErrorLog: log.New(io.Discard, "", 0)}
	g.serveWG.Add(1)
	go func() {
		defer g.serveWG.Done()
		e := g.tcp.ServeTLS(netutil.LimitListener(tcp, g.Config.MaxConnections), "", "")
		if !g.closing.Load() {
			g.errors <- e
		}
	}()
	if udp != nil {
		g.conn = udp
		tls3 := tc.Clone()
		tls3.NextProtos = []string{http3.NextProtoH3}
		var concurrent atomic.Int64
		g.udp = &http3.Server{Handler: g, TLSConfig: tls3, EnableDatagrams: true, IdleTimeout: g.Config.Idle(), ReadHeaderTimeout: 10 * time.Second, MaxHeaderBytes: 16384,
			QUICConfig: &quic.Config{EnableDatagrams: true, MaxIncomingStreams: int64(g.Config.MaxStreams + 4), MaxIncomingUniStreams: 8, MaxStreamReceiveWindow: 256 << 10, MaxConnectionReceiveWindow: 4 << 20, MaxIdleTimeout: g.Config.Idle(), HandshakeIdleTimeout: 8 * time.Second},
			ConnContext: func(ctx context.Context, c *quic.Conn) context.Context {
				if concurrent.Add(1) > int64(g.Config.MaxConnections) {
					_ = c.CloseWithError(0x107, "busy")
				}
				context.AfterFunc(c.Context(), func() { concurrent.Add(-1) })
				return wire.WithFlows(ctx)
			}}
		g.serveWG.Add(1)
		go func() {
			defer g.serveWG.Done()
			e := g.udp.Serve(udp)
			if !g.closing.Load() {
				g.errors <- e
			}
		}()
	}
}
func (g *Gateway) Errors() <-chan error { return g.errors }
func (g *Gateway) Close() {
	g.once.Do(func() {
		g.closing.Store(true)
		if g.listener != nil {
			_ = g.listener.Close()
		}
		if g.tcp != nil {
			_ = g.tcp.Close()
		}
		if g.udp != nil {
			_ = g.udp.Close()
			_ = g.conn.Close()
		}
		g.serveWG.Wait()
		if g.Policy.Resolver != nil {
			g.Policy.Resolver.Close()
		}
	})
}
func (g *Gateway) authenticate(r *http.Request) *account {
	var token, cert string
	if len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
		cert = config.Digest(r.TLS.PeerCertificates[0].Raw)
	}
	if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") && identity.ValidToken(v[7:]) {
		token = config.Digest([]byte(v[7:]))
	}
	for _, u := range g.users {
		if token != "" && subtle.ConstantTimeCompare([]byte(token), []byte(u.user.TokenHash)) == 1 || cert != "" && subtle.ConstantTimeCompare([]byte(cert), []byte(u.user.CertificateHash)) == 1 {
			return u
		}
	}
	return nil
}
func reject(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Nexus-Error", code)
	w.WriteHeader(status)
}
func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 || !(r.ProtoMajor == 2 && r.TLS.NegotiatedProtocol == "h2" || r.ProtoMajor == 3 && r.TLS.NegotiatedProtocol == "h3") {
		reject(w, 400, "transport")
		return
	}
	w.Header().Set(wire.Header, wire.Version)
	w.Header().Set("Cache-Control", "no-store")
	a := g.authenticate(r)
	if a == nil {
		reject(w, 401, "auth")
		return
	}
	if r.Header.Get(wire.Header) != wire.Version {
		reject(w, 426, "version")
		return
	}
	if r.Method == http.MethodGet && r.URL.Path == wire.Hello {
		features := []string{"connect", "echo", "proxy-echo"}
		if r.ProtoMajor == 3 || strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
			features = append(features, "connect-udp")
		}
		if g.IP != nil {
			features = append(features, "ip-mtu-echo")
			if r.ProtoMajor == 3 {
				features = append(features, "connect-ip")
			} else {
				features = append(features, "ip-stream")
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(wire.HelloReply{Version: wire.Version, Node: g.Config.Node, Features: features, Limit: g.Config.MaxStreams, IPv6: g.Config.IPv6})
		return
	}
	if r.Method == http.MethodPost && r.URL.Path == wire.Echo {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(g.Config.Dial()))
		b, e := io.ReadAll(io.LimitReader(r.Body, 33))
		if e != nil || len(b) != 32 {
			reject(w, 400, "challenge")
			return
		}
		w.Header().Set(wire.FlowHeader, strconv.FormatInt(wire.FlowCount(r.Context()), 10))
		_, _ = w.Write(b)
		return
	}
	select {
	case a.slots <- struct{}{}:
		defer func() { <-a.slots }()
	default:
		reject(w, 429, "limit")
		return
	}
	proto := r.Header.Get(":protocol")
	if r.ProtoMajor == 3 && !strings.HasPrefix(r.Proto, "HTTP/") {
		proto = r.Proto
	}
	switch {
	case r.Method == "CONNECT" && proto == "" && r.URL.Path == "":
		g.stream(w, r)
	case r.Method == "CONNECT" && proto == "connect-udp":
		g.udpRequest(w, r)
	case (r.Method == "CONNECT" && proto == "connect-ip" && r.ProtoMajor == 3) || (r.Method == "POST" && r.URL.Path == wire.IPStream && r.ProtoMajor == 2):
		if g.IP == nil {
			reject(w, 501, "ip")
			return
		}
		select {
		case a.ip <- struct{}{}:
			defer func() { <-a.ip }()
		default:
			reject(w, 429, "ip-limit")
			return
		}
		g.serveIP(w, r)
	default:
		reject(w, 404, "operation")
	}
}
func (g *Gateway) dial(w http.ResponseWriter, r *http.Request, network, target string) net.Conn {
	ctx, cancel := context.WithTimeout(r.Context(), g.Config.Dial())
	defer cancel()
	c, e := g.Policy.Dial(ctx, network, target)
	if e != nil {
		if errors.Is(e, egress.ErrDenied) {
			reject(w, 403, "destination")
		} else {
			reject(w, 502, "dial")
		}
		return nil
	}
	return c
}
func (g *Gateway) stream(w http.ResponseWriter, r *http.Request) {
	if r.Host == wire.ProxyEcho {
		// This virtual CONNECT destination has no socket or resolver. Bound the
		// reply to the request size to avoid amplification or stalled readers.
		ctl := http.NewResponseController(w)
		deadline := time.Now().Add(20 * time.Second)
		_ = ctl.SetReadDeadline(deadline)
		_ = ctl.SetWriteDeadline(deadline)
		w.WriteHeader(http.StatusOK)
		if ctl.Flush() == nil {
			_, _ = wire.Transfer(wire.Flusher{W: w}, io.LimitReader(r.Body, wire.ProxyEchoBytes))
		}
		return
	}
	conn := g.dial(w, r, "tcp", r.Host)
	if conn == nil {
		return
	}
	defer conn.Close()
	c := &wire.IdleConn{Conn: conn, Idle: g.Config.Idle()}
	stop := context.AfterFunc(r.Context(), func() { _ = c.Close() })
	defer stop()
	w.WriteHeader(200)
	if wire.Flush(w) != nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, e := wire.Transfer(c, r.Body)
		if e != nil {
			_ = c.Close()
			return
		}
		_ = c.CloseWrite()
	}()
	_, e := wire.Transfer(wire.Flusher{W: w}, c)
	_ = conn.Close()
	_ = r.Body.Close()
	<-done
	if e != nil && !errors.Is(e, net.ErrClosed) && r.Context().Err() == nil {
		panic(http.ErrAbortHandler)
	}
}
func (g *Gateway) udpRequest(w http.ResponseWriter, r *http.Request) {
	tpl, e := wire.Template(r.Host, wire.UDPPath)
	if e != nil {
		reject(w, 400, "authority")
		return
	}
	copyReq := *r
	copyReq.Proto = "connect-udp"
	pr, e := masque.ParseProxyRequest(&copyReq, tpl)
	if e != nil {
		reject(w, 400, "udp-template")
		return
	}
	conn := g.dial(w, r, "udp", pr.Target)
	if conn == nil {
		return
	}
	defer conn.Close()
	if err := dontFragment(conn); err != nil {
		reject(w, 502, "udp-mtu")
		return
	}
	stop := context.AfterFunc(r.Context(), func() { _ = conn.Close() })
	defer stop()
	w.Header().Set("Proxy-Status", fmt.Sprintf("nexus; next-hop=%q", conn.RemoteAddr().String()))
	if r.ProtoMajor == 3 {
		g.h3Datagrams(w, r, conn)
		return
	}
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(200)
	if wire.Flush(w) != nil {
		return
	}
	caps := &wire.Capsules{Parser: http3.NewCapsuleParser(r.Body), W: wire.Flusher{W: w}, C: r.Body, Max: 65507}
	c := &wire.IdleConn{Conn: conn, Idle: g.Config.Idle()}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer conn.Close()
		b := make([]byte, 65507)
		for {
			n, e := caps.ReadPacket(b)
			if e != nil {
				return
			}
			if _, e = c.Write(b[:n]); e != nil && !tooBig(e) {
				return
			}
		}
	}()
	b := make([]byte, 65507)
	for {
		n, e := c.Read(b)
		if e != nil {
			break
		}
		if _, e = caps.WritePacket(b[:n]); e != nil {
			break
		}
	}
	_ = caps.Close()
	_ = conn.Close()
	<-done
}
func (g *Gateway) serveIP(w http.ResponseWriter, r *http.Request) {
	var pkt wire.Packet
	if r.ProtoMajor == 3 {
		tpl, e := wire.Template(r.Host, wire.IPPath)
		if e != nil {
			reject(w, 400, "authority")
			return
		}
		req, e := connectip.ParseProxyRequest(r, tpl)
		if e != nil {
			reject(w, 400, "ip-template")
			return
		}
		c, e := (&connectip.Proxy{}).Proxy(w, req)
		if e != nil {
			return
		}
		defer c.Close()
		prefixes, routes := wire.IPConfig(g.Config.IPv6)
		if c.AssignAddresses(slices.Clone(prefixes)) != nil || c.AdvertiseRoute(routes) != nil {
			return
		}
		pkt = c
	} else {
		w.Header().Set("Content-Type", "application/nexus-ip")
		w.WriteHeader(200)
		if wire.Flush(w) != nil {
			return
		}
		pkt = &wire.Capsules{Parser: http3.NewCapsuleParser(r.Body), W: wire.Flusher{W: w}, C: r.Body, Max: wire.MTU}
	}
	g.IP(r.Context(), pkt, g.Policy, g.Config)
}
