package transport

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"golang.org/x/net/http2"
	"nexustunnel/internal/config"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/wire"
)

var (
	ErrAuth     = errors.New("authentication failed")
	ErrProtocol = errors.New("unexpected TLS, ALPN or Nexus version")
	ErrOffline  = errors.New("tunnel offline")
)

func SecurityError(e error) bool {
	var cv *tls.CertificateVerificationError
	var hn x509.HostnameError
	var ua x509.UnknownAuthorityError
	var ci x509.CertificateInvalidError
	return errors.Is(e, ErrAuth) || errors.Is(e, ErrProtocol) || errors.As(e, &cv) || errors.As(e, &hn) || errors.As(e, &ua) || errors.As(e, &ci) || e != nil && strings.Contains(strings.ToLower(e.Error()), "certificate")
}

type SocketControl func(string, string, syscall.RawConn) error
type Options struct {
	ScheduledChecks bool
	Timeout         time.Duration
	Prepare         func(context.Context, netip.AddrPort) (SocketControl, error)
	PenalizeH3      bool
	RequireIP       bool
	Resolve         func(context.Context, string) ([]netip.Addr, error)
}
type Session struct {
	degraded      atomic.Int32
	ipFlows       atomic.Int64
	Profile       config.Profile
	Endpoint      netip.AddrPort
	Kind          string
	Info          wire.HelloReply
	RTT           time.Duration
	timeout       time.Duration
	token         string
	rt            http.RoundTripper
	h3            *http3.ClientConn
	quicConn      *quic.Conn
	establishedIn time.Duration
	close         func()
	once          sync.Once
}

func (s *Session) IPFlows() int64          { return s.ipFlows.Load() }
func (s *Session) Close() error            { s.once.Do(s.close); return nil }
func (s *Session) Supports(op string) bool { return slices.Contains(s.Info.Features, op) }
func Dial(ctx context.Context, p config.Profile, c identity.Credentials, o Options) (*Session, error) {
	if e := p.Validate(); e != nil {
		return nil, e
	}
	if c.TLS == nil || c.TLS.MinVersion < tls.VersionTLS13 || c.TLS.ServerName != p.ServerName() {
		return nil, ErrProtocol
	}
	if o.Timeout <= 0 {
		o.Timeout = 8 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, o.Timeout)
	defer cancel()
	var ips []netip.Addr
	var e error
	if ip, err := netip.ParseAddr(p.Host); err == nil {
		ips = []netip.Addr{ip.Unmap()}
	} else if o.Resolve != nil {
		ips, e = o.Resolve(ctx, p.Host)
	} else {
		ips, e = net.DefaultResolver.LookupNetIP(ctx, "ip", p.Host)
	}
	if e != nil {
		return nil, e
	}
	if len(ips) == 0 {
		return nil, errors.New("server name did not resolve")
	}
	for i, ip := range ips[:min(4, len(ips))] {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		ap := netip.AddrPortFrom(ip.Unmap(), uint16(p.Port))
		var ctrl SocketControl
		if o.Prepare != nil {
			ctrl, e = o.Prepare(ctx, ap)
			if e != nil {
				continue
			}
		}
		attempt := ctx
		stop := func() {}
		if deadline, ok := ctx.Deadline(); ok && i+1 < min(4, len(ips)) {
			attempt, stop = context.WithTimeout(ctx, max(1500*time.Millisecond, time.Until(deadline)/2))
		}
		var s *Session
		if p.Transport == "auto" {
			s, e = choose(attempt, p, c, o, ap, ctrl)
		} else if until, ok := attempt.Deadline(); ok && p.Transport == "h3" && time.Until(until) >= 3*time.Second {
			// Retry only before handing out a session. Never replay a CONNECT or
			// any application traffic. A new UDP socket can recover from a lost
			// handshake while keeping the original total deadline.
			first, finish := context.WithTimeout(attempt, time.Until(until)/2)
			s, e = open(first, p, c, o, ap, ctrl, "h3")
			finish()
			if e != nil && !SecurityError(e) && attempt.Err() == nil && errors.Is(e, context.DeadlineExceeded) {
				s, e = open(attempt, p, c, o, ap, ctrl, "h3")
			}
		} else {
			s, e = open(attempt, p, c, o, ap, ctrl, p.Transport)
		}
		stop()
		if e == nil || SecurityError(e) {
			return s, e
		}
	}
	return nil, e
}

type result struct {
	s   *Session
	err error
}

func choose(ctx context.Context, p config.Profile, c identity.Credentials, o Options, ap netip.AddrPort, ctrl SocketControl) (*Session, error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := make(chan result, 2)
	for _, k := range []string{"h2", "h3"} {
		go func() { s, e := open(ctx, p, c, o, ap, ctrl, k); out <- result{s, e} }()
	}
	first := <-out
	if SecurityError(first.err) {
		cancel()
		other := <-out
		if other.s != nil {
			other.s.Close()
		}
		return nil, first.err
	}
	if first.err != nil {
		other := <-out
		if other.err != nil {
			return nil, errors.Join(first.err, other.err)
		}
		return other.s, nil
	}
	timer := time.NewTimer(min(700*time.Millisecond, max(150*time.Millisecond, first.s.RTT*3)))
	defer timer.Stop()
	select {
	case other := <-out:
		if SecurityError(other.err) {
			first.s.Close()
			return nil, other.err
		}
		if other.err != nil {
			return first.s, nil
		}
		h2, h3 := first.s, other.s
		if h2.Kind == "h3" {
			h2, h3 = h3, h2
		}
		if !o.PenalizeH3 && h3.preferred(h2, o.RequireIP) {
			h2.Close()
			return h3, nil
		}
		h3.Close()
		return h2, nil
	case <-timer.C:
		cancel()
		go func() {
			if r := <-out; r.s != nil {
				r.s.Close()
			}
		}()
		return first.s, nil
	}
}
func open(ctx context.Context, p config.Profile, c identity.Credentials, o Options, ap netip.AddrPort, ctrl SocketControl, kind string) (s *Session, err error) {
	start := time.Now()
	tc := c.TLS.Clone()
	tc.NextProtos = []string{kind}
	session := &Session{Profile: p, Endpoint: ap, Kind: kind, token: c.Token, timeout: o.Timeout}
	if kind == "h2" {
		dialer := &net.Dialer{Control: ctrl, Timeout: o.Timeout}
		if o.ScheduledChecks {
			dialer.KeepAlive = -1
		}
		raw, e := dialer.DialContext(ctx, "tcp", ap.String())
		if e != nil {
			return nil, e
		}
		tconn := tls.Client(raw, tc)
		if e = tconn.HandshakeContext(ctx); e != nil {
			raw.Close()
			return nil, e
		}
		if tconn.ConnectionState().NegotiatedProtocol != "h2" {
			raw.Close()
			return nil, ErrProtocol
		}
		// x/net with http2legacy exposes the Extended CONNECT pseudo-header.
		tr := &http2.Transport{DisableCompression: true, MaxHeaderListSize: 32768}
		cc, e := tr.NewClientConn(tconn)
		if e != nil {
			raw.Close()
			return nil, e
		}
		session.rt = cc
		session.close = func() { _ = cc.Close() }
	} else {
		lc := net.ListenConfig{Control: ctrl}
		network, bind := "udp4", "0.0.0.0:0"
		if ap.Addr().Is6() {
			network, bind = "udp6", "[::]:0"
		}
		socket, e := lc.ListenPacket(ctx, network, bind)
		if e != nil {
			return nil, e
		}
		ping, idle := 20*time.Second, 90*time.Second
		if o.ScheduledChecks {
			ping = 0
			idle = 120 * time.Second
		}
		q, e := quic.Dial(ctx, socket, net.UDPAddrFromAddrPort(ap), tc, &quic.Config{EnableDatagrams: true, HandshakeIdleTimeout: o.Timeout, MaxIdleTimeout: idle, KeepAlivePeriod: ping, MaxStreamReceiveWindow: 1 << 20, MaxConnectionReceiveWindow: 8 << 20})
		if e != nil {
			socket.Close()
			return nil, fmt.Errorf("QUIC handshake: %w", e)
		}
		session.close = func() { _ = q.CloseWithError(0, ""); _ = socket.Close() }
		h3 := &http3.Transport{EnableDatagrams: true, DisableCompression: true, MaxResponseHeaderBytes: 32768}
		session.quicConn = q
		session.h3 = h3.NewClientConn(q)
		session.rt = session.h3
	}
	defer func() {
		if err != nil {
			session.Close()
		}
	}()
	req, _ := http.NewRequestWithContext(ctx, "GET", "https://"+p.Address()+wire.Hello, nil)
	resp, e := session.request(req)
	if e != nil {
		return nil, fmt.Errorf("%s hello: %w", kind, e)
	}
	defer resp.Body.Close()
	if e = json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&session.Info); e != nil || session.Info.Version != wire.Version || !config.ValidID(session.Info.Node) || !session.Supports("connect") {
		return nil, ErrProtocol
	}
	if o.RequireIP && !session.Supports("connect-ip") && !session.Supports("ip-stream") {
		return nil, errors.New("IP tunneling not offered")
	}
	session.RTT, e = session.Probe(ctx)
	if e != nil {
		return nil, fmt.Errorf("%s probe: %w", kind, e)
	}
	session.establishedIn = time.Since(start)
	return session, nil
}
func (s *Session) authorize(h http.Header) {
	h.Set(wire.Header, wire.Version)
	if s.token != "" {
		h.Set("Authorization", "Bearer "+s.token)
	}
}
func (s *Session) request(r *http.Request) (*http.Response, error) {
	s.authorize(r.Header)
	resp, e := s.rt.RoundTrip(r)
	if e != nil {
		return nil, e
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.NegotiatedProtocol != s.Kind || s.Kind == "h2" && resp.ProtoMajor != 2 || s.Kind == "h3" && resp.ProtoMajor != 3 || resp.Header.Get(wire.Header) != wire.Version {
		resp.Body.Close()
		return nil, ErrProtocol
	}
	if resp.StatusCode != 200 {
		resp.Body.Close()
		if resp.StatusCode == 401 {
			return nil, ErrAuth
		}
		return nil, fmt.Errorf("Nexus HTTP %d", resp.StatusCode)
	}
	return resp, nil
}
func (s *Session) Probe(ctx context.Context) (time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	var challenge [32]byte
	rand.Read(challenge[:])
	t := time.Now()
	req, _ := http.NewRequestWithContext(ctx, "POST", "https://"+s.Profile.Address()+wire.Echo, bytes.NewReader(challenge[:]))
	resp, e := s.request(req)
	if e != nil {
		return 0, e
	}
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 33))
	if e != nil {
		return 0, e
	}
	if !bytes.Equal(b, challenge[:]) {
		return 0, ErrProtocol
	}
	if n, e := strconv.ParseInt(resp.Header.Get(wire.FlowHeader), 10, 64); e == nil && n >= 0 && n <= int64(s.Info.Limit)*2 {
		s.ipFlows.Store(n)
	}
	return time.Since(t), nil
}

type stream struct {
	io.ReadCloser
	w      *io.PipeWriter
	cancel context.CancelFunc
	once   sync.Once
}

func (s *stream) Write(p []byte) (int, error) { return s.w.Write(p) }
func (s *stream) CloseWrite() error           { return s.w.Close() }
func (s *stream) Close() error {
	s.once.Do(func() { s.cancel(); _ = s.w.Close(); _ = s.ReadCloser.Close() })
	return nil
}
func (s *Session) stream(ctx context.Context, method, path, authority, proto string) (wire.Duplex, error) {
	ctx, cancel := context.WithCancel(ctx)
	reader, w := io.Pipe()
	req, e := http.NewRequestWithContext(ctx, method, path, reader)
	if e != nil {
		cancel()
		return nil, e
	}
	req.ContentLength = -1
	if authority != "" {
		req.Host = authority
	}
	if proto != "" {
		req.Header.Set(":protocol", proto)
		req.Header.Set(http3.CapsuleProtocolHeader, "?1")
	}
	timer := time.AfterFunc(s.timeout, cancel)
	resp, e := s.request(req)
	timer.Stop()
	if e != nil {
		cancel()
		_ = reader.Close()
		_ = w.Close()
		return nil, e
	}
	return &stream{ReadCloser: resp.Body, w: w, cancel: cancel}, nil
}
func (s *Session) TCP(ctx context.Context, target string) (wire.Duplex, error) {
	if _, _, e := net.SplitHostPort(target); e != nil {
		return nil, e
	}
	return s.stream(ctx, "CONNECT", "https://"+s.Profile.Address(), target, "")
}
