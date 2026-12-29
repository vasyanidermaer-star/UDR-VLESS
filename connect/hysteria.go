package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/hex"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	hy "github.com/apernet/hysteria/core/v2/client"
)

func rate(s string) (uint64, error) {
	if s == "" {
		return 0, nil
	}
	v := regexp.MustCompile("^([0-9]{1,8})([kmg]?)bps$").FindStringSubmatch(strings.ReplaceAll(strings.ToLower(s), " ", ""))
	if v == nil {
		return 0, invalid
	}
	n, _ := strconv.ParseUint(v[1], 10, 64)
	switch v[2] {
	case "k":
		n *= 1000
	case "m":
		n *= 1000000
	case "g":
		n *= 1000000000
	}
	if n < 8 {
		return 0, invalid
	}
	return n / 8, nil
}
func hyConfig(c *Config) (*hy.Config, error) {
	s := c.TLS.SNI
	if s == "" {
		s = c.Server
	}
	if s == "" || c.Auth == "" || len(c.TLS.ALPN) > 1 || len(c.TLS.ALPN) == 1 && c.TLS.ALPN[0] != "h3" {
		return nil, invalid
	}
	tls := hy.TLSConfig{ServerName: s}
	if c.TLS.CA != "" {
		tls.RootCAs = x509.NewCertPool()
		if !tls.RootCAs.AppendCertsFromPEM([]byte(c.TLS.CA)) {
			return nil, invalid
		}
	}
	if c.TLS.Pin != "" {
		pin, e := hex.DecodeString(c.TLS.Pin)
		if e != nil || len(pin) != sha256.Size {
			return nil, invalid
		}
		// Hysteria pinSHA256 is the DER leaf digest, not a public-key digest.
		tls.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return refused
			}
			actual := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(pin, actual[:]) != 1 {
				return refused
			}
			return nil
		}
		tls.InsecureSkipVerify = c.TLS.Insecure
	} else if c.TLS.Insecure {
		return nil, refused
	}
	addr, e := net.ResolveUDPAddr("udp", c.endpoint())
	if e != nil {
		return nil, invalid
	}
	q := c.QUIC
	opts := hy.QUICConfig{InitialStreamReceiveWindow: q.InitStreamReceiveWindow, MaxStreamReceiveWindow: q.MaxStreamReceiveWindow,
		InitialConnectionReceiveWindow: q.InitConnReceiveWindow, MaxConnectionReceiveWindow: q.MaxConnReceiveWindow,
		DisablePathMTUDiscovery: q.DisablePathMTUDiscovery, DisableChromeParrot: true}
	for _, n := range []uint64{q.InitStreamReceiveWindow, q.MaxStreamReceiveWindow, q.InitConnReceiveWindow, q.MaxConnReceiveWindow} {
		if n != 0 && (n < 16384 || n > 128<<20) {
			return nil, invalid
		}
	}
	if q.MaxIdleTimeout != "" {
		d, e := time.ParseDuration(q.MaxIdleTimeout)
		if e != nil || d < 4*time.Second || d > 120*time.Second {
			return nil, invalid
		}
		opts.MaxIdleTimeout = d
	}
	if q.KeepAlivePeriod != "" {
		d, e := time.ParseDuration(q.KeepAlivePeriod)
		if e != nil || d < 2*time.Second || d > 60*time.Second {
			return nil, invalid
		}
		opts.KeepAlivePeriod = d
	}
	up, e := rate(c.Bandwidth.Up)
	if e != nil {
		return nil, e
	}
	down, e := rate(c.Bandwidth.Down)
	if e != nil {
		return nil, e
	}
	return &hy.Config{ServerAddr: addr, Auth: c.Auth, ConnFactory: boundNetwork{c.WAN},
		TLSConfig: tls, QUICConfig: opts, FastOpen: c.FastOpen,
		BandwidthConfig: hy.BandwidthConfig{MaxTx: up, MaxRx: down}}, nil
}

type hyClient struct {
	client  hy.Client
	noUDP   bool
	timeout time.Duration
	slots   chan struct{}
}

func newHY(c *Config) (Egress, error) {
	client, e := hy.NewReconnectableClient(func() (*hy.Config, error) { return hyConfig(c) }, nil, true)
	if e != nil {
		return nil, unavailable
	}
	timeout := 10 * time.Second
	if c.Timeout != "" {
		d, e := time.ParseDuration(c.Timeout)
		if e != nil || d <= 0 || d > 300*time.Second {
			client.Close()
			return nil, invalid
		}
		timeout = d
	}
	return &hyClient{client: client, noUDP: c.DisableUDP, timeout: timeout, slots: make(chan struct{}, 64)}, nil
}
func (h *hyClient) Dial(parent context.Context, network, endpoint string) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(parent, h.timeout)
	defer cancel()
	type result struct {
		conn net.Conn
		err  error
	}
	select {
	case h.slots <- struct{}{}:
	default:
		return nil, unavailable
	}
	ch := make(chan result)
	go func() {
		defer func() { <-h.slots }()
		var c net.Conn
		var e error
		if network == "tcp" {
			c, e = h.client.TCP(endpoint)
		} else if network == "udp" && !h.noUDP {
			var raw hy.HyUDPConn
			raw, e = h.client.UDP()
			if e == nil {
				c = &hyPacket{raw: raw, endpoint: endpoint}
			}
		} else {
			e = refused
		}
		select {
		case ch <- result{c, e}:
		case <-ctx.Done():
			if c != nil {
				c.Close()
			}
		}
	}()
	select {
	case r := <-ch:
		return r.conn, r.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}
func (h *hyClient) Close() error { return h.client.Close() }

// A dedicated Hysteria datagram association for each client/destination.
// Expiring a blocked receive releases the QUIC association.
type hyPacket struct {
	raw      hy.HyUDPConn
	endpoint string
	mu       sync.Mutex
	timer    *time.Timer
	closed   bool
}

func (p *hyPacket) SetDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed {
		return net.ErrClosed
	}
	if p.timer != nil {
		p.timer.Stop()
	}
	if !t.IsZero() {
		p.timer = time.AfterFunc(time.Until(t), func() { p.Close() })
	}
	return nil
}
func (p *hyPacket) SetReadDeadline(t time.Time) error  { return p.SetDeadline(t) }
func (p *hyPacket) SetWriteDeadline(t time.Time) error { return p.SetDeadline(t) }
func (p *hyPacket) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (p *hyPacket) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (p *hyPacket) Read(b []byte) (int, error) {
	for {
		body, addr, e := p.raw.Receive()
		if e != nil {
			return 0, e
		}
		if addr != p.endpoint {
			continue
		}
		if len(body) > len(b) {
			return 0, io.ErrShortBuffer
		}
		return copy(b, body), nil
	}
}
func (p *hyPacket) Write(b []byte) (int, error) {
	e := p.raw.Send(b, p.endpoint)
	if e != nil {
		return 0, e
	}
	return len(b), nil
}
func (p *hyPacket) Close() error {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return nil
	}
	p.closed = true
	if p.timer != nil {
		p.timer.Stop()
	}
	p.mu.Unlock()
	return p.raw.Close()
}
