package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Shared RFC 1928 address codec. No fragmented UDP messages.
func encodeAddr(a string) ([]byte, error) {
	host, p, e := net.SplitHostPort(a)
	port, err := strconv.ParseUint(p, 10, 16)
	if e != nil || err != nil || port == 0 {
		return nil, invalid
	}
	var out []byte
	if ip, e := netip.ParseAddr(host); e == nil {
		ip = ip.Unmap()
		if ip.Zone() != "" {
			return nil, invalid
		}
		if ip.Is4() {
			out = []byte{1}
		} else {
			out = []byte{4}
		}
		out = append(out, ip.AsSlice()...)
	} else {
		if !domainSyntax(host) {
			return nil, invalid
		}
		out = append([]byte{3, byte(len(host))}, host...)
	}
	return binary.BigEndian.AppendUint16(out, uint16(port)), nil
}
func take(r io.Reader, n int) ([]byte, error) {
	b := make([]byte, n)
	_, e := io.ReadFull(r, b)
	return b, e
}
func decodeAddr(r io.Reader) (string, error) {
	b, e := take(r, 1)
	if e != nil {
		return "", e
	}
	var host string
	switch b[0] {
	case 1, 4:
		size := 4
		if b[0] == 4 {
			size = 16
		}
		body, e := take(r, size)
		if e != nil {
			return "", e
		}
		host = net.IP(body).String()
	case 3:
		l, e := take(r, 1)
		if e != nil {
			return "", e
		}
		body, e := take(r, int(l[0]))
		if e != nil {
			return "", e
		}
		host = strings.ToLower(string(body))
		if !domainSyntax(host) {
			return "", invalid
		}
	default:
		return "", invalid
	}
	port, e := take(r, 2)
	if e != nil {
		return "", e
	}
	return net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(port)))), nil
}
func decodeDatagram(pkt []byte) (string, []byte, error) {
	if len(pkt) < 7 || pkt[0] != 0 || pkt[1] != 0 || pkt[2] != 0 {
		return "", nil, invalid
	}
	r := bytes.NewReader(pkt[3:])
	name, e := decodeAddr(r)
	if e != nil {
		return "", nil, invalid
	}
	return name, pkt[len(pkt)-r.Len():], nil
}
func front(addr string) ([]byte, error) {
	b, e := encodeAddr(addr)
	if e != nil {
		return nil, e
	}
	return append([]byte{0, 0, 0}, b...), nil
}

type prefixedConn struct {
	net.Conn
	prefix *bufio.Reader
}

func (c *prefixedConn) Read(p []byte) (int, error) { return c.prefix.Read(p) }

type upstream struct {
	cfg   *Config
	route boundNetwork
	trace func(stage, outcome string)
}

func (u *upstream) mark(stage, outcome string) {
	if u.trace != nil {
		u.trace(stage, outcome)
	}
}

func newUpstream(c *Config) *upstream {
	dev := c.WAN
	if c.Kind == "vless" {
		dev = "lo"
	}
	return &upstream{cfg: c, route: boundNetwork{dev}}
}
func (u *upstream) Close() error { return nil }
func (u *upstream) Dial(ctx context.Context, network, endpoint string) (net.Conn, error) {
	c := u.cfg
	if network == "udp" && (c.Kind == "http" || c.Kind == "https" || c.DisableUDP) {
		return nil, refused
	}
	u.mark("port", "failed")
	conn, err := u.route.Dial(ctx, "tcp", c.endpoint())
	if err != nil {
		return nil, unavailable
	}
	u.mark("port", "ok")
	ok := false
	defer func() {
		if !ok {
			conn.Close()
		}
	}()
	until := time.Now().Add(10 * time.Second)
	if d, has := ctx.Deadline(); has && d.Before(until) {
		until = d
	}
	conn.SetDeadline(until)
	if c.Kind == "http" || c.Kind == "https" {
		if c.Kind == "https" {
			secure := tls.Client(conn, &tls.Config{ServerName: c.Server, MinVersion: tls.VersionTLS12})
			if secure.HandshakeContext(ctx) != nil {
				return nil, unavailable
			}
			conn = secure
		}
		if _, e := encodeAddr(endpoint); e != nil {
			return nil, invalid
		}
		hdr := ""
		if c.User != "" {
			hdr = "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(c.User+":"+c.Password)) + "\r\n"
		}
		if _, err = io.WriteString(conn, "CONNECT "+endpoint+" HTTP/1.1\r\nHost: "+endpoint+"\r\n"+hdr+"\r\n"); err != nil {
			return nil, unavailable
		}
		limited := &io.LimitedReader{R: conn, N: 32768}
		rd := bufio.NewReader(limited)
		rsp, err := http.ReadResponse(rd, &http.Request{Method: "CONNECT"})
		if err != nil || rsp.StatusCode != 200 {
			return nil, refused
		}
		limited.N = 1 << 62
		conn.SetDeadline(time.Time{})
		ok = true
		return &prefixedConn{conn, rd}, nil
	}
	u.mark("greeting", "failed")
	method := byte(0)
	if c.User != "" {
		method = 2
	}
	if _, err := conn.Write([]byte{5, 1, method}); err != nil {
		return nil, unavailable
	}
	if data, e := take(conn, 2); e != nil || data[0] != 5 || data[1] != method {
		return nil, protocolError
	}
	u.mark("greeting", "ok")
	if method == 2 {
		u.mark("auth", "failed")
		if len(c.User) > 255 || len(c.Password) > 255 {
			return nil, invalid
		}
		msg := append([]byte{1, byte(len(c.User))}, c.User...)
		msg = append(append(msg, byte(len(c.Password))), c.Password...)
		if _, err := conn.Write(msg); err != nil {
			return nil, unavailable
		}
		if auth, e := take(conn, 2); e != nil || auth[0] != 1 || auth[1] != 0 {
			return nil, refused
		}
		u.mark("auth", "ok")
	} else {
		u.mark("auth", "none")
	}
	label := "connect"
	if network == "udp" {
		label = "associate"
	}
	u.mark(label, "failed")
	cmd := byte(1)
	addr, err := encodeAddr(endpoint)
	if err != nil {
		return nil, err
	}
	if network == "udp" {
		cmd = 3
		addr = []byte{1, 0, 0, 0, 0, 0, 0}
	}
	if _, err = conn.Write(append([]byte{5, cmd, 0}, addr...)); err != nil {
		return nil, unavailable
	}
	if status, e := take(conn, 3); e != nil || status[0] != 5 || status[1] != 0 || status[2] != 0 {
		return nil, unavailable
	}
	peer, err := decodeAddr(conn)
	if err != nil {
		return nil, protocolError
	}
	u.mark(label, "ok")
	conn.SetDeadline(time.Time{})
	if network == "tcp" {
		ok = true
		return conn, nil
	}
	ap, err := netip.ParseAddrPort(peer)
	if err != nil || ap.Port() == 0 {
		return nil, invalid
	}
	// A proxy cannot turn a UDP-associate reply into an arbitrary router-side connection.
	if !ap.Addr().IsUnspecified() && ap.Addr().Unmap().String() != c.Address {
		return nil, refused
	}
	target := net.JoinHostPort(c.Address, strconv.Itoa(int(ap.Port())))
	udp, err := u.route.Dial(ctx, "udp", target)
	if err != nil {
		return nil, unavailable
	}
	hdr, _ := front(endpoint)
	ok = true
	return &relayConn{udp, conn, hdr, endpoint}, nil
}

type relayConn struct {
	net.Conn
	control net.Conn
	hdr     []byte
	dest    string
}

func (c *relayConn) Close() error { c.control.Close(); return c.Conn.Close() }
func (c *relayConn) Write(b []byte) (int, error) {
	_, err := c.Conn.Write(append(c.hdr, b...))
	if err != nil {
		return 0, err
	}
	return len(b), nil
}
func (c *relayConn) Read(b []byte) (int, error) {
	pkt := make([]byte, 65535)
	n, e := c.Conn.Read(pkt)
	if e != nil {
		return 0, e
	}
	name, data, e := decodeDatagram(pkt[:n])
	if e != nil {
		return 0, e
	}
	if _, ip := netip.ParseAddrPort(c.dest); ip == nil && name != c.dest {
		return 0, refused
	}
	if len(data) > len(b) {
		return 0, io.ErrShortBuffer
	}
	return copy(b, data), nil
}
