package lab

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"time"

	"nexustunnel/internal/config"
	"nexustunnel/internal/egress"
	"nexustunnel/internal/gateway"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/transport"
)

type Lab struct {
	CA, Leaf    identity.Pair
	Profile     config.Profile
	Credentials identity.Credentials
	Server      config.Server
	Targets     []netip.AddrPort
	TCP, UDP    string
	Count       atomic.Int64
	Gateway     *gateway.Gateway
	ctrl        net.Listener
	echo        *net.UDPConn
}

func New(node string, quic bool, ip gateway.IPHandler) (l *Lab, err error) {
	lab := &Lab{}
	defer func() {
		if err != nil {
			lab.Close()
		}
	}()
	lab.CA, err = identity.NewCA("Nexus temporary test CA")
	if err != nil {
		return nil, err
	}
	lab.Leaf, err = lab.CA.Issue("127.0.0.1", false, time.Now().Add(time.Hour))
	if err != nil {
		return nil, err
	}
	lab.Credentials = identity.Credentials{TLS: &tls.Config{ServerName: "127.0.0.1", MinVersion: tls.VersionTLS13, RootCAs: x509.NewCertPool()}, Token: identity.Token()}
	lab.Credentials.TLS.RootCAs.AppendCertsFromPEM(lab.CA.Cert)
	lab.Server = config.DefaultServer()
	lab.Server.Node = node
	lab.Server.IPv6 = true
	lab.Server.NoQUIC = !quic
	lab.Server.Users = []config.User{{ID: "tester", TokenHash: config.Digest([]byte(lab.Credentials.Token))}}
	lab.ctrl, err = net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	lab.echo, err = net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	lab.Targets = []netip.AddrPort{lab.ctrl.Addr().(*net.TCPAddr).AddrPort(), lab.echo.LocalAddr().(*net.UDPAddr).AddrPort()}
	lab.TCP = Named(lab.Targets[0])
	lab.UDP = Named(lab.Targets[1])
	go lab.tcpLoop(lab.ctrl)
	go lab.udpLoop(lab.echo)
	lab.Profile = config.Profile{ID: config.ID(), Name: node, Host: "127.0.0.1", Transport: "auto", Auth: "token"}
	if err = lab.Start(ip); err != nil {
		return nil, err
	}
	return lab, nil
}
func Named(ap netip.AddrPort) string {
	return net.JoinHostPort("control.invalid", strconv.Itoa(int(ap.Port())))
}
func (l *Lab) Start(ip gateway.IPHandler) error {
	pair, e := tls.X509KeyPair(l.Leaf.Cert, l.Leaf.Key)
	if e != nil {
		return e
	}
	tcp, e := net.Listen("tcp4", l.Profile.Address())
	if e != nil {
		return e
	}
	l.Profile.Port = tcp.Addr().(*net.TCPAddr).Port
	var udp net.PacketConn
	if !l.Server.NoQUIC {
		udp, e = net.ListenPacket("udp4", tcp.Addr().String())
		if e != nil {
			tcp.Close()
			return e
		}
	}
	l.Gateway = gateway.New(l.Server, egress.Loopback(l.Targets...), ip)
	tc := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{pair}, NextProtos: []string{"h2"}}
	if l.Server.ClientCA != "" {
		tc.ClientCAs = x509.NewCertPool()
		tc.ClientCAs.AppendCertsFromPEM(l.CA.Cert)
		tc.ClientAuth = tls.VerifyClientCertIfGiven
	}
	l.Gateway.Start(tcp, udp, tc)
	return nil
}
func (l *Lab) tcpLoop(listener net.Listener) {
	for {
		c, e := listener.Accept()
		if e != nil {
			return
		}
		l.Count.Add(1)
		go func() {
			defer c.Close()
			_ = c.SetDeadline(time.Now().Add(60 * time.Second))
			_, _ = io.Copy(c, c)
		}()
	}
}
func (l *Lab) udpLoop(c *net.UDPConn) {
	b := make([]byte, 65535)
	for {
		n, a, e := c.ReadFromUDP(b)
		if e != nil {
			return
		}
		_, _ = c.WriteToUDP(b[:n], a)
	}
}
func (l *Lab) Close() {
	if l.Gateway != nil {
		l.Gateway.Close()
	}
	if l.ctrl != nil {
		l.ctrl.Close()
	}
	if l.echo != nil {
		l.echo.Close()
	}
}
func (l *Lab) Dial(ctx context.Context, kind string) (*transport.Session, error) {
	p := l.Profile
	p.Transport = kind
	return transport.Dial(ctx, p, l.Credentials, transport.Options{Timeout: 4 * time.Second})
}
func (l *Lab) Verify(ctx context.Context, s *transport.Session) error {
	c, e := s.TCP(ctx, l.TCP)
	if e != nil {
		return e
	}
	defer c.Close()
	b := make([]byte, 8192)
	rand.Read(b)
	if _, e = c.Write(b); e != nil {
		return e
	}
	if e = c.CloseWrite(); e != nil {
		return e
	}
	r, e := io.ReadAll(io.LimitReader(c, int64(len(b)+1)))
	if e != nil {
		return e
	}
	if config.Digest(r) != config.Digest(b) {
		return errors.New("TCP echo mismatch")
	}
	return nil
}
