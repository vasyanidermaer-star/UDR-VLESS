package transport

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"

	connectip "github.com/quic-go/connect-ip-go"
	masque "github.com/quic-go/masque-go"
	"github.com/quic-go/quic-go/http3"
	"nexustunnel/internal/wire"
)

// Extended CONNECT streams share the already verified HTTP/3 connection.
// Check the per-request version and authorization before accepting a stream.
func extendedReply(resp *http.Response, err error) error {
	if resp == nil {
		if err != nil {
			return err
		}
		return ErrProtocol
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return ErrAuth
	}
	if resp.Header.Get(wire.Header) != wire.Version || resp.ProtoMajor != 3 {
		return ErrProtocol
	}
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get(http3.CapsuleProtocolHeader) != "?1" {
		return ErrProtocol
	}
	return nil
}

type datagram struct{ wire.Packet }

func (d datagram) Read(p []byte) (int, error) { return d.ReadPacket(p) }
func (d datagram) Write(p []byte) (int, error) {
	_, e := d.WritePacket(p)
	if e != nil {
		return 0, e
	}
	return len(p), nil
}

type h3Datagram struct{ net.PacketConn }

func (d h3Datagram) Read(p []byte) (int, error)  { n, _, e := d.ReadFrom(p); return n, e }
func (d h3Datagram) Write(p []byte) (int, error) { return d.WriteTo(p, nil) }
func (s *Session) UDP(ctx context.Context, target string) (wire.Datagram, error) {
	if !s.Supports("connect-udp") {
		return nil, errors.New("CONNECT-UDP is unavailable")
	}
	if s.Kind == "h2" {
		path, e := wire.UDPURL(s.Profile.Address(), target)
		if e != nil {
			return nil, e
		}
		conn, e := s.stream(ctx, "CONNECT", path, "", "connect-udp")
		if e != nil {
			return nil, e
		}
		return datagram{&wire.Capsules{Parser: http3.NewCapsuleParser(conn), W: conn, C: conn, Max: 65507}}, nil
	}
	tpl, e := wire.Template(s.Profile.Address(), wire.UDPPath)
	if e != nil {
		return nil, e
	}
	handshake, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, e := masque.NewRequest(handshake, tpl, target)
	if e != nil {
		return nil, e
	}
	s.authorize(req.Header())
	// Only the request stream is owned by this association. A stalled header
	// exchange must not prevent the caller from closing a shared session.
	type response struct {
		c *masque.Conn
		e error
	}
	out := make(chan response, 1)
	go func() { c, resp, e := masque.NewClientConn(s.h3).Dial(req); out <- response{c, extendedReply(resp, e)} }()
	select {
	case r := <-out:
		if r.e != nil {
			if r.c != nil {
				_ = r.c.Close()
			}
			return nil, r.e
		}
		return h3Datagram{r.c}, nil
	case <-handshake.Done():
	}
	go func() {
		if r := <-out; r.c != nil {
			_ = r.c.Close()
		}
	}()
	return nil, handshake.Err()
}
func (s *Session) IP(ctx context.Context) (wire.Packet, error) {
	if s.Kind == "h2" {
		if !s.Supports("ip-stream") {
			return nil, errors.New("IP streaming is unavailable")
		}
		stream, e := s.stream(ctx, "POST", "https://"+s.Profile.Address()+wire.IPStream, "", "")
		if e != nil {
			return nil, e
		}
		return &wire.Capsules{Parser: http3.NewCapsuleParser(stream), W: stream, C: stream, Max: wire.MTU}, nil
	}
	if !s.Supports("connect-ip") {
		return nil, errors.New("CONNECT-IP is unavailable")
	}
	tpl, e := wire.Template(s.Profile.Address(), wire.IPPath)
	if e != nil {
		return nil, e
	}
	handshake, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	req, e := connectip.NewRequest(handshake, tpl)
	if e != nil {
		return nil, e
	}
	s.authorize(req.Header())
	c, resp, err := connectip.NewClientConn(s.h3).Dial(req)
	if err = extendedReply(resp, err); err != nil {
		if c != nil {
			_ = c.Close()
		}
		return nil, err
	}
	expected, routes := wire.IPConfig(s.Info.IPv6)
	assignments, e := c.ReceiveAddressAssignment(handshake)
	if e != nil {
		_ = c.Close()
		return nil, e
	}
	if len(assignments) != len(expected) {
		_ = c.Close()
		return nil, fmt.Errorf("%w: invalid IP assignment", ErrProtocol)
	}
	for i, p := range expected {
		if assignments[i].IPPrefix != p {
			_ = c.Close()
			return nil, fmt.Errorf("%w: unexpected IP prefix", ErrProtocol)
		}
	}
	adv, e := c.Routes(handshake)
	if e != nil {
		_ = c.Close()
		return nil, e
	}
	if !slices.Equal(adv, routes) {
		_ = c.Close()
		return nil, fmt.Errorf("%w: invalid IP routes", ErrProtocol)
	}
	return c, nil
}
