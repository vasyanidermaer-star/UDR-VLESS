package wire

import (
	"bytes"
	"errors"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"github.com/yosida95/uritemplate/v3"
	"io"
	"net"
	"net/http"
	"net/netip"
	"nexustunnel/internal/config"
	"strconv"
	"strings"
	"time"
)

const (
	Version = "1"
	Header  = "Nexus-Version"
	Hello   = "/nexus/v1/hello"
	Echo    = "/nexus/v1/echo"
	// ProxyEcho is an in-process echo service, never a DNS or dial target.
	ProxyEcho      = "probe.nexus.invalid:7"
	ProxyEchoBytes = 32 << 10
	IPStream       = "/nexus/v1/ip-stream"
	IPPath         = "/.well-known/masque/ip/*/*/"
	UDPPath        = "/.well-known/masque/udp/{target_host}/{target_port}/"
	IPv4           = "100.95.0.2"
	IPv6           = "fd73:8c12:45f1::2"
	DNS            = "100.95.0.1"
	MTU            = 1280
)

type HelloReply struct {
	Version  string   `json:"version"`
	Node     string   `json:"node"`
	Features []string `json:"features"`
	Limit    int      `json:"stream_limit"`
	IPv6     bool     `json:"ipv6"`
}

func Template(host, path string) (*uritemplate.Template, error) {
	h, p, e := net.SplitHostPort(host)
	if e != nil {
		return nil, e
	}
	if _, err := config.Host(h); err != nil {
		return nil, err
	}
	if n, err := strconv.ParseUint(p, 10, 16); err != nil || n == 0 {
		return nil, errors.New("invalid port")
	}
	if strings.ContainsAny(host, "%/#@?") {
		return nil, errors.New("invalid authority")
	}
	return uritemplate.New("https://" + host + path)
}
func UDPURL(host, target string) (string, error) {
	tpl, e := Template(host, UDPPath)
	if e != nil {
		return "", e
	}
	name, port, e := net.SplitHostPort(target)
	if e != nil {
		return "", e
	}
	return tpl.Expand(uritemplate.Values{"target_host": uritemplate.String(name), "target_port": uritemplate.String(port)})
}
func Flush(w http.ResponseWriter) error { return http.NewResponseController(w).Flush() }

type Flusher struct{ W http.ResponseWriter }

func (f Flusher) Write(p []byte) (int, error) {
	n, e := f.W.Write(p)
	if e == nil {
		e = Flush(f.W)
	}
	return n, e
}

type Packet interface {
	ReadPacket([]byte) (int, error)
	WritePacket([]byte) ([]byte, error)
	Close() error
}

// Capsules use the HTTP Datagram capsule type and context ID zero.
type Capsules struct {
	Parser *http3.CapsuleParser
	W      io.Writer
	C      io.Closer
	Max    int
}

func (c *Capsules) Close() error { return c.C.Close() }
func (c *Capsules) WritePacket(b []byte) ([]byte, error) {
	if len(b) > c.Max {
		return nil, errors.New("datagram too large")
	}
	var buf bytes.Buffer
	if e := http3.WriteCapsule(&buf, 0, append([]byte{0}, b...)); e != nil {
		return nil, e
	}
	_, e := c.W.Write(buf.Bytes())
	return nil, e
}
func (c *Capsules) ReadPacket(b []byte) (int, error) {
	for {
		typ, r, e := c.Parser.Next()
		if e != nil {
			return 0, e
		}
		if r.Remaining() > 65536 {
			return 0, errors.New("oversized capsule")
		}
		if typ != 0 {
			if e = r.Discard(); e != nil {
				return 0, e
			}
			continue
		}
		id, e := quicvarint.Read(r)
		if e != nil {
			return 0, e
		}
		if id != 0 {
			if e = r.Discard(); e != nil {
				return 0, e
			}
			continue
		}
		n := int(r.Remaining())
		if n > len(b) || n > c.Max {
			return 0, io.ErrShortBuffer
		}
		return io.ReadFull(r, b[:n])
	}
}

type Datagram interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}
type Duplex interface {
	io.ReadWriteCloser
	CloseWrite() error
}
type IdleConn struct {
	net.Conn
	Idle time.Duration
}

func (c *IdleConn) Read(b []byte) (int, error) {
	_ = c.SetDeadline(time.Now().Add(c.Idle))
	return c.Conn.Read(b)
}
func (c *IdleConn) Write(b []byte) (int, error) {
	_ = c.SetDeadline(time.Now().Add(c.Idle))
	return c.Conn.Write(b)
}
func (c *IdleConn) CloseWrite() error {
	if v, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return v.CloseWrite()
	}
	return nil
}
func ValidSource(ip netip.Addr) bool {
	return ip == netip.MustParseAddr(IPv4) || ip == netip.MustParseAddr(IPv6)
}
