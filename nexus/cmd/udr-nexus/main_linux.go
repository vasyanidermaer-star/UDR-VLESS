// udr-nexus is supervised by UDR-VLESS. The supervisor owns all addresses,
// routes and health decisions. This process only owns one ephemeral TUN.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
	"nexustunnel/internal/config"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/transport"
	"nexustunnel/internal/wire"
)

const build = "udr-nexus/1"
const deadline = 10 * time.Second

type settings struct {
	Name string
	MTU  int
}
type fileConfig struct {
	Nexus struct {
		Host, IP, SNI, Token, CA, Pin, WAN string
		Port                               int
	}
	Inbounds []struct {
		Protocol string
		Settings settings
	}
	Local4 netip.Addr
	Local6 []netip.Addr
}

type client struct {
	cfg     fileConfig
	profile config.Profile
	creds   identity.Credentials
	ip      netip.Addr
}

var (
	devName   = regexp.MustCompile(`^(vl(main|backup|ex[1-6]|r[1-8](m|b|e[1-6]))|probe)$`)
	ifaceName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,14}$`)
	tun4      = netip.MustParsePrefix("198.18.253.0/25")
	tun6      = netip.MustParsePrefix("fd75:6472:766c:6573::/64")
	invalid   = errors.New("invalid UDR profile")
)

func parse(b []byte, run bool) (*client, error) {
	var f fileConfig
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&f) != nil || dec.Decode(new(any)) != io.EOF || len(f.Inbounds) != 1 {
		return nil, invalid
	}
	dev, spec := f.Inbounds[0], f.Nexus
	if dev.Protocol != "tun" || !devName.MatchString(dev.Settings.Name) || dev.Settings.MTU != wire.MTU ||
		!ifaceName.MatchString(spec.WAN) || spec.WAN == dev.Settings.Name || spec.Port < 1 || spec.Port > 65535 ||
		!identity.ValidToken(spec.Token) || len(spec.CA) > 4096 || spec.SNI == "" {
		return nil, invalid
	}
	if run {
		if dev.Settings.Name == "probe" || !tun4.Contains(f.Local4) || len(f.Local6) == 0 || len(f.Local6) > 9 {
			return nil, invalid
		}
		for _, ip := range f.Local6 {
			if !tun6.Contains(ip) {
				return nil, invalid
			}
		}
	}
	ip, err := netip.ParseAddr(spec.IP)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || tun4.Contains(ip) || ip.As4()[0] >= 240 {
		return nil, invalid
	}
	p := config.Profile{ID: "udr", Name: "UDR", Host: spec.Host, Port: spec.Port,
		TLSName: spec.SNI, Transport: "h3", Auth: "token"}
	if spec.CA != "" {
		// Material is in the protected JSON, never a path from the browser.
		p.CA = "inline"
		fp, e := identity.Fingerprint([]byte(spec.CA))
		if e != nil || !strings.EqualFold(fp, spec.Pin) {
			return nil, invalid
		}
		p.Pin = fp
	} else if spec.Pin != "" {
		return nil, invalid
	}
	if p.Validate() != nil {
		return nil, invalid
	}
	if addr, e := netip.ParseAddr(p.Host); e == nil && addr != ip {
		return nil, invalid
	}
	creds, err := identity.ClientMaterial(p, []byte(spec.CA), nil, []byte(spec.Token))
	if err != nil {
		return nil, invalid
	}
	return &client{f, p, creds, ip}, nil
}

func (c *client) connect(ctx context.Context) (*transport.Session, wire.Packet, error) {
	ctx, done := context.WithTimeout(ctx, deadline)
	defer done()
	// Pin the exact IPv4 already checked by the router. Bind before QUIC sends
	// its first packet, including on retries. Never try an unbound socket.
	opt := transport.Options{Timeout: deadline,
		Resolve: func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{c.ip}, nil },
		Prepare: func(_ context.Context, ap netip.AddrPort) (transport.SocketControl, error) {
			if ap.Addr() != c.ip {
				return nil, invalid
			}
			return func(network, _ string, raw syscall.RawConn) error {
				if network != "udp4" {
					return invalid
				}
				var bindErr error
				err := raw.Control(func(fd uintptr) { bindErr = unix.BindToDevice(int(fd), c.cfg.Nexus.WAN) })
				if err != nil {
					return err
				}
				return bindErr
			}, nil
		},
	}
	s, pkt, err := transport.DialIP(ctx, c.profile, c.creds, opt)
	if err != nil {
		return nil, nil, err
	}
	if s.Kind != "h3" || !s.Supports("connect-ip") || s.Endpoint.Addr() != c.ip {
		pkt.Close()
		s.Close()
		return nil, nil, transport.ErrProtocol
	}
	return s, pkt, nil
}

func execute(ctx context.Context, args []string) int {
	if len(args) == 1 && args[0] == "version" {
		fmt.Println(build)
		return 0
	}
	if len(args) != 3 || args[1] != "-c" || (args[0] != "run" && args[0] != "verify" && args[0] != "probe") {
		return 2
	}
	fd, err := unix.Open(args[2], unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return 2
	}
	file := os.NewFile(uintptr(fd), "config")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 32768 || info.Mode().Perm()&0077 != 0 {
		return 2
	}
	b, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil || int64(len(b)) != info.Size() {
		return 2
	}
	c, err := parse(b, args[0] == "run")
	clear(b)
	if err != nil {
		return 2
	}
	if args[0] == "verify" {
		return 0
	}
	s, pkt, err := c.connect(ctx)
	if err != nil {
		if errors.Is(err, transport.ErrAuth) {
			return 3
		}
		if transport.SecurityError(err) {
			return 4
		}
		return 5
	}
	defer s.Close()
	defer pkt.Close()
	if args[0] == "probe" {
		// Only fixed protocol labels and measured values leave the process.
		if json.NewEncoder(os.Stdout).Encode(map[string]any{"transport": "h3", "protocol": "connect-ip", "mtu": wire.MTU,
			"rtt_ms": max(1, s.RTT.Milliseconds()), "ipv6": s.Info.IPv6}) != nil {
			return 5
		}
		return 0
	}
	tun, err := openTun(c.cfg.Inbounds[0].Settings.Name)
	if err != nil {
		return 6
	}
	defer tun.Close()
	if pump(ctx, tun, s, pkt, c.cfg) != nil && ctx.Err() == nil {
		return 7
	}
	return 0
}

func main() {
	log.SetOutput(io.Discard)
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	code := execute(ctx, os.Args[1:])
	cancel()
	os.Exit(code)
}
