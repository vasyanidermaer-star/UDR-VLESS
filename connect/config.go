// UDR-VLESS connection worker. It never writes host routes or firewall rules.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/sys/unix"
)

const version = "udr-connect/1"

var invalid = errors.New("invalid")
var refused = errors.New("policy")
var unavailable = errors.New("unavailable")
var protocolError = errors.New("protocol")
var iface = regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$")
var namePattern = regexp.MustCompile("^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")

type Config struct {
	Version  int
	Kind     string
	WAN      string
	Address  string // Numeric, resolved and checked before launching the worker.
	Server   string // Name for TLS verification.
	Port     int
	Auth     string
	User     string
	Password string
	TLS      struct {
		SNI, Pin, CA string
		Insecure     bool
		ALPN         []string
	}
	QUIC struct {
		InitStreamReceiveWindow, MaxStreamReceiveWindow, InitConnReceiveWindow, MaxConnReceiveWindow uint64
		MaxIdleTimeout, KeepAlivePeriod                                                              string
		DisablePathMTUDiscovery                                                                      bool
	}
	Bandwidth               struct{ Up, Down string }
	FastOpen, DisableUDP    bool
	Timeout, UDPIdleTimeout string
	UAPI                    string
	Addresses               []string
	MTU                     int
	DNS                     DNSConfig
	Ports                   []Listener
	Interval                int
}
type Listener struct {
	Host, Device, Mode, User, Password string
	Port                               int
	Allow                              []string
	UDP                                bool
}

type Egress interface {
	Dial(context.Context, string, string) (net.Conn, error)
	Close() error
}
type boundNetwork struct{ dev string }

func restrict(dev string) func(string, string, syscall.RawConn) error {
	return func(_, _ string, rc syscall.RawConn) error {
		if !iface.MatchString(dev) {
			return invalid
		}
		var opt error
		if e := rc.Control(func(fd uintptr) { opt = unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, dev) }); e != nil {
			return e
		}
		return opt
	}
}
func (d boundNetwork) Dial(ctx context.Context, network, endpoint string) (net.Conn, error) {
	// No system DNS fallback from a bound client.
	if _, e := netip.ParseAddrPort(endpoint); e != nil {
		return nil, refused
	}
	dial := net.Dialer{Control: restrict(d.dev), Timeout: 10 * time.Second}
	return dial.DialContext(ctx, network, endpoint)
}
func (d boundNetwork) Close() error { return nil }
func (d boundNetwork) New(server net.Addr) (net.PacketConn, error) {
	lc := net.ListenConfig{Control: restrict(d.dev)}
	network := "udp4"
	if a, ok := server.(*net.UDPAddr); ok && a.IP.To4() == nil {
		network = "udp6"
	}
	return lc.ListenPacket(context.Background(), network, ":0")
}
func validName(s string) bool {
	s = strings.ToLower(s)
	return domainSyntax(s) && !strings.HasSuffix(s, ".local") && !strings.HasSuffix(s, ".lan") &&
		!strings.HasSuffix(s, ".localhost") && !strings.HasSuffix(s, ".home.arpa")
}

func domainSyntax(s string) bool {
	if len(s) > 253 || !strings.Contains(s, ".") {
		return false
	}
	numeric := true
	for _, label := range strings.Split(s, ".") {
		if !namePattern.MatchString(label) {
			return false
		}
		if _, e := strconv.ParseUint(label, 0, 64); e != nil {
			numeric = false
		}
	}
	return !numeric
}
func parseNets(v ...string) []netip.Prefix {
	r := []netip.Prefix{}
	for _, s := range v {
		r = append(r, netip.MustParsePrefix(s))
	}
	return r
}

var deny = parseNets("0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16")

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || ip.Zone() != "" || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, network := range deny {
		if network.Contains(ip) {
			return false
		}
	}
	return true
}
func (c *Config) endpoint() string { return net.JoinHostPort(c.Address, strconv.Itoa(c.Port)) }
func (c *Config) validate() error {
	if c.Version != 1 || !iface.MatchString(c.WAN) || len(c.Ports) > 18 || c.Interval != 0 && c.Interval != 15 && c.Interval != 30 && c.Interval != 60 && c.Interval != 300 {
		return invalid
	}
	if _, e := net.InterfaceByName(c.WAN); e != nil {
		return invalid
	}
	if err := c.DNS.validate(c.Kind); err != nil {
		return err
	}
	switch c.Kind {
	case "hysteria2", "http", "https", "socks5", "vless":
		a, err := netip.ParseAddrPort(c.endpoint())
		if err != nil || a.Port() == 0 {
			return invalid
		}
		if c.Kind == "vless" {
			if a.Addr().String() != "127.0.0.1" || c.User == "" || len(c.Password) < 20 {
				return invalid
			}
		} else if !public(a.Addr()) {
			return refused
		}
		if c.Kind == "hysteria2" {
			_, err := hyConfig(c)
			if err != nil {
				return err
			}
		}
	case "wireguard", "amneziawg":
		if err := checkUAPI(c); err != nil {
			return err
		}
	case "direct":
	case "nexus":
		if !regexp.MustCompile("^vl(main|backup|ex[1-6]|r[1-8](m|b|e[1-6]))$").MatchString(c.WAN) {
			return invalid
		}
	default:
		return invalid
	}
	seen := make(map[string]bool)
	for _, p := range c.Ports {
		if e := p.validate(); e != nil {
			return e
		}
		if seen[p.addr()] {
			return invalid
		}
		seen[p.addr()] = true
	}
	return nil
}
func newClient(c *Config) (Egress, error) {
	switch c.Kind {
	case "direct", "nexus":
		return boundNetwork{c.WAN}, nil
	case "hysteria2":
		return newHY(c)
	case "amneziawg", "wireguard":
		return newWG(c)
	case "socks5", "http", "https", "vless":
		return newUpstream(c), nil
	}
	return nil, invalid
}

func parseConfig(b []byte) (*Config, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var c Config
	if dec.Decode(&c) != nil || dec.Decode(&struct{}{}) != io.EOF {
		return nil, invalid
	}
	if e := c.validate(); e != nil {
		return nil, e
	}
	return &c, nil
}

// YAML is translated to JSON before passing through the same schema as web imports.
// Paths, aliases, tags, merges, and object construction are never evaluated.
func decodeYAML(r io.Reader) (any, error) {
	d := yaml.NewDecoder(r)
	var n yaml.Node
	if d.Decode(&n) != nil || len(n.Content) != 1 || d.Decode(&yaml.Node{}) != io.EOF {
		return nil, invalid
	}
	var verify func(*yaml.Node, int) error
	total := 0
	verify = func(x *yaml.Node, depth int) error {
		total++
		if depth > 16 || total > 4096 || x.Kind == yaml.AliasNode || x.Anchor != "" || x.Style&yaml.TaggedStyle != 0 {
			return invalid
		}
		if x.Kind == yaml.MappingNode {
			for i := 0; i < len(x.Content); i += 2 {
				if x.Content[i].Tag != "!!str" || x.Content[i].Value == "<<" {
					return invalid
				}
			}
		}
		for _, child := range x.Content {
			if err := verify(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := verify(&n, 0); err != nil {
		return nil, err
	}
	var raw map[string]any
	if err := n.Decode(&raw); err != nil {
		return nil, invalid
	}
	return raw, nil
}

func entry() int {
	if len(os.Args) != 2 {
		return 2
	}
	action := os.Args[1]
	if action == "version" {
		fmt.Println(version)
		return 0
	}
	if action == "capabilities" {
		fmt.Println(`{"version":1,"hy2":"2.14.1","awg":"3.1.20261221","wg":"20261024","tcp":true,"udp":true,"pin":"sha256-leaf-der"}`)
		return 0
	}
	data, e := io.ReadAll(io.LimitReader(os.Stdin, 512*1024+1))
	if e != nil || len(data) > 512*1024 {
		return 2
	}
	if action == "yaml" {
		doc, err := decodeYAML(bytes.NewReader(data))
		if err != nil || json.NewEncoder(os.Stdout).Encode(doc) != nil {
			return 2
		}
		return 0
	}
	c, e := parseConfig(data)
	if e != nil {
		return 2
	}
	if action == "check" {
		return 0
	}
	if action != "run" && action != "probe" {
		return 2
	}
	return serve(c, action == "probe")
}
func main() { os.Exit(entry()) }
