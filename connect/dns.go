package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

type DNSRoute struct{ Zone, Mode, Address string }
type DNSConfig struct {
	Mode, Address, Fallback, Family string
	Cache                           int
	Split                           []DNSRoute
}
type cached struct {
	addr  string
	until time.Time
}
type resolver struct {
	Egress
	policy DNSConfig
	kind   string
	mu     sync.Mutex
	cache  map[string]cached
}

func checkResolver(mode, address, kind string, zone bool) error {
	switch mode {
	case "udp", "tcp":
		ip, e := netip.ParseAddr(address)
		if e != nil || !public(ip) {
			return invalid
		}
	case "cloudflare", "google", "dot", "quad9":
	case "system":
		if kind != "direct" && !zone {
			return refused
		}
	case "remote":
		if kind == "direct" || kind == "wireguard" || kind == "amneziawg" || kind == "nexus" || zone {
			return invalid
		}
	default:
		return invalid
	}
	return nil
}
func (p *DNSConfig) validate(kind string) error {
	if p.Mode == "" {
		p.Mode = "cloudflare"
	}
	if p.Family == "" {
		p.Family = "auto"
	}
	switch p.Family {
	case "auto", "v4", "v6", "prefer4", "prefer6":
	default:
		return invalid
	}
	if p.Cache < 0 || p.Cache > 600 || len(p.Split) > 24 {
		return invalid
	}
	if err := checkResolver(p.Mode, p.Address, kind, false); err != nil {
		return err
	}
	if p.Fallback != "" {
		if p.Fallback == "remote" || p.Fallback == "system" {
			return invalid
		}
		if err := checkResolver(p.Fallback, p.Address, kind, false); err != nil {
			return err
		}
	}
	for _, part := range p.Split {
		if !(domainSyntax(part.Zone) || namePattern.MatchString(part.Zone)) || len(part.Zone) > 200 {
			return invalid
		}
		if e := checkResolver(part.Mode, part.Address, kind, true); e != nil {
			return e
		}
	}
	return nil
}
func (p DNSConfig) route(name string) (string, string, bool) {
	mode, ip, length := p.Mode, p.Address, 0
	for _, part := range p.Split {
		zone := strings.ToLower(part.Zone)
		if (name == zone || strings.HasSuffix(name, "."+zone)) && len(zone) > length {
			mode, ip, length = part.Mode, part.Address, len(zone)
		}
	}
	return mode, ip, length != 0
}
func (r *resolver) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, e := net.SplitHostPort(addr)
	if e != nil || port == "0" {
		return nil, invalid
	}
	if _, e := encodeAddr(addr); e != nil {
		return nil, e
	}
	family := r.policy.Family
	if a, e := netip.ParseAddr(host); e == nil {
		a = a.Unmap()
		if !public(a) || family == "v4" && !a.Is4() || family == "v6" && !a.Is6() {
			return nil, refused
		}
	} else {
		host = strings.ToLower(host)
		mode, _, special := r.policy.route(host)
		if !validName(host) && !special {
			return nil, refused
		}
		if mode != "remote" || family != "auto" {
			ip, e := r.lookup(ctx, host)
			if e != nil {
				return nil, e
			}
			addr = net.JoinHostPort(ip, port)
		}
	}
	return r.Egress.Dial(ctx, network, addr)
}

func (r *resolver) lookup(ctx context.Context, host string) (string, error) {
	r.mu.Lock()
	ent := r.cache[host]
	r.mu.Unlock()
	if time.Now().Before(ent.until) {
		return ent.addr, nil
	}
	order := []uint16{dns.TypeA, dns.TypeAAAA}
	switch r.policy.Family {
	case "v4":
		order = order[:1]
	case "v6":
		order = order[1:]
	case "prefer6":
		order[0], order[1] = order[1], order[0]
	}
	mode, addr, zone := r.policy.route(host)
	if mode == "remote" {
		mode = "cloudflare"
	}
	modes := []string{mode}
	if !zone && r.policy.Fallback != "" {
		modes = append(modes, r.policy.Fallback)
	}
	for _, m := range modes {
		for _, qtype := range order {
			var value string
			ttl := r.policy.Cache
			if m == "system" {
				family := "ip4"
				if qtype == dns.TypeAAAA {
					family = "ip6"
				}
				a, e := net.DefaultResolver.LookupNetIP(ctx, family, host+".")
				if e == nil && len(a) > 0 {
					value = a[0].Unmap().String()
				}
			} else {
				brief, cancel := context.WithTimeout(ctx, 4*time.Second)
				resp, e := resolveDNS(brief, r.Egress, m, addr, host, qtype, r.policy.Family)
				cancel()
				if e != nil {
					continue
				}
				for _, record := range resp.Answer {
					switch rec := record.(type) {
					case *dns.A:
						if qtype == dns.TypeA {
							value = rec.A.String()
						}
					case *dns.AAAA:
						if qtype == dns.TypeAAAA {
							value = rec.AAAA.String()
						}
					}
					if int(record.Header().Ttl) < ttl {
						ttl = int(record.Header().Ttl)
					}
					if value != "" {
						break
					}
				}
			}
			if value == "" {
				continue
			}
			ip, err := netip.ParseAddr(value)
			if err != nil || !public(ip) {
				return "", refused
			}
			if ttl > 0 {
				r.mu.Lock()
				if r.cache == nil || len(r.cache) >= 512 {
					r.cache = map[string]cached{}
				}
				r.cache[host] = cached{value, time.Now().Add(time.Duration(ttl) * time.Second)}
				r.mu.Unlock()
			}
			return value, nil
		}
	}
	return "", unavailable
}

func requestDNS(ctx context.Context, route Egress, mode, server, host string, qtype uint16) (*dns.Msg, error) {
	return resolveDNS(ctx, route, mode, server, host, qtype, "auto")
}

func bootstrap(mode, family string) string {
	v6 := family == "v6"
	switch mode {
	case "google":
		if v6 {
			return "2001:4860:4860::8888"
		}
		return "8.8.8.8"
	case "quad9":
		if v6 {
			return "2620:fe::fe"
		}
		return "9.9.9.9"
	default:
		if v6 {
			return "2606:4700:4700::1111"
		}
		return "1.1.1.1"
	}
}

func resolveDNS(ctx context.Context, route Egress, mode, server, host string, qtype uint16, family string) (*dns.Msg, error) {
	query := new(dns.Msg)
	query.SetQuestion(dns.Fqdn(host), qtype)
	query.SetEdns0(1232, false)
	var reply *dns.Msg
	var err error
	if mode == "cloudflare" || mode == "google" {
		name, dest := "cloudflare-dns.com", net.JoinHostPort(bootstrap(mode, family), "443")
		if mode == "google" {
			name = "dns.google"
		}
		msg, e := query.Pack()
		if e != nil {
			return nil, invalid
		}
		req, e := http.NewRequestWithContext(ctx, "POST", "https://"+name+"/dns-query", bytes.NewReader(msg))
		if e != nil {
			return nil, invalid
		}
		req.Header.Set("Accept", "application/dns-message")
		req.Header.Set("Content-Type", "application/dns-message")
		tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 16384,
			DialContext:     func(_ context.Context, network, _ string) (net.Conn, error) { return route.Dial(ctx, "tcp", dest) },
			TLSClientConfig: &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12}}
		defer tr.CloseIdleConnections()
		res, e := tr.RoundTrip(req)
		if e != nil {
			return nil, unavailable
		}
		defer res.Body.Close()
		if res.StatusCode != 200 || !strings.HasPrefix(res.Header.Get("Content-Type"), "application/dns-message") {
			return nil, protocolError
		}
		body, e := io.ReadAll(io.LimitReader(res.Body, 65536))
		if e != nil || len(body) > 65535 {
			return nil, invalid
		}
		reply = new(dns.Msg)
		err = reply.Unpack(body)
	} else {
		dest, network := net.JoinHostPort(server, "53"), mode
		tlsName := ""
		switch mode {
		case "dot":
			dest, network, tlsName = net.JoinHostPort(bootstrap(mode, family), "853"), "tcp", "cloudflare-dns.com"
		case "quad9":
			dest, network, tlsName = net.JoinHostPort(bootstrap(mode, family), "853"), "tcp", "dns.quad9.net"
		case "tcp", "udp":
			ip, e := netip.ParseAddr(server)
			if e != nil || !public(ip) || family == "v6" && !ip.Is6() || family == "v4" && !ip.Is4() {
				return nil, refused
			}
		default:
			return nil, invalid
		}
		stream, e := route.Dial(ctx, network, dest)
		if e != nil {
			return nil, unavailable
		}
		defer stream.Close()
		if dl, ok := ctx.Deadline(); ok {
			stream.SetDeadline(dl)
		} else {
			stream.SetDeadline(time.Now().Add(5 * time.Second))
		}
		if tlsName != "" {
			tlsConn := tls.Client(stream, &tls.Config{ServerName: tlsName, MinVersion: tls.VersionTLS12})
			if tlsConn.HandshakeContext(ctx) != nil {
				return nil, unavailable
			}
			stream = tlsConn
		}
		if network == "udp" {
			wire, e := query.Pack()
			if e != nil {
				return nil, invalid
			}
			if _, e = stream.Write(wire); e != nil {
				return nil, unavailable
			}
			b := make([]byte, 4096)
			n, e := stream.Read(b)
			if e != nil {
				return nil, unavailable
			}
			reply = new(dns.Msg)
			err = reply.Unpack(b[:n])
		} else {
			client := &dns.Conn{Conn: stream}
			if e := client.WriteMsg(query); e != nil {
				return nil, unavailable
			}
			reply, err = client.ReadMsg()
		}
	}
	if err != nil || reply == nil || !reply.Response || reply.Id != query.Id || reply.Rcode != dns.RcodeSuccess ||
		len(reply.Question) != 1 || reply.Question[0] != query.Question[0] {
		return nil, protocolError
	}
	if reply.Truncated && mode == "udp" {
		return resolveDNS(ctx, route, "tcp", server, host, qtype, family)
	}
	if reply.Truncated {
		return nil, protocolError
	}
	return reply, nil
}
