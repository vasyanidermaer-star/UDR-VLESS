package egress

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
	"nexustunnel/internal/config"
)

var ErrDenied = errors.New("destination denied")
var special = []netip.Prefix{}

func init() {
	for _, s := range strings.Fields("0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24 192.52.193.0/24 192.88.99.0/24 192.168.0.0/16 192.175.48.0/24 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4 168.63.129.16/32 2001::/23 2001:db8::/32 2002::/16 3fff::/20 2620:4f:8000::/48") {
		special = append(special, netip.MustParsePrefix(s))
	}
}
func Public(ip netip.Addr) bool {
	if ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Is6() && !netip.MustParsePrefix("2000::/3").Contains(ip) {
		return false
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type record struct {
	msg       *dns.Msg
	at, until time.Time
}
type Resolver struct {
	Upstream string
	DoH      string
	http     *http.Client
	mu       sync.Mutex
	cache    map[string]record
}

func NewResolver(s config.Server) *Resolver {
	r := &Resolver{Upstream: s.DNS, DoH: s.DoH, cache: map[string]record{}, http: &http.Client{
		Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, ForceAttemptHTTP2: true, MaxConnsPerHost: 8, IdleConnTimeout: 60 * time.Second},
		Timeout:   s.Dial(), CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
	if r.Upstream == "" && r.DoH == "" {
		if c, e := dns.ClientConfigFromFile("/etc/resolv.conf"); e == nil && len(c.Servers) > 0 {
			r.Upstream = net.JoinHostPort(c.Servers[0], c.Port)
		}
	}
	return r
}
func (r *Resolver) Close() { r.http.CloseIdleConnections() }
func (r *Resolver) exchange(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if r.DoH != "" {
		data, e := m.Pack()
		if e != nil {
			return nil, e
		}
		req, e := http.NewRequestWithContext(ctx, "POST", r.DoH, bytes.NewReader(data))
		if e != nil {
			return nil, e
		}
		req.Header.Set("Content-Type", "application/dns-message")
		req.Header.Set("Accept", "application/dns-message")
		resp, e := r.http.Do(req)
		if e != nil {
			return nil, e
		}
		defer resp.Body.Close()
		typ, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
		if resp.StatusCode != 200 || typ != "application/dns-message" {
			return nil, errors.New("DoH failure")
		}
		data, e = io.ReadAll(io.LimitReader(resp.Body, 65536))
		if e != nil || len(data) >= 65536 {
			return nil, errors.New("invalid DoH response")
		}
		ans := new(dns.Msg)
		e = ans.Unpack(data)
		return ans, e
	}
	if r.Upstream == "" {
		return nil, errors.New("no DNS upstream")
	}
	cl := &dns.Client{Timeout: 4 * time.Second, UDPSize: 1232}
	ans, _, err := cl.ExchangeContext(ctx, m, r.Upstream)
	if err == nil && ans.Truncated {
		cl.Net = "tcp"
		ans, _, err = cl.ExchangeContext(ctx, m, r.Upstream)
	}
	return ans, err
}
func (r *Resolver) Query(ctx context.Context, m *dns.Msg) (*dns.Msg, error) {
	if len(m.Question) != 1 || m.Response || m.Opcode != dns.OpcodeQuery || m.Question[0].Qclass != dns.ClassINET || len(m.Answer)+len(m.Ns) != 0 {
		return nil, ErrDenied
	}
	q := m.Question[0]
	if q.Qtype == dns.TypeAXFR || q.Qtype == dns.TypeIXFR || q.Qtype == dns.TypeANY {
		return nil, ErrDenied
	}
	// Only cache plain recursive queries. Do not mix EDNS options or DNSSEC modes.
	cache := len(m.Extra) == 0 && m.RecursionDesired && !m.CheckingDisabled && !m.AuthenticatedData
	k := q.String()
	now := time.Now()
	if cache {
		r.mu.Lock()
		rec, ok := r.cache[k]
		r.mu.Unlock()
		if ok && rec.until.After(now) {
			ans := rec.msg.Copy()
			ans.Id = m.Id
			age := uint32(now.Sub(rec.at) / time.Second)
			for _, set := range [][]dns.RR{ans.Answer, ans.Ns, ans.Extra} {
				for _, rr := range set {
					if rr.Header().Rrtype != dns.TypeOPT {
						rr.Header().Ttl -= min(age, rr.Header().Ttl)
					}
				}
			}
			return ans, nil
		}
	}
	ans, err := r.exchange(ctx, m)
	if err != nil {
		return nil, err
	}
	if !ans.Response || ans.Id != m.Id || len(ans.Question) != 1 || !strings.EqualFold(q.Name, ans.Question[0].Name) || ans.Question[0].Qtype != q.Qtype || ans.Question[0].Qclass != q.Qclass {
		return nil, errors.New("invalid DNS reply")
	}
	if cache && ans.Rcode == dns.RcodeSuccess && len(ans.Answer) > 0 && !ans.Truncated {
		ttl := uint32(3600)
		for _, set := range [][]dns.RR{ans.Answer, ans.Ns, ans.Extra} {
			for _, rr := range set {
				if rr.Header().Rrtype != dns.TypeOPT {
					ttl = min(ttl, rr.Header().Ttl)
				}
			}
		}
		if ttl > 0 {
			r.mu.Lock()
			if len(r.cache) >= 512 {
				for key := range r.cache {
					delete(r.cache, key)
					break
				}
			}
			r.cache[k] = record{ans.Copy(), now, now.Add(time.Duration(ttl) * time.Second)}
			r.mu.Unlock()
		}
	}
	return ans, nil
}
func (r *Resolver) Lookup(ctx context.Context, name string, v6 bool) ([]netip.Addr, error) {
	if ip, e := netip.ParseAddr(name); e == nil {
		return []netip.Addr{ip.Unmap()}, nil
	}
	if r.DoH == "" && r.Upstream == "" {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", name)
	}
	var ips []netip.Addr
	for _, typ := range []uint16{dns.TypeA, dns.TypeAAAA} {
		if typ == dns.TypeAAAA && !v6 {
			break
		}
		m := new(dns.Msg).SetQuestion(dns.Fqdn(name), typ)
		ans, e := r.Query(ctx, m)
		if e != nil {
			continue
		}
		allowed := map[string]bool{strings.ToLower(m.Question[0].Name): true}
		for range 8 {
			updated := false
			for _, rr := range ans.Answer {
				if c, ok := rr.(*dns.CNAME); ok && allowed[strings.ToLower(c.Hdr.Name)] && !allowed[strings.ToLower(c.Target)] {
					allowed[strings.ToLower(c.Target)] = true
					updated = true
				}
			}
			if !updated {
				break
			}
		}
		for _, rr := range ans.Answer {
			if !allowed[strings.ToLower(rr.Header().Name)] || rr.Header().Rrtype != typ {
				continue
			}
			var raw net.IP
			switch v := rr.(type) {
			case *dns.A:
				raw = v.A
			case *dns.AAAA:
				raw = v.AAAA
			}
			if ip, ok := netip.AddrFromSlice(raw); ok {
				ips = append(ips, ip.Unmap())
			}
		}
	}
	if len(ips) == 0 {
		return nil, errors.New("DNS lookup failed")
	}
	return ips, nil
}

type Policy struct {
	Resolver *Resolver
	IPv6     bool
	local    map[netip.Addr]bool
	lab      map[string]netip.AddrPort
}

func New(s config.Server) *Policy {
	p := &Policy{Resolver: NewResolver(s), IPv6: s.IPv6, local: map[netip.Addr]bool{}}
	if addrs, e := net.InterfaceAddrs(); e == nil {
		for _, a := range addrs {
			if prefix, e := netip.ParsePrefix(a.String()); e == nil {
				p.local[prefix.Addr().Unmap()] = true
			}
		}
	}
	return p
}

// Loopback builds a closed policy for ephemeral in-process test services only.
// No YAML field or server command can select it.
func Loopback(targets ...netip.AddrPort) *Policy {
	p := &Policy{lab: map[string]netip.AddrPort{}, IPv6: true}
	for _, ap := range targets {
		if !ap.Addr().IsLoopback() || ap.Port() == 0 {
			panic("bad lab target")
		}
		p.lab[ap.String()] = ap
		for _, alias := range []string{"198.18.0.2", "2001:db8::2"} {
			p.lab[netip.AddrPortFrom(netip.MustParseAddr(alias), ap.Port()).String()] = ap
		}
		p.lab[net.JoinHostPort("control.invalid", strconv.Itoa(int(ap.Port())))] = ap
	}
	return p
}
func (p *Policy) Allowed(ap netip.AddrPort) bool {
	if p.lab != nil {
		return ap.IsValid() && p.lab[ap.String()].IsValid()
	}
	a := ap.Addr().Unmap()
	return ap.Port() != 0 && Public(a) && !p.local[a] && (a.Is4() || p.IPv6)
}
func (p *Policy) Resolve(ctx context.Context, addr string) ([]netip.AddrPort, error) {
	if p.lab != nil {
		if target, ok := p.lab[addr]; ok {
			return []netip.AddrPort{target}, nil
		}
		return nil, ErrDenied
	}
	h, s, e := net.SplitHostPort(addr)
	if e != nil {
		return nil, ErrDenied
	}
	port, e := strconv.ParseUint(s, 10, 16)
	if e != nil || port == 0 {
		return nil, ErrDenied
	}
	h, e = config.Host(h)
	if e != nil || h == "localhost" || strings.HasSuffix(h, ".localhost") || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".internal") {
		return nil, ErrDenied
	}
	ips, e := p.Resolver.Lookup(ctx, h, p.IPv6)
	if e != nil {
		return nil, e
	}
	var out []netip.AddrPort
	for _, ip := range ips {
		ap := netip.AddrPortFrom(ip.Unmap(), uint16(port))
		if !p.Allowed(ap) {
			return nil, ErrDenied
		}
		out = append(out, ap)
	}
	if len(out) == 0 {
		return nil, ErrDenied
	}
	return out, nil
}
func (p *Policy) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	targets, e := p.Resolve(ctx, addr)
	if e != nil {
		return nil, e
	}
	var last error
	for _, ap := range targets[:min(4, len(targets))] {
		if !p.Allowed(ap) {
			return nil, ErrDenied
		}
		c, err := (&net.Dialer{}).DialContext(ctx, network, ap.String())
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, fmt.Errorf("upstream: %w", last)
}
