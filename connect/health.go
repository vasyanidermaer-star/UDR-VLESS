package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

type result struct {
	OK     bool              `json:"ok"`
	Time   int64             `json:"time"`
	Millis int64             `json:"ms,omitempty"`
	Exit   string            `json:"exit,omitempty"`
	Stages map[string]string `json:"stages"`
}

func content(data []byte, kind string) (string, string) {
	lower := bytes.ToLower(data)
	for _, mark := range []string{"captcha", "challenge-platform", "just a moment...", "verify you are human"} {
		if bytes.Contains(lower, []byte(mark)) {
			return "challenge", ""
		}
	}
	if kind == "page" {
		if bytes.Contains(lower, []byte("example domain")) {
			return "ok", ""
		}
		return "unexpected", ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "ip=") {
			if a, e := netip.ParseAddr(strings.TrimSpace(line[3:])); e == nil && public(a) {
				return "ok", a.String()
			}
		}
	}
	return "unexpected", ""
}

// The probe round trip is synchronous. Late Transport dials must not write
// into a report that is already being returned over the status pipe.
type probeTransport struct {
	route        *resolver
	label, phase string
	stages       map[string]string
}

func (t *probeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	ctx := req.Context()
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	t.phase = "connect"
	name := req.URL.Hostname()
	conn, err := t.route.dial(ctx, "tcp", net.JoinHostPort(name, "443"))
	if err != nil {
		return nil, unavailable
	}
	defer conn.Close()
	if until, ok := ctx.Deadline(); ok {
		conn.SetDeadline(until)
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	t.stages[t.label+"_tcp"] = "ok"
	t.phase = "tls"
	secure := tls.Client(conn, &tls.Config{ServerName: name, MinVersion: tls.VersionTLS12})
	if secure.HandshakeContext(ctx) != nil {
		return nil, unavailable
	}
	t.stages[t.label+"_tls"] = "ok"
	t.phase = "http"
	req.Close = true
	if req.Write(secure) != nil {
		return nil, unavailable
	}
	limited := &io.LimitedReader{R: secure, N: 32768}
	resp, e := http.ReadResponse(bufio.NewReader(limited), req)
	if e != nil || limited.N == 0 {
		return nil, unavailable
	}
	limited.N = 65537
	defer resp.Body.Close()
	b, e := io.ReadAll(io.LimitReader(resp.Body, 65537))
	if e != nil || len(b) > 65536 || limited.N == 0 {
		return nil, unavailable
	}
	resp.Body = io.NopCloser(bytes.NewReader(b))
	return resp, nil
}

// Bounded probes only. Never fetch a URL or redirect target provided in an import.
func httpCheck(parent context.Context, route *resolver, url, label string, stages map[string]string) (string, string) {
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	tr := &probeTransport{route: route, label: label, phase: "connect", stages: stages}
	hops := 0
	h := &http.Client{Transport: tr, CheckRedirect: func(req *http.Request, via []*http.Request) error {
		hops++
		if req.Response != nil {
			stages[label+"_redirect_"+strconv.Itoa(hops)] = strconv.Itoa(req.Response.StatusCode)
		}
		if hops > 4 || req.URL.Scheme != "https" || req.URL.User != nil || req.URL.Port() != "" {
			return refused
		}
		switch req.URL.Hostname() {
		case "cloudflare.com", "www.cloudflare.com", "1.1.1.1", "one.one.one.one", "example.org", "www.example.org":
			return nil
		}
		return refused
	}}
	req, e := http.NewRequestWithContext(ctx, "GET", url, nil)
	if e != nil {
		return "invalid", ""
	}
	rsp, e := h.Do(req)
	if hops > 0 {
		stages[label+"_redirects"] = strconv.Itoa(hops)
	}
	if e != nil {
		if ctx.Err() != nil && hops > 0 {
			return "redirect_timeout", ""
		}
		if hops > 0 {
			return "redirect_failed", ""
		}
		return tr.phase + "_failed", ""
	}
	defer rsp.Body.Close()
	data, e := io.ReadAll(io.LimitReader(rsp.Body, 65537))
	if e != nil || len(data) > 65536 {
		return "http_failed", ""
	}
	code, ip := content(data, label)
	if code == "challenge" {
		return code, ""
	}
	if rsp.StatusCode != 200 {
		return "http_" + strconv.Itoa(rsp.StatusCode), ""
	}
	return code, ip
}
func probe(ctx context.Context, r *resolver, c *Config, full bool) result {
	ctx, cancel := context.WithTimeout(ctx, 52*time.Second)
	defer cancel()
	out := result{Time: time.Now().Unix(), Stages: map[string]string{}}
	start := time.Now()
	dest := "https://1.1.1.1/cdn-cgi/trace"
	if r.policy.Family == "v6" {
		dest = "https://[2606:4700:4700::1111]/cdn-cgi/trace"
	}
	code, ip := httpCheck(ctx, r, dest, "ip", out.Stages)
	out.Stages["ip"] = code
	out.OK = code == "ok"
	if out.OK {
		out.Millis = max(1, time.Since(start).Milliseconds())
		out.Exit = ip
	}
	if !full {
		return out
	}
	for _, network := range []string{"udp", "tcp"} {
		label := "dns_" + network
		child, stop := context.WithTimeout(ctx, 4*time.Second)
		server := "1.1.1.1"
		if r.policy.Family == "v6" {
			server = "2606:4700:4700::1111"
		}
		qtype := dns.TypeA
		if r.policy.Family == "v6" {
			qtype = dns.TypeAAAA
		}
		msg, e := requestDNS(child, r.Egress, network, server, "example.org", qtype)
		stop()
		out.Stages[label] = "failed"
		if e == nil && len(msg.Answer) > 0 {
			out.Stages[label] = "ok"
		}
	}
	out.Stages["name"], _ = httpCheck(ctx, r, "https://www.cloudflare.com/cdn-cgi/trace", "name", out.Stages)
	out.Stages["page"], _ = httpCheck(ctx, r, "https://example.org/", "page", out.Stages)
	if nic, e := net.InterfaceByName(c.WAN); e == nil {
		out.Stages["interface_mtu"] = strconv.Itoa(nic.MTU)
		out.Stages["egress"] = nic.Name
	}
	if c.MTU > 0 {
		out.Stages["tunnel_mtu"] = strconv.Itoa(c.MTU)
	}
	for _, p := range c.Ports {
		if p.Host != "127.0.0.1" || p.Mode != "socks5" {
			continue
		}
		// Real SOCKS roundtrip through the private bridge, IP and remote name separately.
		tunnel := newUpstream(&Config{Kind: "vless", Address: p.Host, Port: p.Port, User: p.User, Password: p.Password})
		local := &resolver{Egress: tunnel, policy: DNSConfig{Mode: "remote", Family: "auto"}}
		for _, test := range []struct{ label, url string }{{"socks5", dest}, {"socks5h", "https://www.cloudflare.com/cdn-cgi/trace"}} {
			tunnel.trace = func(k, v string) { out.Stages[test.label+"_"+k] = v }
			out.Stages[test.label], _ = httpCheck(ctx, local, test.url, test.label, out.Stages)
		}
		if c.Kind != "http" && c.Kind != "https" && !c.DisableUDP {
			tunnel.trace = func(k, v string) { out.Stages["socks_udp_"+k] = v }
			child, stop := context.WithTimeout(ctx, 4*time.Second)
			server := bootstrap("cloudflare", r.policy.Family)
			qtype := dns.TypeA
			if r.policy.Family == "v6" {
				qtype = dns.TypeAAAA
			}
			reply, err := requestDNS(child, tunnel, "udp", server, "example.org", qtype)
			stop()
			out.Stages["socks_udp"] = "failed"
			if err == nil && len(reply.Answer) > 0 {
				out.Stages["socks_udp"] = "ok"
			}
		}
		break
	}
	out.Time = time.Now().Unix()
	return out
}

type update struct {
	Started     int64       `json:"started"`
	Time        int64       `json:"time"`
	Received    int64       `json:"rx"`
	Sent        int64       `json:"tx"`
	Connections int64       `json:"connections"`
	Accepted    int64       `json:"accepted"`
	Requests    int64       `json:"requests"`
	Failed      int64       `json:"failed"`
	UDP         int64       `json:"udp"`
	Peers       []PeerStats `json:"peers,omitempty"`
	Probe       *result     `json:"probe,omitempty"`
	Checking    bool        `json:"checking"`
}

func serve(c *Config, once bool) int {
	root, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithCancel(root)
	client, e := newClient(c)
	if e != nil {
		cancel()
		return 3
	}
	defer client.Close()
	defer cancel()
	route := &resolver{Egress: client, policy: c.DNS, kind: c.Kind}
	enc := json.NewEncoder(os.Stdout)
	if once {
		v := probe(ctx, route, c, false)
		if enc.Encode(v) != nil {
			return 5
		}
		if !v.OK {
			return 4
		}
		return 0
	}
	stats := &counts{}
	sessions := make(chan struct{}, 160)
	flows := make(chan struct{}, 192)
	timeout := 60 * time.Second
	if c.UDPIdleTimeout != "" {
		d, e := time.ParseDuration(c.UDPIdleTimeout)
		if e != nil || d <= 0 || d > 300*time.Second {
			return 2
		}
		timeout = d
	}
	for _, p := range c.Ports {
		server := &proxy{cfg: p, route: route, counts: stats, udpTimeout: timeout, sessions: sessions, flows: flows}
		if _, e := server.listen(ctx); e != nil {
			return 6
		}
	}
	events := make(chan os.Signal, 2)
	signal.Notify(events, syscall.SIGUSR1, syscall.SIGUSR2)
	defer signal.Stop(events)
	done := make(chan result, 1)
	busy := false
	var checked *result
	var next time.Time
	start := time.Now().Unix()
	launch := func(full bool) {
		if busy {
			return
		}
		busy = true
		go func() { done <- probe(ctx, route, c, full) }()
		next = time.Now().Add(time.Duration(c.Interval) * time.Second)
	}
	tick := time.NewTicker(2 * time.Second)
	defer tick.Stop()
	for {
		if c.Interval > 0 && !time.Now().Before(next) {
			launch(false)
		}
		summary := update{Started: start, Time: time.Now().Unix(), Received: stats.rx.Load(), Sent: stats.tx.Load(), Connections: stats.live.Load(), Accepted: stats.accepted.Load(), Requests: stats.attempts.Load(), Failed: stats.failed.Load(), UDP: stats.udp.Load(), Probe: checked, Checking: busy}
		if wg, ok := client.(*wgClient); ok {
			summary.Peers = wg.stats()
		}
		if enc.Encode(summary) != nil {
			return 5
		}
		select {
		case <-ctx.Done():
			return 0
		case <-tick.C:
		case res := <-done:
			checked = &res
			busy = false
		case sig := <-events:
			launch(sig == syscall.SIGUSR1)
		}
	}
}
