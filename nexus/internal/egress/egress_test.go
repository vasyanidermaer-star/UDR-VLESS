package egress

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"nexustunnel/internal/config"
)

func TestSpecial(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "127.0.0.1", "169.254.169.254", "100.100.100.200", "192.168.10.5", "172.31.0.1", "10.0.1.1", "198.18.0.1", "224.0.0.1", "255.255.255.255", "::1", "fc00::42", "fe80::17", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a00:1", "2002:7f00:1::", "2001:db8::1", "168.63.129.16"} {
		if Public(netip.MustParseAddr(s)) {
			t.Error("allowed", s)
		}
	}
	for _, s := range []string{"8.8.8.8", "2606:4700:4700::1111"} {
		if !Public(netip.MustParseAddr(s)) {
			t.Error("denied", s)
		}
	}
}
func TestDoHCacheAndRebinding(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "POST" || r.TLS.Version != tls.VersionTLS13 {
			http.Error(w, "bad protocol", 400)
			return
		}
		b, _ := io.ReadAll(r.Body)
		q := new(dns.Msg)
		if q.Unpack(b) != nil {
			w.WriteHeader(400)
			return
		}
		n := calls.Add(1)
		m := new(dns.Msg).SetReply(q)
		ip := "8.8.4.4"
		if n >= 2 {
			ip = "169.254.169.254"
		}
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 1}, A: net.ParseIP(ip)}}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	server.StartTLS()
	defer server.Close()
	s := config.DefaultServer()
	s.DoH = server.URL
	p := New(s)
	defer p.Resolver.Close()
	pool := x509.NewCertPool()
	pool.AddCert(server.Certificate())
	p.Resolver.http.Transport.(*http.Transport).TLSClientConfig.RootCAs = pool
	for range 2 {
		targets, e := p.Resolve(context.Background(), "remote.invalid:443")
		if e != nil || len(targets) != 1 || targets[0].String() != "8.8.4.4:443" {
			t.Fatal(targets, e)
		}
	}
	if calls.Load() != 1 {
		t.Fatal("TTL cache miss")
	}
	time.Sleep(1100 * time.Millisecond)
	if _, e := p.Resolve(t.Context(), "remote.invalid:443"); e != ErrDenied || calls.Load() != 2 {
		t.Fatal("rebind not rejected", e)
	}
}
