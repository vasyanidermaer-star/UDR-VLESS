package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	an "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	server "github.com/apernet/hysteria/core/v2/server"
	"github.com/miekg/dns"
	wn "golang.zx2c4.com/wireguard/tun/netstack"
)

type login struct{}

func (login) Authenticate(_ net.Addr, v string, _ uint64) (bool, string) {
	return v == "fake:secret@unit", "local"
}

func checkEcho(t *testing.T, client Egress, proto, addr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 7*time.Second)
	defer cancel()
	conn, err := client.Dial(ctx, proto, addr)
	if err != nil {
		t.Fatalf("synthetic dial %s: %T %v", proto, err, err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	const msg = "synthetic UDR traffic"
	if _, err := io.WriteString(conn, msg); err != nil {
		t.Fatal("write", proto)
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, b); err != nil || string(b) != msg {
		t.Fatalf("lost echo %s, error %T", proto, err)
	}
}
func echoTCP(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		go func() { defer conn.Close(); io.Copy(conn, conn) }()
	}
}
func echoUDP(listener net.PacketConn) {
	b := make([]byte, 1024)
	for {
		n, src, e := listener.ReadFrom(b)
		if e != nil {
			return
		}
		if _, e = listener.WriteTo(b[:n], src); e != nil {
			return
		}
	}
}
func TestHysteriaEndToEnd(t *testing.T) {
	pub, key, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(82), NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: []string{"test.invalid"}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, e := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	socket, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	s, e := server.NewServer(&server.Config{Conn: socket, TLSConfig: server.TLSConfig{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, Authenticator: login{}})
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	go s.Serve()
	tcp, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer tcp.Close()
	go echoTCP(tcp)
	udp, e := net.ListenPacket("udp4", "127.0.0.1:0")
	if e != nil {
		t.Fatal(e)
	}
	defer udp.Close()
	go echoUDP(udp)
	c := Config{Address: "127.0.0.1", Port: socket.LocalAddr().(*net.UDPAddr).Port, Server: "test.invalid", Auth: "fake:secret@unit", WAN: "lo"}
	c.TLS.Insecure = true
	if _, e := hyConfig(&c); e == nil {
		t.Fatal("unconditional insecure mode")
	}
	wrongPin := sha256.Sum256(pub)
	c.TLS.Pin = hex.EncodeToString(wrongPin[:])
	wrong, e := newHY(&c)
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	if client, e := wrong.Dial(ctx, "tcp", tcp.Addr().String()); e == nil {
		client.Close()
		t.Fatal("accepted wrong pin")
	}
	wrong.Close()
	correct := sha256.Sum256(der)
	c.TLS.Pin = hex.EncodeToString(correct[:])
	active, e := newHY(&c)
	if e != nil {
		t.Fatal(e)
	}
	defer active.Close()
	checkEcho(t, active, "tcp", tcp.Addr().String())
	checkEcho(t, active, "udp", udp.LocalAddr().String())
}
func TestWireGuardPeers(t *testing.T) {
	for _, test := range []struct{ name, kind, variant string }{
		{"wg", "wireguard", ""},
		{"awg1", "amneziawg", "jc=2\njmin=12\njmax=25\ns1=8\ns2=10\nh1=12345\nh2=23456\nh3=34567\nh4=45678\n"},
		{"awg2", "amneziawg", "jc=2\njmin=12\njmax=25\ns1=8\ns2=10\ns3=4\ns4=8\nh1=1111-2222\nh2=3333-4444\nh3=5555-6666\nh4=7777-8888\n"},
	} {
		t.Run(test.name, func(t *testing.T) {
			key1, _ := ecdh.X25519().GenerateKey(rand.Reader)
			key2, _ := ecdh.X25519().GenerateKey(rand.Reader)
			psk := make([]byte, 32)
			rand.Read(psk)
			makeCfg := func(self, remote *ecdh.PrivateKey, ip, other string) *Config {
				uapi := fmt.Sprintf("private_key=%x\n%slisten_port=0\npublic_key=%x\npreshared_key=%x\nallowed_ip=%s/32\n", self.Bytes(), test.variant, remote.PublicKey().Bytes(), psk, other)
				return &Config{Kind: test.kind, WAN: "lo", Addresses: []string{ip}, MTU: 1400, UAPI: uapi}
			}
			sc := makeCfg(key1, key2, "10.0.0.1", "10.0.0.2")
			listener, e := newWG(sc)
			if e != nil {
				t.Fatal("wg server", e)
			}
			defer listener.Close()
			svc := listener.(*wgClient)
			svc.socket.mu.RLock()
			sock := svc.socket.udp
			svc.socket.mu.RUnlock()
			if sock == nil {
				t.Fatal("not listening")
			}
			cc := makeCfg(key2, key1, "10.0.0.2", "10.0.0.1")
			cc.UAPI += fmt.Sprintf("endpoint=127.0.0.1:%d\n", sock.LocalAddr().(*net.UDPAddr).Port)
			client, e := newWG(cc)
			if e != nil {
				t.Fatal("wg client", e)
			}
			defer client.Close()
			a := netip.MustParseAddrPort("10.0.0.1:9911")
			var tcp net.Listener
			var udp net.PacketConn
			switch ns := svc.stack.(type) {
			case *an.Net:
				tcp, e = ns.ListenTCPAddrPort(a)
				if e != nil {
					t.Fatal(e)
				}
				udp, e = ns.ListenUDPAddrPort(a)
			case *wn.Net:
				tcp, e = ns.ListenTCPAddrPort(a)
				if e != nil {
					t.Fatal(e)
				}
				udp, e = ns.ListenUDPAddrPort(a)
			}
			if e != nil {
				t.Fatal(e)
			}
			defer tcp.Close()
			defer udp.Close()
			go echoTCP(tcp)
			go echoUDP(udp)
			checkEcho(t, client, "tcp", a.String())
			checkEcho(t, client, "udp", a.String())
			peer := client.(*wgClient).stats()
			if len(peer) != 1 || peer[0].Last <= 0 || peer[0].Rx == 0 || peer[0].Tx == 0 {
				t.Fatal("missing peer counters")
			}
		})
	}
}

type memory struct{}

func (memory) Close() error { return nil }
func (memory) Dial(ctx context.Context, network, addr string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() { defer b.Close(); io.Copy(b, b) }()
	return a, nil
}
func TestFiveProxies(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	route := &resolver{Egress: memory{}, policy: DNSConfig{Mode: "remote", Family: "auto"}}
	var clients []*upstream
	for i := 0; i < 5; i++ {
		port := 21000 + i
		opt := Listener{Host: "127.0.0.1", Device: "lo", Mode: "mixed", Port: port, Allow: []string{"127.0.0.1/32"}, UDP: true, User: "test", Password: "synthetic-passphrase"}
		srv := &proxy{cfg: opt, route: route, counts: &counts{}, udpTimeout: 5 * time.Second, sessions: make(chan struct{}, 10), flows: make(chan struct{}, 10)}
		l, e := srv.listen(ctx)
		if e != nil {
			t.Fatal(e)
		}
		defer l.Close()
		clash := &proxy{cfg: opt}
		if l, e := clash.listen(ctx); e == nil {
			l.Close()
			t.Fatal("listening twice")
		}
		clients = append(clients, newUpstream(&Config{Kind: "socks5", WAN: "lo", Address: opt.Host, Port: port, User: opt.User, Password: opt.Password}))
	}
	for _, client := range clients {
		stages := map[string]string{}
		client.trace = func(k, v string) { stages[k] = v }
		checkEcho(t, client, "tcp", "8.8.8.8:443")
		checkEcho(t, client, "tcp", "test.invalid:443")
		checkEcho(t, client, "udp", "8.8.8.8:53")
		for _, k := range []string{"port", "greeting", "auth", "connect", "associate"} {
			if stages[k] != "ok" {
				t.Fatal("missing SOCKS step", k)
			}
		}
		if conn, e := client.Dial(ctx, "tcp", "192.168.10.1:22"); e == nil {
			conn.Close()
			t.Fatal("management leak")
		}
		if conn, e := client.Dial(ctx, "tcp", "[fd12::1]:22"); e == nil {
			conn.Close()
			t.Fatal("IPv6 leak")
		}
		if stages["auth"] != "ok" || stages["connect"] != "failed" {
			t.Fatal("greeting must not imply CONNECT")
		}
		old := client.cfg.Password
		client.cfg.Password = "wrong"
		if conn, e := client.Dial(ctx, "tcp", "test.invalid:443"); e == nil {
			conn.Close()
			t.Fatal("SOCKS auth")
		}
		if stages["greeting"] != "ok" || stages["auth"] != "failed" {
			t.Fatal("failed auth stage")
		}
		client.cfg.Password = old
		client.cfg.Kind = "http"
		checkEcho(t, client, "tcp", "test.invalid:443")
		client.cfg.Password = "wrong"
		if conn, e := client.Dial(ctx, "tcp", "test.invalid:443"); e == nil {
			conn.Close()
			t.Fatal("missing password check")
		}
	}
}

type dnsEcho struct{}

func (dnsEcho) Close() error { return nil }
func (dnsEcho) Dial(_ context.Context, network, addr string) (net.Conn, error) {
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		buf := make([]byte, 4096)
		n, _ := b.Read(buf)
		if network == "tcp" {
			buf = buf[2:]
			n -= 2
		}
		var msg dns.Msg
		if n < 1 || msg.Unpack(buf[:n]) != nil {
			return
		}
		reply := new(dns.Msg)
		reply.SetReply(&msg)
		reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "test.invalid.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("8.8.4.4")}}
		wire, _ := reply.Pack()
		if network == "tcp" {
			wire = append(binary.BigEndian.AppendUint16(nil, uint16(len(wire))), wire...)
		}
		b.Write(wire)
	}()
	return a, nil
}
func TestDNSAndGuard(t *testing.T) {
	for _, provider := range []string{"cloudflare", "google", "dot", "quad9"} {
		if !netip.MustParseAddr(bootstrap(provider, "v6")).Is6() || !netip.MustParseAddr(bootstrap(provider, "v4")).Is4() {
			t.Fatal(provider)
		}
	}
	if !domainSyntax("nas.home.lan") || validName("nas.home.lan") || validName("dns.LOCAL") {
		t.Fatal("split zone")
	}
	for _, bad := range []string{"host\n.example", "x..lan", "010.0.0.1"} {
		if domainSyntax(bad) {
			t.Fatal("invalid DNS syntax")
		}
	}
	if _, e := resolveDNS(context.Background(), dnsEcho{}, "udp", "1.1.1.1", "test.invalid", dns.TypeA, "v6"); e == nil {
		t.Fatal("IPv6-only resolver used IPv4")
	}
	for _, mode := range []string{"udp", "tcp"} {
		r := &resolver{Egress: dnsEcho{}, policy: DNSConfig{Mode: mode, Address: "1.1.1.1", Cache: 60, Family: "v4"}}
		answer, e := r.lookup(context.Background(), "test.invalid")
		if e != nil || answer != "8.8.4.4" {
			t.Fatal(mode, e)
		}
	}
	for _, bad := range []string{"127.0.0.1", "::1", "fc00::2", "::ffff:192.168.2.1", "169.254.169.254", "198.18.253.1", "ff02::1"} {
		if public(netip.MustParseAddr(bad)) {
			t.Fatal(bad)
		}
	}
	if s, _ := content([]byte("captcha"), "page"); s != "challenge" {
		t.Fatal(s)
	}
	if s, _ := content([]byte("unrelated"), "page"); s != "unexpected" {
		t.Fatal(s)
	}
	if s, _ := content([]byte("ip=1.1.1.1\n"), "ip"); s != "ok" {
		t.Fatal(s)
	}
	if _, e := decodeYAML(strings.NewReader("a: &k [1,2]\nb: *k")); e == nil {
		t.Fatal("alias")
	}
	if _, e := decodeYAML(strings.NewReader("a: !cmd test")); e == nil {
		t.Fatal("tag")
	}
	if _, e := decodeYAML(bytes.NewBufferString("server: test.invalid:443\nauth: synthetic")); e != nil {
		t.Fatal(e)
	}
}
