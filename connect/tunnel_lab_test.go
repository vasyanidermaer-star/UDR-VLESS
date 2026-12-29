package main

// Linux integration peer for tests/tunnels_netns.py. All keys are generated for
// this one isolated network namespace. The installed binaries exclude this file.
import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"

	an "github.com/amnezia-vpn/amneziawg-go/v3/tun/netstack"
	server "github.com/apernet/hysteria/core/v2/server"
	wn "golang.zx2c4.com/wireguard/tun/netstack"
)

func TestIsolatedTunnelPeers(t *testing.T) {
	if os.Getenv("UDR_TUNNEL_LAB") != "isolated" {
		t.Skip("only run from tests/tunnels_netns.py")
	}
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 2 {
		t.Fatal("expected a single isolated peer and loopback")
	}
	for _, iface := range ifaces {
		if iface.Name != "lo" && iface.Name != "lab0" {
			t.Fatal("unexpected interface")
		}
	}
	cert, err := tls.LoadX509KeyPair("test.crt", "test.key")
	if err != nil {
		t.Fatal(err)
	}
	socket, err := net.ListenPacket("udp4", "11.11.11.1:443")
	if err != nil {
		t.Fatal(err)
	}
	s, err := server.NewServer(&server.Config{
		Conn:          socket,
		TLSConfig:     server.TLSConfig{Certificates: []tls.Certificate{cert}},
		Authenticator: login{},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	go s.Serve()
	uris := map[string]string{
		"hysteria2": fmt.Sprintf("hy2://fake%%3Asecret%%40unit@11.11.11.1:443?insecure=1&pinSHA256=%x", sha256.Sum256(cert.Certificate[0])),
	}
	for _, kind := range []string{"wireguard", "amneziawg"} {
		key1, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key2, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		psk := make([]byte, 32)
		if _, err := rand.Read(psk); err != nil {
			t.Fatal(err)
		}
		opts := ""
		if kind == "amneziawg" {
			opts = "jc=2\njmin=12\njmax=25\ns1=8\ns2=10\nh1=12345\nh2=23456\nh3=34567\nh4=45678\n"
		}
		uapi := fmt.Sprintf("private_key=%x\n%slisten_port=0\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.0.0.2/32\n",
			key1.Bytes(), opts, key2.PublicKey().Bytes(), psk)
		srv, err := newWG(&Config{Kind: kind, WAN: "lab0", Addresses: []string{"11.11.11.3", "1.1.1.1"}, MTU: 1400, UAPI: uapi})
		if err != nil {
			t.Fatal(err)
		}
		defer srv.Close()
		svc := srv.(*wgClient)
		svc.socket.mu.RLock()
		port := svc.socket.udp.LocalAddr().(*net.UDPAddr).Port
		svc.socket.mu.RUnlock()
		a := netip.MustParseAddrPort("11.11.11.3:9012")
		var tcp net.Listener
		var udp net.PacketConn
		switch ns := svc.stack.(type) {
		case *an.Net:
			tcp, err = ns.ListenTCPAddrPort(a)
			if err == nil {
				udp, err = ns.ListenUDPAddrPort(a)
			}
		case *wn.Net:
			tcp, err = ns.ListenTCPAddrPort(a)
			if err == nil {
				udp, err = ns.ListenUDPAddrPort(a)
			}
		}
		if err != nil {
			t.Fatal(err)
		}
		defer tcp.Close()
		defer udp.Close()
		go echoTCP(tcp)
		go echoUDP(udp)
		var health net.Listener
		endpoint := netip.MustParseAddrPort("1.1.1.1:443")
		switch ns := svc.stack.(type) {
		case *an.Net:
			health, err = ns.ListenTCPAddrPort(endpoint)
		case *wn.Net:
			health, err = ns.ListenTCPAddrPort(endpoint)
		}
		if err != nil {
			t.Fatal(err)
		}
		defer health.Close()
		go http.Serve(tls.NewListener(health, &tls.Config{Certificates: []tls.Certificate{cert}}),
			http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ip=11.11.11.1") }))
		enc := base64.StdEncoding.EncodeToString
		uris[kind] = fmt.Sprintf("[Interface]\nPrivateKey=%s\nAddress=10.0.0.2/32\nMTU=1400\n%s[Peer]\nPublicKey=%s\nPresharedKey=%s\nEndpoint=11.11.11.1:%d\nAllowedIPs=0.0.0.0/0\n",
			enc(key2.Bytes()), strings.ToLower(opts), enc(key1.PublicKey().Bytes()), enc(psk), port)
	}
	if err := json.NewEncoder(os.Stdout).Encode(uris); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, os.Stdin)
}
