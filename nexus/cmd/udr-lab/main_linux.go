// Test fixture only. Must run in a private network namespace with only
// loopback up. Not installed on the router or included in the manifest.
package main

import (
	"crypto/tls"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"nexustunnel/internal/config"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/ipstack"
	"nexustunnel/internal/lab"
)

func main() {
	if len(os.Args) != 3 || (os.Args[2] != "h3" && os.Args[2] != "tcp-only") {
		os.Exit(2)
	}
	for _, iface := range must(net.Interfaces()) {
		if iface.Flags&net.FlagUp != 0 && iface.Flags&net.FlagLoopback == 0 {
			panic("test requires isolated loopback")
		}
	}
	const host = "192.0.2.10"
	l := must(lab.New("udr-lab", os.Args[2] == "h3", ipstack.Serve))
	defer l.Close()
	l.Gateway.Close()
	if os.Args[2] == "h3" {
		leaf := must(l.CA.Issue("198.18.0.2", false, time.Now().Add(time.Hour)))
		key := must(tls.X509KeyPair(leaf.Cert, leaf.Key))
		l.Targets = append(l.Targets, netip.MustParseAddrPort("127.0.0.1:443"))
		// Synthetic public destination owned by isolated lo, just as in the
		// project's VLESS network namespace tests. No external traffic.
		for _, address := range []string{"127.0.0.1:443", "1.1.1.1:443"} {
			listener := must(tls.Listen("tcp4", address, &tls.Config{Certificates: []tls.Certificate{key}, MinVersion: tls.VersionTLS13}))
			defer listener.Close()
			go http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
		}
	}
	l.Profile.Host = host
	l.Profile.Port = 0
	l.Profile.TLSName = "127.0.0.1"
	if err := l.Start(ipstack.Serve); err != nil {
		panic("start lab")
	}
	l.Profile.CA = "lab.pem"
	l.Profile.Pin = must(identity.Fingerprint(l.CA.Cert))
	envelope := config.Bundle{Profile: l.Profile, CA: l.CA.Cert, Secret: []byte(l.Credentials.Token)}
	data := must(json.Marshal(map[string]any{"bundle": envelope, "tcp": l.Targets[0].Port(), "udp": l.Targets[1].Port()}))
	f := must(os.OpenFile(os.Args[1], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600))
	must(f.Write(data))
	f.Close()
	fmt.Println("ready")
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
