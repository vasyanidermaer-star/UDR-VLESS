package lab

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"nexustunnel/internal/config"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/transport"
)

func TestTLSAndAuthentication(t *testing.T) {
	for _, mode := range []string{"h2", "h3", "auto"} {
		t.Run(mode, func(t *testing.T) {
			l, err := New("identity", true, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer l.Close()
			dial := func(p config.Profile, c identity.Credentials) error {
				p.Transport = mode
				s, e := transport.Dial(t.Context(), p, c, transport.Options{Timeout: 2500 * time.Millisecond})
				if s != nil {
					s.Close()
					return errors.New("unexpected success")
				}
				return e
			}
			bad := l.Credentials
			bad.Token = identity.Token()
			if e := dial(l.Profile, bad); !errors.Is(e, transport.ErrAuth) {
				t.Fatal("wrong token", e)
			}
			bad.Token = ""
			if e := dial(l.Profile, bad); !errors.Is(e, transport.ErrAuth) {
				t.Fatal("no credentials", e)
			}
			p := l.Profile
			p.TLSName = "other.invalid"
			wrong := l.Credentials
			wrong.TLS = wrong.TLS.Clone()
			wrong.TLS.ServerName = p.TLSName
			if e := dial(p, wrong); !transport.SecurityError(e) {
				t.Fatal("wrong TLS name", e)
			}
			other := l.Credentials
			other.TLS = other.TLS.Clone()
			other.TLS.RootCAs = x509.NewCertPool()
			if e := dial(l.Profile, other); !transport.SecurityError(e) {
				t.Fatal("untrusted CA", e)
			}
			l.Gateway.Close()
			l.Leaf, err = l.CA.Issue("127.0.0.1", false, time.Now().Add(-time.Hour))
			if err != nil {
				t.Fatal(err)
			}
			if e := l.Start(nil); e != nil {
				t.Fatal(e)
			}
			if e := dial(l.Profile, l.Credentials); !transport.SecurityError(e) {
				t.Fatal("expired", e)
			}
			if l.Count.Load() != 0 {
				t.Fatal("unexpected egress")
			}
		})
	}
}
func TestMTLS(t *testing.T) {
	l, e := New("mtls", true, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	l.Gateway.Close()
	pair, e := l.CA.Issue("alice", true, time.Now().Add(time.Hour))
	if e != nil {
		t.Fatal(e)
	}
	cert, e := tls.X509KeyPair(pair.Cert, pair.Key)
	if e != nil {
		t.Fatal(e)
	}
	hash, _ := identity.Fingerprint(pair.Cert)
	l.Server.ClientCA = "lab"
	l.Server.Users = []config.User{{ID: "alice", CertificateHash: hash}}
	if e = l.Start(nil); e != nil {
		t.Fatal(e)
	}
	l.Credentials.Token = ""
	l.Credentials.TLS.Certificates = []tls.Certificate{cert}
	for _, kind := range []string{"h2", "h3"} {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		s, e := l.Dial(ctx, kind)
		if e != nil {
			cancel()
			t.Fatal(e)
		}
		e = l.Verify(ctx, s)
		s.Close()
		cancel()
		if e != nil {
			t.Fatal(e)
		}
	}
}
func TestNoUDP(t *testing.T) {
	l, e := New("only-tcp", false, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	s, e := l.Dial(t.Context(), "auto")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	if s.Kind != "h2" {
		t.Fatal("wrong fallback")
	}
	if e = l.Verify(t.Context(), s); e != nil {
		t.Fatal(e)
	}
	if _, e = s.TCP(t.Context(), "127.0.0.1:1"); e == nil {
		t.Fatal("lab escaped exact-port allowlist")
	}
	t.Log("UDP unavailable, verified h2")
}
func TestLimit(t *testing.T) {
	l, e := New("limit", true, nil)
	if e != nil {
		t.Fatal(e)
	}
	defer l.Close()
	l.Gateway.Close()
	l.Server.MaxStreams = 2
	if e = l.Start(nil); e != nil {
		t.Fatal(e)
	}
	s, e := l.Dial(t.Context(), "h2")
	if e != nil {
		t.Fatal(e)
	}
	defer s.Close()
	for range 2 {
		c, e := s.TCP(t.Context(), l.TCP)
		if e != nil {
			t.Fatal(e)
		}
		defer c.Close()
	}
	if c, e := s.TCP(t.Context(), l.TCP); e == nil {
		c.Close()
		t.Fatal("stream quota not enforced")
	}
	if _, e = s.Probe(t.Context()); e != nil {
		t.Fatal("control blocked by data quota", e)
	}
}
