package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"strings"
	"time"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"
	"nexustunnel/internal/config"
)

func Token() string {
	var b [32]byte
	rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

type Pair struct{ Cert, Key []byte }

func NewCA(name string) (Pair, error) {
	return issue(name, nil, false, time.Now().AddDate(10, 0, 0))
}
func (ca Pair) Issue(name string, client bool, until time.Time) (Pair, error) {
	return issue(name, &ca, client, until)
}
func issue(name string, ca *Pair, client bool, until time.Time) (Pair, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return Pair{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126))
	if err != nil {
		return Pair{}, err
	}
	tpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: time.Now().Add(-10 * time.Minute), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature, BasicConstraintsValid: true}
	if !until.After(tpl.NotBefore) {
		tpl.NotBefore = until.Add(-time.Hour)
	}
	parent := tpl
	var signer any = key
	if ca == nil {
		tpl.IsCA = true
		tpl.KeyUsage |= x509.KeyUsageCertSign | x509.KeyUsageCRLSign
		tpl.MaxPathLenZero = true
	} else {
		c, e := tls.X509KeyPair(ca.Cert, ca.Key)
		if e != nil {
			return Pair{}, e
		}
		parent, e = x509.ParseCertificate(c.Certificate[0])
		if e != nil || !parent.IsCA {
			return Pair{}, errors.New("invalid CA")
		}
		signer = c.PrivateKey
		if client {
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		} else {
			tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			if ip := net.ParseIP(name); ip != nil {
				tpl.IPAddresses = []net.IP{ip}
			} else {
				tpl.DNSNames = []string{name}
			}
		}
	}
	der, e := x509.CreateCertificate(rand.Reader, tpl, parent, &key.PublicKey, signer)
	if e != nil {
		return Pair{}, e
	}
	priv, e := x509.MarshalPKCS8PrivateKey(key)
	if e != nil {
		return Pair{}, e
	}
	return Pair{pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})}, nil
}

func Fingerprint(data []byte) (string, error) {
	b, rest := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" || strings.TrimSpace(string(rest)) != "" {
		return "", errors.New("expected exactly one PEM certificate")
	}
	if _, err := x509.ParseCertificate(b.Bytes); err != nil {
		return "", err
	}
	return config.Digest(b.Bytes), nil
}

type Credentials struct {
	TLS   *tls.Config
	Token string
}

func Client(path string, p config.Profile, secret []byte) (Credentials, error) {
	if e := p.Validate(); e != nil {
		return Credentials{}, e
	}
	var ca, cert []byte
	var e error
	if p.CA != "" {
		if ca, e = os.ReadFile(config.Resolve(path, p.CA)); e != nil {
			return Credentials{}, e
		}
	}
	if p.Auth == "mtls" {
		if cert, e = os.ReadFile(config.Resolve(path, p.Cert)); e != nil {
			return Credentials{}, e
		}
	}
	if len(secret) == 0 {
		if secret, e = config.ReadSecret(path, p.Secret); e != nil {
			return Credentials{}, e
		}
		defer clear(secret)
	}
	return ClientMaterial(p, ca, cert, secret)
}

// ClientMaterial builds isolated trust without reading any paths from an
// imported profile. Mobile clients supply the bytes from the OS keystore.
func ClientMaterial(p config.Profile, ca, cert, secret []byte) (Credentials, error) {
	if err := p.Validate(); err != nil {
		return Credentials{}, err
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS13, ServerName: p.ServerName()}
	if p.CA != "" || len(ca) != 0 {
		if p.Pin != "" {
			fp, e := Fingerprint(ca)
			if e != nil || !strings.EqualFold(fp, p.Pin) {
				return Credentials{}, errors.New("CA fingerprint mismatch")
			}
		}
		tc.RootCAs = x509.NewCertPool()
		if !tc.RootCAs.AppendCertsFromPEM(ca) {
			return Credentials{}, errors.New("invalid CA file")
		}
	}
	c := Credentials{TLS: tc}
	switch p.Auth {
	case "mtls":
		pair, e := tls.X509KeyPair(cert, secret)
		if e != nil {
			return c, errors.New("invalid client certificate or key")
		}
		tc.Certificates = []tls.Certificate{pair}
	case "token":
		t := strings.TrimSpace(string(secret))
		if !ValidToken(t) {
			return c, errors.New("expected a 32-byte base64url token")
		}
		c.Token = t
	}
	return c, nil
}
func ValidToken(t string) bool {
	if len(t) != 43 {
		return false
	}
	b, e := base64.RawURLEncoding.Strict().DecodeString(t)
	return e == nil && len(b) == 32
}
func Server(path string, s config.Server) (*tls.Config, error) {
	tc := &tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}}
	if s.ACME != "" {
		mgr := &autocert.Manager{Prompt: autocert.AcceptTOS, Email: s.ACMEMail, Cache: autocert.DirCache(config.Resolve(path, s.ACMECache)), HostPolicy: autocert.HostWhitelist(s.ACME)}
		tc.GetCertificate = mgr.GetCertificate
		tc.NextProtos = append(tc.NextProtos, acme.ALPNProto)
	} else {
		pair, e := tls.LoadX509KeyPair(config.Resolve(path, s.Certificate), config.Resolve(path, s.PrivateKey))
		if e != nil {
			return nil, e
		}
		tc.Certificates = []tls.Certificate{pair}
	}
	if s.ClientCA != "" {
		ca, e := os.ReadFile(config.Resolve(path, s.ClientCA))
		if e != nil {
			return nil, e
		}
		tc.ClientCAs = x509.NewCertPool()
		if !tc.ClientCAs.AppendCertsFromPEM(ca) {
			return nil, errors.New("invalid client CA")
		}
		tc.ClientAuth = tls.VerifyClientCertIfGiven
	}
	return tc, nil
}
