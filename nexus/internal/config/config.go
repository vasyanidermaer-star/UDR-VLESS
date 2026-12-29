package config

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"go.yaml.in/yaml/v3"
	"golang.org/x/net/idna"
)

var validID = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")

func ValidID(s string) bool  { return validID.MatchString(s) }
func ID() string             { var b [12]byte; rand.Read(b[:]); return hex.EncodeToString(b[:]) }
func Digest(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

type Profile struct {
	ID        string `yaml:"id"`
	Name      string `yaml:"name"`
	Host      string `yaml:"host"`
	Port      int    `yaml:"port"`
	TLSName   string `yaml:"tls_name,omitempty"`
	CA        string `yaml:"ca_file,omitempty"`
	Pin       string `yaml:"ca_sha256,omitempty"`
	Auth      string `yaml:"auth"`
	Secret    string `yaml:"secret_ref,omitempty"`
	Cert      string `yaml:"certificate_file,omitempty"`
	Transport string `yaml:"transport"`
	Priority  int    `yaml:"priority"`
}

func (p Profile) Address() string { return net.JoinHostPort(p.Host, strconv.Itoa(p.Port)) }
func (p Profile) ServerName() string {
	if p.TLSName != "" {
		return p.TLSName
	}
	return p.Host
}
func (p Profile) Export() Profile { p.Secret = ""; p.Cert = ""; return p }
func (p *Profile) Validate() error {
	if !ValidID(p.ID) {
		return errors.New("invalid profile id")
	}
	if len([]rune(strings.TrimSpace(p.Name))) == 0 || len([]rune(p.Name)) > 64 || strings.ContainsAny(p.Name, "\r\n\t\x00") {
		return errors.New("invalid profile name")
	}
	var err error
	if p.Host, err = Host(p.Host); err != nil {
		return err
	}
	if p.TLSName != "" {
		if p.TLSName, err = Host(p.TLSName); err != nil {
			return fmt.Errorf("tls_name: %w", err)
		}
	}
	if p.Port == 0 {
		p.Port = 443
	}
	if p.Port < 1 || p.Port > 65535 {
		return errors.New("port must be 1..65535")
	}
	if p.Auth == "" {
		p.Auth = "token"
	}
	if p.Auth != "token" && p.Auth != "mtls" {
		return errors.New("auth must be token or mtls")
	}
	if p.Auth == "mtls" && p.Cert == "" {
		return errors.New("client certificate required")
	}
	if p.Transport == "" {
		p.Transport = "auto"
	}
	if p.Transport != "auto" && p.Transport != "h2" && p.Transport != "h3" {
		return errors.New("transport must be auto, h2 or h3")
	}
	if p.Pin != "" {
		if b, e := hex.DecodeString(p.Pin); e != nil || len(b) != 32 || p.CA == "" {
			return errors.New("ca_sha256 requires ca_file and a 64-digit fingerprint")
		}
	}
	if p.Priority < 0 || p.Priority > 9999 {
		return errors.New("invalid priority")
	}
	return nil
}

func Host(s string) (string, error) {
	// Limit preprocessing as well as the final ASCII representation.
	if len(s) > 1024 {
		return "", errors.New("host name too long")
	}
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if ip, e := netip.ParseAddr(s); e == nil && ip.Zone() == "" {
		return ip.Unmap().String(), nil
	}
	a, e := idna.Lookup.ToASCII(s)
	if e != nil || len(a) == 0 || len(a) > 253 || strings.ContainsAny(a, " \t/#?@:\\%[]\x00\r\n") {
		return "", errors.New("invalid host name or IP address")
	}
	a = strings.ToLower(a)
	for _, label := range strings.Split(a, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", errors.New("invalid DNS label")
		}
		for _, c := range []byte(label) {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return "", errors.New("invalid DNS label")
			}
		}
	}
	// Mapped Unicode and an already encoded A-label can pass through different
	// validation paths. Only store names which can be loaded unchanged.
	if strings.Contains(a, "xn--") {
		reloaded, err := idna.Lookup.ToASCII(a)
		if err != nil || reloaded != a {
			return "", errors.New("invalid internationalized host name")
		}
	}
	return a, nil
}

type Client struct {
	Selected       string    `yaml:"selected,omitempty"`
	Profiles       []Profile `yaml:"profiles"`
	SOCKS          string    `yaml:"socks"`
	HTTP           string    `yaml:"http"`
	TUN            bool      `yaml:"tun"`
	LAN            bool      `yaml:"allow_lan"`
	Kill           bool      `yaml:"kill_switch"`
	Backup         bool      `yaml:"auto_backup"`
	ProbeSeconds   int       `yaml:"probe_seconds"`
	TimeoutSeconds int       `yaml:"timeout_seconds"`
	ControlURL     string    `yaml:"control_url,omitempty"`
	HintShown      bool      `yaml:"tray_hint_shown,omitempty"`
}

func DefaultClient() Client {
	return Client{SOCKS: "127.0.0.1:10808", HTTP: "127.0.0.1:10809", ProbeSeconds: 5, TimeoutSeconds: 8}
}
func (c Client) Timeout() time.Duration { return time.Duration(c.TimeoutSeconds) * time.Second }
func (c Client) Find(id string) (Profile, bool) {
	for _, p := range c.Profiles {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}
func (c Client) Clone() Client { c.Profiles = append([]Profile(nil), c.Profiles...); return c }
func (c *Client) Validate() error {
	for _, s := range []string{c.SOCKS, c.HTTP} {
		ap, e := netip.ParseAddrPort(s)
		if e != nil || !ap.Addr().IsLoopback() || ap.Port() == 0 || ap.Addr().Zone() != "" {
			return errors.New("proxy must listen on a loopback IP and a nonzero port")
		}
	}
	if c.SOCKS == c.HTTP {
		return errors.New("SOCKS and HTTP addresses must differ")
	}
	if c.ProbeSeconds < 2 || c.ProbeSeconds > 600 || c.TimeoutSeconds < 1 || c.TimeoutSeconds > 120 {
		return errors.New("probe_seconds must be 2..600 and timeout_seconds 1..120")
	}
	if len(c.Profiles) > 64 {
		return errors.New("limit: 64 profiles")
	}
	seen := map[string]bool{}
	for i := range c.Profiles {
		p := &c.Profiles[i]
		if err := p.Validate(); err != nil {
			return fmt.Errorf("profile %d: %w", i+1, err)
		}
		if seen[p.ID] {
			return errors.New("duplicate profile id")
		}
		seen[p.ID] = true
		if err := checkRef(p.Secret); err != nil {
			return err
		}
	}
	if c.Selected == "" && len(c.Profiles) > 0 {
		c.Selected = c.Profiles[0].ID
	}
	if c.Selected != "" && !seen[c.Selected] {
		return errors.New("unknown selected profile")
	}
	if c.ControlURL != "" && !HTTPS(c.ControlURL) {
		return errors.New("control_url must be HTTPS without credentials or query")
	}
	return nil
}
func HTTPS(s string) bool {
	u, e := url.Parse(s)
	return e == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == ""
}
func LoadClient(path string) (Client, error) {
	c := DefaultClient()
	err := Load(path, &c)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return c, err
	}
	return c, c.Validate()
}
func DefaultPath() string {
	if s := os.Getenv("NEXUS_CONFIG"); s != "" {
		return s
	}
	dir, e := os.UserConfigDir()
	if e != nil {
		dir = "."
	}
	return filepath.Join(dir, "NexusTunnel", "client.yaml")
}

type User struct {
	ID              string `yaml:"id"`
	TokenHash       string `yaml:"token_sha256,omitempty"`
	CertificateHash string `yaml:"certificate_sha256,omitempty"`
}
type Server struct {
	Node           string `yaml:"node"`
	Listen         string `yaml:"listen"`
	Certificate    string `yaml:"certificate_file,omitempty"`
	PrivateKey     string `yaml:"private_key_file,omitempty"`
	ACME           string `yaml:"acme_domain,omitempty"`
	ACMEMail       string `yaml:"acme_email,omitempty"`
	ACMECache      string `yaml:"acme_cache,omitempty"`
	ClientCA       string `yaml:"client_ca,omitempty"`
	Users          []User `yaml:"users"`
	DNS            string `yaml:"dns,omitempty"`
	DoH            string `yaml:"doh,omitempty"`
	IPv6           bool   `yaml:"ipv6"`
	NoQUIC         bool   `yaml:"disable_http3,omitempty"`
	MaxStreams     int    `yaml:"max_streams"`
	MaxConnections int    `yaml:"max_connections"`
	DialSeconds    int    `yaml:"dial_seconds"`
	IdleSeconds    int    `yaml:"idle_seconds"`
}

func DefaultServer() Server {
	return Server{Node: "nexus", Listen: ":443", MaxStreams: 64, MaxConnections: 256, DialSeconds: 8, IdleSeconds: 180}
}
func (s Server) Dial() time.Duration { return time.Duration(s.DialSeconds) * time.Second }
func (s Server) Idle() time.Duration { return time.Duration(s.IdleSeconds) * time.Second }
func (s Server) Validate() error {
	if !ValidID(s.Node) {
		return errors.New("invalid node")
	}
	h, p, e := net.SplitHostPort(s.Listen)
	port, err := strconv.Atoi(p)
	if e != nil || err != nil || port < 1 || port > 65535 || h != "" && net.ParseIP(h) == nil {
		return errors.New("listen must be IP:port or :port")
	}
	if s.ACME != "" {
		if _, e := Host(s.ACME); e != nil || net.ParseIP(s.ACME) != nil || s.ACMECache == "" || s.Certificate != "" || s.PrivateKey != "" || port != 443 {
			return errors.New("ACME requires a domain, cache, exclusive TCP 443 and no static key pair")
		}
	} else if s.Certificate == "" || s.PrivateKey == "" {
		return errors.New("certificate and key required")
	}
	if s.MaxStreams < 2 || s.MaxStreams > 512 || s.MaxConnections < 1 || s.MaxConnections > 4096 || s.DialSeconds < 1 || s.DialSeconds > 60 || s.IdleSeconds < 10 || s.IdleSeconds > 3600 {
		return errors.New("invalid stream/connection limits or timeouts")
	}
	if s.DoH != "" && !HTTPS(s.DoH) {
		return errors.New("doh must be HTTPS without credentials or query")
	}
	if s.DNS != "" {
		if a, e := netip.ParseAddrPort(s.DNS); e != nil || a.Port() == 0 {
			return errors.New("dns must be IP:port")
		}
	}
	ids := map[string]bool{}
	hashes := map[string]bool{}
	for _, u := range s.Users {
		hash := u.TokenHash
		if u.CertificateHash != "" {
			if hash != "" || s.ClientCA == "" {
				return errors.New("mTLS requires client_ca and no token for this user")
			}
			hash = u.CertificateHash
		}
		if b, e := hex.DecodeString(hash); e != nil || len(b) != 32 || strings.ToLower(hash) != hash || !ValidID(u.ID) || ids[u.ID] || hashes[hash] {
			return errors.New("invalid or duplicate user credential")
		}
		ids[u.ID] = true
		hashes[hash] = true
	}
	return nil
}
func LoadServer(path string) (Server, error) {
	s := DefaultServer()
	if e := Load(path, &s); e != nil {
		return s, e
	}
	return s, s.Validate()
}
func Resolve(path, name string) string {
	if name == "" || filepath.IsAbs(name) {
		return name
	}
	return filepath.Join(filepath.Dir(path), name)
}
func Load(path string, dst any) error {
	data, e := readSnapshot(path)
	if e != nil {
		return e
	}

	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if e := d.Decode(dst); e != nil {
		return errors.New("invalid YAML or unknown field in " + filepath.Base(path))
	}
	if d.Decode(new(any)) != io.EOF {
		return errors.New("expected a single YAML document")
	}
	return nil
}
func Save(path string, v any) error {
	data, e := yaml.Marshal(v)
	if e != nil {
		return e
	}
	return Write(path, data, 0600)
}
func Write(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".nexus-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	if e = f.Chmod(perm); e == nil {
		_, e = f.Write(data)
	}
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e == nil {
		e = ce
	}
	if e != nil {
		return e
	}
	return publish(f.Name(), path)
}

// Read one bounded generation and release the file before parsing YAML. This
// also works on file systems that cannot replace a live destination handle.
func readGeneration(path string) ([]byte, error) {
	f, err := openSnapshot(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 1<<20 {
		return nil, errors.New("configuration exceeds 1 MiB")
	}
	return data, nil
}
