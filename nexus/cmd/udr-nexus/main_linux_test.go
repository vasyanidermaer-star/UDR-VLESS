package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"net/netip"
	"testing"

	"gvisor.dev/gvisor/pkg/tcpip/header"
	"nexustunnel/internal/identity"
)

func profile(t *testing.T) fileConfig {
	t.Helper()
	var c fileConfig
	if err := json.Unmarshal([]byte(`{"nexus":{"host":"nexus.test","ip":"192.0.2.10","port":8443,"sni":"nexus.test","wan":"lo"},
        "inbounds":[{"protocol":"tun","settings":{"name":"vlmain","mtu":1280}}],
        "local4":"198.18.253.1","local6":["fd75:6472:766c:6573::1"]}`), &c); err != nil {
		t.Fatal(err)
	}
	c.Nexus.Token = identity.Token()
	ca, err := identity.NewCA("test")
	if err != nil {
		t.Fatal(err)
	}
	c.Nexus.CA = string(ca.Cert)
	c.Nexus.Pin, err = identity.Fingerprint(ca.Cert)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestPinnedH3(t *testing.T) {
	c := profile(t)
	b, _ := json.Marshal(c)
	v, err := parse(b, true)
	if err != nil || v.profile.Transport != "h3" || v.creds.TLS.InsecureSkipVerify || v.creds.TLS.RootCAs == nil || v.creds.TLS.ServerName != "nexus.test" {
		t.Fatal("h3 profile")
	}
	for _, change := range []func(*fileConfig){
		func(c *fileConfig) { c.Nexus.Token = "bad" },
		func(c *fileConfig) { c.Nexus.Pin = "" },
		func(c *fileConfig) { c.Nexus.CA = "" },
		func(c *fileConfig) { c.Nexus.WAN = "vlmain" },
		func(c *fileConfig) { c.Nexus.WAN = "" },
		func(c *fileConfig) { c.Nexus.IP = "127.0.0.1" },
		func(c *fileConfig) { c.Nexus.Host = "192.0.2.11" },
		func(c *fileConfig) { c.Local4 = netip.MustParseAddr("10.0.0.1") },
		func(c *fileConfig) { c.Local6 = nil },
		func(c *fileConfig) { c.Inbounds[0].Settings.MTU = 1400 },
		func(c *fileConfig) { c.Inbounds[0].Settings.Name = "br0" },
	} {
		v := profile(t)
		change(&v)
		b, _ := json.Marshal(v)
		if _, e := parse(b, true); e == nil {
			t.Fatal("accepted invalid configuration")
		}
	}
	if _, err := parse(append(b, '{', '}'), true); err == nil {
		t.Fatal("trailing data")
	}
}

func TestTranslation(t *testing.T) {
	for _, v6 := range []bool{false, true} {
		for _, tcp := range []bool{false, true} {
			b := make([]byte, 1280)
			local := netip.MustParseAddr("198.18.253.1")
			proto := byte(17)
			if tcp {
				proto = 6
			}
			offset := 20
			if !v6 {
				ip := header.IPv4(b)
				b[0], b[8], b[9] = 0x45, 64, proto
				ip.SetTotalLength(uint16(len(b)))
				ip.SetSourceAddress(local)
				ip.SetDestinationAddress(netip.MustParseAddr("198.18.0.2"))
				ip.SetChecksum(^ip.CalculateChecksum())
			} else {
				local = netip.MustParseAddr("fd75:6472:766c:6573::1")
				ip := header.IPv6(b)
				offset = 40
				b[0], b[6], b[7] = 0x60, proto, 64
				ip.SetPayloadLength(uint16(len(b) - offset))
				ip.SetSourceAddress(local)
				ip.SetDestinationAddress(netip.MustParseAddr("2001:db8::2"))
			}
			if tcp {
				b[offset+12] = 0x50
				b[offset+16] = 0xa1
			} else {
				binary.BigEndian.PutUint16(b[offset+4:], uint16(len(b)-offset))
				b[offset+6] = 0x12
			}
			old := bytes.Clone(b)
			if translate(bytes.Clone(b), local, false) {
				t.Fatal("wrong destination")
			}
			if !translate(b, local, true) || bytes.Equal(old, b) {
				t.Fatal("translation failed")
			}
			if !v6 && !header.IPv4(b).IsChecksumValid() {
				t.Fatal("IPv4 checksum")
			}
			if translate(bytes.Clone(b), local, true) {
				t.Fatal("unexpected source")
			}
			swap := func(b []byte) {
				if v6 {
					ip := header.IPv6(b)
					s, d := ip.SourceAddress(), ip.DestinationAddress()
					ip.SetSourceAddress(d)
					ip.SetDestinationAddress(s)
				} else {
					ip := header.IPv4(b)
					s, d := ip.SourceAddress(), ip.DestinationAddress()
					ip.SetSourceAddress(d)
					ip.SetDestinationAddress(s)
				}
			}
			swap(b)
			swap(old)
			if !translate(b, local, false) || !bytes.Equal(old, b) {
				t.Fatal("reverse translation")
			}
		}
	}
}

func FuzzTranslate(f *testing.F) {
	f.Add([]byte{0x45})
	f.Add(bytes.Repeat([]byte{0x60}, 48))
	f.Fuzz(func(t *testing.T, b []byte) {
		translate(bytes.Clone(b), peer4, false)
		translate(bytes.Clone(b), peer6, true)
	})
}
