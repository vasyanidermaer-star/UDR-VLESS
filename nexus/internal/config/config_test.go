package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestValidation(t *testing.T) {
	c := DefaultClient()
	c.Profiles = []Profile{{ID: "first", Name: "first", Host: "domain.invalid", Port: 443}}
	if e := c.Validate(); e != nil || c.Selected != "first" {
		t.Fatal(e)
	}
	c.SOCKS = "0.0.0.0:10808"
	if c.Validate() == nil {
		t.Fatal("public bind allowed")
	}
	c = DefaultClient()
	c.Profiles = []Profile{{ID: "name", Name: "a", Host: "one.example"}, {ID: "name", Name: "b", Host: "two.example"}}
	if c.Validate() == nil {
		t.Fatal("duplicate id")
	}
	f := filepath.Join(t.TempDir(), "client.yaml")
	if e := os.WriteFile(f, []byte("token: badsecret\n"), 0600); e != nil {
		t.Fatal(e)
	}
	if _, e := LoadClient(f); e == nil {
		t.Fatal("unknown field")
	}
}
func TestInternationalHost(t *testing.T) {
	for _, bad := range []string{"0\u2138", "xn--0-6hc", "_srv.example", "bad..example", "host\u200d.example", "xn--a"} {
		if v, err := Host(bad); err == nil {
			t.Errorf("accepted %q as %q", bad, v)
		}
	}
	for _, name := range []string{"пример.рф", "bücher.example.", "XN--E1AFMKFD.XN--P1AI"} {
		addr, err := Host(name)
		if err != nil {
			t.Error(name, err)
			continue
		}
		again, err := Host(addr)
		if err != nil || addr != again {
			t.Error(name, addr, again, err)
		}
	}
}
func FuzzHost(f *testing.F) {
	f.Add("0\u2138")
	for _, v := range []string{"::1", "a.invalid", "[a]", "https://x", "1.1.1.1", "fe80::1%12", "\x00", "\x7f", "пример.рф"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, s string) {
		name, e := Host(s)
		if e == nil {
			again, err := Host(name)
			if err != nil || again != name {
				t.Fatalf("non-canonical %q %q", name, again)
			}
		}
	})
}
