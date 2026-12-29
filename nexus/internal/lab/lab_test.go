package lab

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"
)

func TestTransport(t *testing.T) {
	l, err := New("alpha", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for _, mode := range []string{"h2", "h3", "auto"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
			defer cancel()
			s, e := l.Dial(ctx, mode)
			if e != nil {
				t.Fatal("dial", e)
			}
			defer s.Close()
			t.Log("transport", s.Kind, "RTT", s.RTT, "features", s.Info.Features)
			if e = l.Verify(ctx, s); e != nil {
				t.Fatal("tcp", e)
			}
			if s.Kind == "h2" && !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
				return
			}
			udp, e := s.UDP(ctx, l.UDP)
			if e != nil {
				t.Fatal("udp dial", e)
			}
			defer udp.Close()
			stop := context.AfterFunc(ctx, func() { udp.Close() })
			defer stop()
			for _, n := range []int{1, 100, 1000} {
				b := bytes.Repeat([]byte{9}, n)
				if _, e = udp.Write(b); e != nil {
					t.Fatal("udp write", e)
				}
				out := make([]byte, 2048)
				n, e := udp.Read(out)
				if e != nil || !bytes.Equal(b, out[:n]) {
					t.Fatal("udp read", n, e)
				}
			}
		})
	}
}
