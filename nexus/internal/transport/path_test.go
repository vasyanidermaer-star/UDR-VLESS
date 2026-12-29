package transport

import (
	"github.com/quic-go/quic-go"
	"testing"
	"time"
)

func TestAutoPathPolicy(t *testing.T) {
	ms := time.Millisecond
	h2 := &Session{RTT: 100 * ms, establishedIn: 420 * ms}
	h3 := &Session{RTT: 105 * ms, establishedIn: 320 * ms}
	if !h3.preferred(h2, true) || !h3.preferred(h2, false) {
		t.Fatal("healthy h3 not preferred")
	}
	h3.RTT = 160 * ms
	if h3.preferred(h2, true) || !h3.preferred(h2, false) {
		t.Fatal("stream and datagram paths must be evaluated separately")
	}
	h3.RTT = 80 * ms
	h3.establishedIn = 3 * time.Second
	if h3.preferred(h2, true) {
		t.Fatal("ignored slow handshake")
	}
	for _, q := range []quic.ConnectionStats{
		{PacketsLost: 2, PacketsSent: 10},
		{MinRTT: 80 * ms, SmoothedRTT: 580 * ms},
		{SmoothedRTT: 200 * ms, MeanDeviation: 155 * ms},
	} {
		if !quality(q).unstable() {
			t.Fatalf("ignored degradation %+v", q)
		}
	}
	if quality(quic.ConnectionStats{PacketsSent: 1800, PacketsLost: 3, MinRTT: 60 * ms, SmoothedRTT: 72 * ms}).unstable() {
		t.Fatal("penalized healthy path")
	}
}

func TestObserveStability(t *testing.T) {
	s := &Session{RTT: 90 * time.Millisecond}
	if s.Observe(time.Second) || s.Observe(800*time.Millisecond) || !s.Observe(600*time.Millisecond) {
		t.Fatal("wrong persistence threshold")
	}
	if s.Observe(110*time.Millisecond) || s.Degraded() {
		t.Fatal("healthy path stayed penalized")
	}
}
