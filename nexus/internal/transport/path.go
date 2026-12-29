package transport

import (
	"context"
	"net/netip"
	"time"

	"github.com/quic-go/quic-go"

	"nexustunnel/internal/config"
	"nexustunnel/internal/identity"
	"nexustunnel/internal/wire"
)

// PathQuality is a snapshot from quic-go, not a second congestion controller.
// Packet losses may later be reclassified as reordering by QUIC.
type PathQuality struct {
	Sent, Lost                  uint64
	MinRTT, SmoothedRTT, Jitter time.Duration
}

func (s *Session) Quality() PathQuality {
	if s.quicConn == nil {
		return PathQuality{}
	}
	return quality(s.quicConn.ConnectionStats())
}

func quality(q quic.ConnectionStats) PathQuality {
	return PathQuality{Sent: q.PacketsSent, Lost: q.PacketsLost, MinRTT: q.MinRTT, SmoothedRTT: q.SmoothedRTT, Jitter: q.MeanDeviation}
}

func (q PathQuality) unstable() bool {
	if q.Lost >= 2 && q.Lost >= (q.Sent+19)/20 {
		return true
	}
	return q.MinRTT > 0 && q.SmoothedRTT >= 3*q.MinRTT && q.SmoothedRTT > 300*time.Millisecond ||
		q.Jitter >= 150*time.Millisecond && q.Jitter > q.SmoothedRTT/2
}

func (s *Session) preferred(tcp *Session, ip bool) bool {
	if s.Quality().unstable() || s.establishedIn > 2*tcp.establishedIn+150*time.Millisecond {
		return false
	}
	if ip {
		// CONNECT-IP uses unreliable datagrams for inner TCP as well. A large
		// RTT disadvantage or a noisy handshake is costlier than for streams.
		return s.RTT <= tcp.RTT+max(8*time.Millisecond, tcp.RTT/5)
	}
	return s.RTT <= 2*tcp.RTT+10*time.Millisecond
}

func checkedIP(ctx context.Context, s *Session) (wire.Packet, error) {
	p, err := s.IP(ctx)
	if err != nil {
		return nil, err
	}
	if err = wire.CheckPath(ctx, p, s.Info.Node, s.Supports("ip-mtu-echo")); err != nil {
		_ = p.Close()
		return nil, err
	}
	return p, nil
}

// DialIP opens and verifies a fresh path before it can carry application data.
// Testing TCP never closes the old working tunnel, and no user bytes are retried.
func DialIP(ctx context.Context, p config.Profile, c identity.Credentials, o Options) (*Session, wire.Packet, error) {
	o.RequireIP = true
	s, err := Dial(ctx, p, c, o)
	if err != nil {
		return nil, nil, err
	}
	start := time.Now()
	pkt, err := checkedIP(ctx, s)
	fallback := p.Transport == "auto" && s.Kind == "h3" && !SecurityError(err) && ctx.Err() == nil &&
		(err != nil || s.Quality().unstable() || time.Since(start) > max(1800*time.Millisecond, 7*s.RTT))
	if !fallback {
		if err != nil {
			s.Close()
			return nil, nil, err
		}
		return s, pkt, nil
	}
	// A profile may have several DNS addresses. Keep the candidate at the
	// exact authenticated endpoint and never re-resolve through the old VPN.
	h2 := p
	h2.Transport = "h2"
	o.Resolve = func(context.Context, string) ([]netip.Addr, error) { return []netip.Addr{s.Endpoint.Addr()}, nil }
	other, err2 := Dial(ctx, h2, c, o)
	if err2 == nil {
		alt, checkErr := checkedIP(ctx, other)
		if checkErr == nil {
			if pkt != nil {
				_ = pkt.Close()
			}
			s.Close()
			other.Profile.Transport = p.Transport
			return other, alt, nil
		}
		other.Close()
		err2 = checkErr
	}
	if err == nil && ctx.Err() == nil && !SecurityError(err2) {
		return s, pkt, nil
	}
	if pkt != nil {
		_ = pkt.Close()
	}
	s.Close()
	if ctx.Err() != nil {
		return nil, nil, ctx.Err()
	}
	return nil, nil, err2
}

// Observe requires three poor health checks before influencing the next
// automatic selection. It never tears down an active stream by itself.
func (s *Session) Observe(rtt time.Duration) bool {
	if rtt >= max(550*time.Millisecond, 3*s.RTT) || s.Quality().unstable() {
		if s.degraded.Load() < 3 {
			s.degraded.Add(1)
		}
	} else {
		s.degraded.Store(0)
	}
	return s.Degraded()
}
func (s *Session) Degraded() bool { return s.degraded.Load() >= 3 }
