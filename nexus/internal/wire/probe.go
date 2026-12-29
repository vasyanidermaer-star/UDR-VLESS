package wire

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"github.com/miekg/dns"
	"net/netip"
	"time"
)

const ProbeName = "probe.nexus.invalid."

func CheckIP(ctx context.Context, p Packet, node string) error {
	return CheckPath(ctx, p, node, false)
}

func probePayload(size int, id uint16) ([]byte, error) {
	req := new(dns.Msg).SetQuestion(ProbeName, dns.TypeTXT)
	// Negotiate a link that can actually carry a full IP packet. A small
	// TXT probe may pass while a QUIC path cannot fit a 1280-byte datagram.
	req.Id = id
	req.SetEdns0(MTU-28, false)
	padding := &dns.EDNS0_PADDING{}
	req.IsEdns0().Option = []dns.EDNS0{padding}
	padding.Padding = make([]byte, size-28-req.Len())
	data, e := req.Pack()
	if e != nil {
		return nil, e
	}
	raw := make([]byte, 28+len(data))
	raw[0] = 0x45
	raw[8] = 64
	raw[9] = 17
	rand.Read(raw[4:6])
	binary.BigEndian.PutUint16(raw[2:4], uint16(len(raw)))
	copy(raw[12:16], netip.MustParseAddr(IPv4).AsSlice())
	copy(raw[16:20], netip.MustParseAddr(DNS).AsSlice())
	var sum uint32
	for i := 0; i < 20; i += 2 {
		sum += uint32(binary.BigEndian.Uint16(raw[i : i+2]))
	}
	for sum > 65535 {
		sum = sum&65535 + sum>>16
	}
	binary.BigEndian.PutUint16(raw[10:12], ^uint16(sum))
	port := uint16(49152) | (req.Id & 16383)
	binary.BigEndian.PutUint16(raw[20:22], port)
	raw[23] = 53
	binary.BigEndian.PutUint16(raw[24:26], uint16(len(data)+8))
	copy(raw[28:], data)
	return raw, nil
}

// CheckPath verifies the remote IP stack, not just its TLS control stream.
// Peers advertising ip-mtu-echo return an equally sized DNS reply. This
// matters on asymmetric paths where a single direction may black-hole MTU.
func CheckPath(ctx context.Context, p Packet, node string, fullReply bool) error {
	id := dns.Id()
	port := uint16(49152) | (id & 16383)
	raw, e := probePayload(MTU, id)
	if e != nil {
		return e
	}
	small, e := probePayload(512, id^0x8000)
	if e != nil {
		return e
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	received := make(chan error, 1)
	go func() {
		b := make([]byte, 65535)
		for {
			n, e := p.ReadPacket(b)
			if e != nil {
				received <- e
				return
			}
			if n < 40 || fullReply && n != MTU || b[0] != 0x45 || b[9] != 17 || binary.BigEndian.Uint16(b[22:24]) != port || binary.BigEndian.Uint16(b[20:22]) != 53 {
				continue
			}
			if int(binary.BigEndian.Uint16(b[2:4])) != n || int(binary.BigEndian.Uint16(b[24:26])) != n-20 ||
				netip.AddrFrom4([4]byte(b[12:16])).String() != DNS || netip.AddrFrom4([4]byte(b[16:20])).String() != IPv4 {
				continue
			}
			var ans dns.Msg
			if ans.Unpack(b[28:n]) != nil || ans.Id != id || !ans.Response || ans.Truncated || ans.Rcode != dns.RcodeSuccess || len(ans.Answer) != 1 {
				continue
			}
			if txt, ok := ans.Answer[0].(*dns.TXT); ok && txt.Hdr.Name == ProbeName && len(txt.Txt) == 1 && txt.Txt[0] == node {
				received <- nil
				return
			}
			received <- errors.New("IP probe returned the wrong node")
			return
		}
	}()
	retry := time.NewTicker(350 * time.Millisecond)
	defer retry.Stop()
	for {
		if icmp, e := p.WritePacket(append([]byte(nil), raw...)); e != nil {
			p.Close()
			return e
		} else if len(icmp) > 0 {
			// Discovery needs actual QUIC transmissions. Small probes have a
			// different transaction ID and cannot satisfy the full-size check.
			if _, err := p.WritePacket(append([]byte(nil), small...)); err != nil {
				_ = p.Close()
				return err
			}
			select {
			case <-ctx.Done():
				_ = p.Close()
				return errors.New("the path cannot carry 1280-byte IP datagrams")
			case <-retry.C:
				continue
			}
		}
		select {
		case e := <-received:
			return e
		case <-ctx.Done():
			p.Close()
			return ctx.Err()
		case <-retry.C:
		}
	}
}
