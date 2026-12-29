package gateway

import (
	"context"
	"errors"
	"net"
	"net/http"
	"sync"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/quic-go/quic-go/quicvarint"
	"nexustunnel/internal/wire"
)

// h3Datagrams keeps the checked connected UDP socket alive while there
// is traffic in either direction. A fixed per-request deadline would also
// terminate active associations (notably calls and games).
func (g *Gateway) h3Datagrams(w http.ResponseWriter, r *http.Request, udp net.Conn) {
	hs, ok := w.(http3.HTTPStreamer)
	if !ok {
		reject(w, 500, "stream")
		return
	}
	w.Header().Set(http3.CapsuleProtocolHeader, "?1")
	w.WriteHeader(200)
	if wire.Flush(w) != nil {
		return
	}
	stream := hs.HTTPStream()
	c := &wire.IdleConn{Conn: udp, Idle: g.Config.Idle()}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		defer udp.Close()
		caps := &wire.Capsules{Parser: http3.NewCapsuleParser(stream), Max: 65507}
		buf := make([]byte, 65507)
		for {
			n, e := caps.ReadPacket(buf)
			if e != nil {
				return
			}
			if _, e = c.Write(buf[:n]); e != nil && !tooBig(e) {
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		defer udp.Close()
		for {
			b, e := stream.ReceiveDatagram(ctx)
			if e != nil {
				return
			}
			id, n, e := quicvarint.Parse(b)
			if e != nil {
				return
			}
			if id != 0 || len(b)-n > 65507 {
				continue
			}
			if _, e = c.Write(b[n:]); e != nil && !tooBig(e) {
				return
			}
		}
	}()
	b := make([]byte, 65536)
	for {
		n, e := c.Read(b[1:])
		if e != nil {
			break
		}
		if e = stream.SendDatagram(b[:n+1]); e != nil {
			var mtu *quic.DatagramTooLargeError
			if errors.As(e, &mtu) {
				continue
			}
			break
		}
	}
	cancel()
	stream.CancelRead(quic.StreamErrorCode(http3.ErrCodeNoError))
	_ = stream.Close()
	wg.Wait()
}
