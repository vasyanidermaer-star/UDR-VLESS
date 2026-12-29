package wire

import (
	"io"
	"sync"
)

var buffers = sync.Pool{New: func() any { return new([32 << 10]byte) }}

// Transfer reuses bounded buffers for connections that cannot be spliced,
// such as HTTP request bodies. Wipe payload before sharing a pooled buffer.
func Transfer(dst io.Writer, src io.Reader) (int64, error) {
	b := buffers.Get().(*[32 << 10]byte)
	defer func() { clear(b[:]); buffers.Put(b) }()
	return io.CopyBuffer(struct{ io.Writer }{dst}, struct{ io.Reader }{src}, b[:])
}
