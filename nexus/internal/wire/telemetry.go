package wire

import (
	"context"
	"sync/atomic"
)

// Counters are scoped to one authenticated transport, never to the host.
// They carry no addresses or request content. The count is returned on
// existing health probes and does not cause extra network wakeups.
const FlowHeader = "Nexus-IP-Flows"

type flowKey struct{}

func WithFlows(ctx context.Context) context.Context {
	return context.WithValue(ctx, flowKey{}, new(atomic.Int64))
}

func FlowCount(ctx context.Context) int64 {
	v, _ := ctx.Value(flowKey{}).(*atomic.Int64)
	if v != nil {
		return v.Load()
	}
	return 0
}

func CountFlow(ctx context.Context) func() {
	v, _ := ctx.Value(flowKey{}).(*atomic.Int64)
	if v == nil {
		return func() {}
	}
	v.Add(1)
	return func() { v.Add(-1) }
}
