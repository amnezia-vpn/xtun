package diagnostics

import (
	"context"
	"errors"
	"syscall"
	"time"
)

type openIDKey struct{}

// WithOpenID tags the physical open, including TCP attempts initiated by it.
func (t *Tracker) WithOpenID(ctx context.Context) context.Context {
	return context.WithValue(ctx, openIDKey{}, t.openID.Add(1))
}

type timingEvent struct {
	Event      string `json:"event"`
	StartMS    int64  `json:"start_ms"`
	DurationMS int64  `json:"duration_ms"`
	Result     string `json:"result"`
	OpenID     uint64 `json:"open_id,omitempty"`
	Resolver   string `json:"resolver,omitempty"`
}

func result(err error) string {
	switch {
	case err == nil:
		return "ok"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	default:
		return "error"
	}
}

// RecordTiming never calls the host or waits for the profiling worker.
func (t *Tracker) RecordTiming(ctx context.Context, event, resolver string, start time.Time, err error) {
	elapsed := time.Since(start)
	id, _ := ctx.Value(openIDKey{}).(uint64)
	select {
	case t.timings <- timingEvent{
		Event: event, StartMS: start.Sub(t.started).Milliseconds(),
		DurationMS: elapsed.Milliseconds(), Result: result(err),
		OpenID: id, Resolver: resolver,
	}:
	default:
		t.timingDrops.Add(1)
	}
}

func (a *UDPActivity) RecordAdmit(elapsed time.Duration, err error) {
	d := a.detail
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.closed {
		d.data.timingVersion++
		d.data.admit = elapsed
		d.data.admitResult = result(err)
	}
}
