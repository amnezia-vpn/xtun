package diagnostics

import (
	"sync"
	"sync/atomic"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Tracker owns the profiling state for one xtun instance.
type Tracker struct {
	mu     sync.Mutex
	opened int
	udp    map[*UDPActivity]uint16

	diagnostics  udpDiagnostics
	started      time.Time
	openID       atomic.Uint64
	timings      chan timingEvent
	timingDrops  atomic.Uint64
	verbose      func(string)
	memoryPrefix string
}

// FlowCounts is the flow snapshot included in a memory-profile row.
type FlowCounts struct {
	Total, Opened, Closed, Live, Recent, DNS, UDP443 int
}

var profileEpoch = time.Now()

// UDPActivity records observations for one UDP flow.
type UDPActivity struct {
	last   atomic.Int64
	detail *udpFlowDetail // Immutable after publication; never reused by another flow.
}

func (u *UDPActivity) touch() {
	u.last.Store(int64(time.Since(profileEpoch)))
}

// TrackUDP registers a flow; diagnostic limits never limit forwarding.
func (p *Tracker) TrackUDP(id stack.TransportEndpointID) *UDPActivity {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.udp == nil {
		p.udp = make(map[*UDPActivity]uint16)
	}

	port := id.LocalPort
	if port != 53 && port != 443 {
		port = 0
	}

	a := new(UDPActivity)
	a.touch()
	p.udp[a] = port
	p.opened++
	p.diagnostics.track(a, uint64(p.opened), id)
	return a
}

// UntrackUDP records the final state of a flow. Repeated calls are harmless.
func (p *Tracker) UntrackUDP(a *UDPActivity) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if _, exists := p.udp[a]; !exists {
		return
	}
	p.diagnostics.untrack(a)
	delete(p.udp, a)
}

// Counts combines UDP statistics with the caller's total active flow count.
func (p *Tracker) Counts(total int) FlowCounts {
	p.mu.Lock()
	defer p.mu.Unlock()

	counts := FlowCounts{
		Total: total, Opened: p.opened,
		Live: len(p.udp), Closed: p.opened - len(p.udp),
	}
	cutoff := int64(time.Since(profileEpoch) - 10*time.Second)
	for a, port := range p.udp {
		if a.last.Load() >= cutoff {
			counts.Recent++
		}
		switch port {
		case 53:
			counts.DNS++
		case 443:
			counts.UDP443++
		}
	}
	return counts
}
