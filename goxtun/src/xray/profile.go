package xray

import (
	"github.com/amnezia-vpn/libxtun/goxtun/xray/internal/diagnostics"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

func (i *Instance) startMemoryProfile() {
	p := diagnostics.New(i.callbacks.Verbose)
	if p == nil {
		return
	}
	i.profile = p
	i.workers.Go(func() {
		p.Record(i.done, i.profileCounts)
	})
}

// Keep flow registration and the total count under the same outer lock.
// The lock order is flowMu, then the diagnostics tracker's mutex.
func (i *Instance) trackUDP(id stack.TransportEndpointID) *diagnostics.UDPActivity {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()
	return i.profile.TrackUDP(id)
}

func (i *Instance) untrackUDP(a *diagnostics.UDPActivity) {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()
	i.profile.UntrackUDP(a)
}

func (i *Instance) profileCounts() diagnostics.FlowCounts {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()
	return i.profile.Counts(i.activeFlows)
}
