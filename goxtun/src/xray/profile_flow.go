package xray

import (
	"sync/atomic"
	"time"
)

type flowTracker struct {
	opened int
	udp    map[*udpActivity]uint16
}

type flowCounts struct {
	Total, Opened, Closed, Live, Recent, DNS, UDP443 int
}

var profileEpoch = time.Now()

type udpActivity struct {
	last atomic.Int64
}

func (u *udpActivity) touch() {
	u.last.Store(int64(time.Since(profileEpoch)))
}

func (i *Instance) trackUDP(port uint16) *udpActivity {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()

	p := i.profile
	if p.udp == nil {
		p.udp = make(map[*udpActivity]uint16)
	}

	if port != 53 && port != 443 {
		port = 0
	}

	a := new(udpActivity)
	a.touch()

	p.udp[a] = port
	p.opened++

	return a
}

func (i *Instance) untrackUDP(a *udpActivity) {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()

	delete(i.profile.udp, a)
}

func (i *Instance) profileCounts() flowCounts {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()

	p := i.profile

	counts := flowCounts{
		Total:  i.activeFlows,
		Opened: p.opened,
		Live:   len(p.udp),
		Closed: p.opened - len(p.udp),
	}

	cutoff := int64(time.Since(profileEpoch) - 10*time.Second) // flow was active in 10s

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
