package diagnostics

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// Diagnostic limits are independent of forwarding: omitted flows still work.
const (
	maxUDPDetails           = 256
	maxUDPClosedDetails     = 32
	maxUDPDetailRows        = 16
	maxUDPLogRowBytes       = 4096
	maxUDPLogBatchBytes     = 12 << 10
	maxUDPLogBytes          = 256 << 10
	udpDetailUpdateInterval = 30 * time.Second
)

type udpFlowData struct {
	id                                            uint64
	tuple                                         stack.TransportEndpointID
	started, last, ended                          time.Duration
	upPackets, upBytes                            uint64
	downPackets, downBytes                        uint64
	maxUpBytes, maxDownBytes                      uint64
	dnsQueries, dnsReplies, dnsOther, dnsUnparsed uint64
	firstQuery, lastQuery                         dnsPacketInfo
	lastReplyID, lastRCode                        uint16
	lastTruncated                                 bool

	admit                                    time.Duration
	admitResult                              string
	firstQueryAt, firstReplyAt, firstMatchAt time.Duration
	firstReplyID                             uint16
	timingVersion                            uint8 // First query, first reply, first match and Admit completion.
}

type udpFlowDetail struct {
	mu              sync.Mutex
	slot            int
	closed          bool
	reportedAt      time.Duration
	reportedPackets uint64
	reportedTiming  uint8
	data            udpFlowData
}

type udpDetailSnapshot struct {
	activity *UDPActivity
	slot     int
	closed   bool
	data     udpFlowData
}

type udpDetailBatch struct {
	now               time.Duration
	maxIdle           time.Duration
	live, detailed    int
	closedOverwritten uint64
	rows              []udpDetailSnapshot
}

type udpDiagnostics struct {
	// These fields are protected by Tracker.mu. Packet observers only
	// acquire their own detail.mu; callbacks never run while either is held.
	slots                          [maxUDPDetails]*UDPActivity
	nextSlot, nextReport, detailed int
	closed                         [maxUDPClosedDetails]udpFlowData
	closedStart, closedCount       int
	closedOverwritten              uint64

	// Only the existing memory-profile worker writes logging state.
	prefix                string
	logBytes, omittedRows int
	exhausted             bool
}

func (p *udpDiagnostics) track(a *UDPActivity, flowID uint64, id stack.TransportEndpointID) {
	if p.detailed == len(p.slots) {
		return
	}
	for offset := 0; offset < len(p.slots); offset++ {
		slot := (p.nextSlot + offset) % len(p.slots)
		if p.slots[slot] != nil {
			continue
		}
		now := time.Since(profileEpoch)
		a.detail = &udpFlowDetail{slot: slot, data: udpFlowData{
			id: flowID, tuple: id, started: now, last: now,
		}}
		p.slots[slot] = a
		p.nextSlot = (slot + 1) % len(p.slots)
		p.detailed++
		return
	}
}

func (p *udpDiagnostics) untrack(a *UDPActivity) {
	d := a.detail
	if d == nil {
		return
	}
	d.mu.Lock()
	d.closed = true
	d.data.ended = time.Since(profileEpoch)
	final := d.data
	d.mu.Unlock()

	if p.slots[d.slot] == a {
		p.slots[d.slot] = nil
		p.detailed--
	}
	if p.closedCount == len(p.closed) {
		p.closedStart = (p.closedStart + 1) % len(p.closed)
		p.closedCount--
		p.closedOverwritten++
	}
	index := (p.closedStart + p.closedCount) % len(p.closed)
	p.closed[index] = final
	p.closedCount++
}

// Observe records a successful connection read (uplink) or write (downlink).
// It copies only bounded DNS metadata and never retains the packet buffer.
func (a *UDPActivity) Observe(packet []byte, uplink bool) {
	now := time.Since(profileEpoch)
	a.last.Store(int64(now))
	d := a.detail
	if d == nil {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return
	}
	v := &d.data
	v.last = now
	if uplink {
		v.upPackets++
		v.upBytes += uint64(len(packet))
		v.maxUpBytes = max(v.maxUpBytes, uint64(len(packet)))
	} else {
		v.downPackets++
		v.downBytes += uint64(len(packet))
		v.maxDownBytes = max(v.maxDownBytes, uint64(len(packet)))
	}
	if v.tuple.LocalPort != 53 {
		return
	}
	info, ok := parseDNSPacket(packet)
	if !ok {
		// Includes valid but unsupported DNS forms, not just malformed packets.
		v.dnsUnparsed++
		return
	}
	switch {
	case uplink && !info.Response:
		if v.dnsQueries == 0 {
			v.firstQuery = info
			v.firstQueryAt = now
			v.timingVersion++
		}
		v.lastQuery = info
		v.dnsQueries++
	case !uplink && info.Response:
		if v.dnsReplies == 0 {
			v.firstReplyAt = now
			v.timingVersion++
			v.firstReplyID = info.ID
		}
		q := &v.firstQuery
		if v.dnsQueries > 0 && v.firstMatchAt == 0 && info.ID == q.ID &&
			info.Type == q.Type && info.Class == q.Class &&
			bytes.EqualFold(info.Name.Data[:info.Name.Length], q.Name.Data[:q.Name.Length]) {
			v.firstMatchAt = now
			v.timingVersion++
		}
		v.dnsReplies++
		v.lastReplyID = info.ID
		v.lastRCode = info.RCode
		v.lastTruncated = info.Truncated
	default:
		v.dnsOther++
	}
}

func (i *Tracker) takeUDPDetails() udpDetailBatch {
	i.mu.Lock()
	defer i.mu.Unlock()
	p := &i.diagnostics
	b := udpDetailBatch{
		now: time.Since(profileEpoch), live: len(i.udp),
		detailed: p.detailed, closedOverwritten: p.closedOverwritten,
		rows: make([]udpDetailSnapshot, 0, maxUDPDetailRows),
	}
	for a := range i.udp {
		b.maxIdle = max(b.maxIdle, b.now-time.Duration(a.last.Load()))
	}
	popClosed := func() {
		b.rows = append(b.rows, udpDetailSnapshot{closed: true, data: p.closed[p.closedStart]})
		p.closed[p.closedStart] = udpFlowData{}
		p.closedStart = (p.closedStart + 1) % len(p.closed)
		p.closedCount--
	}
	// Start with a live row, then interleave closed rows. Otherwise a queue
	// of large closed records could consume every byte budget indefinitely.
	scanned, closedTaken := 0, 0
	appendLive := func() bool {
		for scanned < len(p.slots) {
			slot := p.nextReport
			p.nextReport = (slot + 1) % len(p.slots)
			scanned++
			a := p.slots[slot]
			if a == nil {
				continue
			}
			d := a.detail
			d.mu.Lock()
			changed := d.data.upPackets+d.data.downPackets != d.reportedPackets
			eligible := d.reportedAt == 0 || d.data.timingVersion != d.reportedTiming ||
				(changed && b.now-d.reportedAt >= udpDetailUpdateInterval)
			if eligible {
				b.rows = append(b.rows, udpDetailSnapshot{activity: a, slot: slot, data: d.data})
			}
			d.mu.Unlock()
			if eligible {
				return true
			}
		}
		return false
	}
	for len(b.rows) < maxUDPDetailRows {
		if p.closedCount > 0 && closedTaken < 4 && len(b.rows)%4 == 1 {
			popClosed()
			closedTaken++
			continue
		}
		if appendLive() {
			continue
		}
		if p.closedCount == 0 {
			break
		}
		popClosed()
	}

	return b
}

// A byte-limited batch must retry its tail rather than permanently skipping
// the same slots. Requeued closed records share the bounded ring with new ones.
func (i *Tracker) retryUDPDetails(rows []udpDetailSnapshot) {
	i.mu.Lock()
	defer i.mu.Unlock()
	p := &i.diagnostics
	for _, row := range rows {
		if !row.closed {
			p.nextReport = row.slot
			break
		}
	}
	for n := len(rows) - 1; n >= 0; n-- {
		row := rows[n]
		if !row.closed {
			continue
		}
		if p.closedCount == len(p.closed) {
			p.closedOverwritten++
			continue
		}
		p.closedStart = (p.closedStart + len(p.closed) - 1) % len(p.closed)
		p.closed[p.closedStart] = row.data
		p.closedCount++
	}
}

func (s udpDetailSnapshot) reported(now time.Duration) {
	if s.activity == nil {
		return
	}
	d := s.activity.detail
	d.mu.Lock()
	d.reportedAt = now
	d.reportedTiming = s.data.timingVersion
	d.reportedPackets = s.data.upPackets + s.data.downPackets
	d.mu.Unlock()
}

type udpDNSLog struct {
	StartMS      int64   `json:"start_ms"`
	AdmitMS      *int64  `json:"admit_ms,omitempty"`
	AdmitResult  string  `json:"admit_result,omitempty"`
	FirstQueryMS *int64  `json:"first_query_ms,omitempty"`
	FirstQueryID *uint16 `json:"first_query_id,omitempty"`
	FirstReplyMS *int64  `json:"first_reply_ms,omitempty"`
	FirstReplyID *uint16 `json:"first_reply_id,omitempty"`
	FirstMatchMS *int64  `json:"first_match_ms,omitempty"`

	Queries       uint64 `json:"queries"`
	Replies       uint64 `json:"replies"`
	Other         uint64 `json:"other,omitempty"`
	Unparsed      uint64 `json:"unparsed"`
	FirstName     string `json:"first_name,omitempty"`
	FirstType     string `json:"first_type,omitempty"`
	LastName      string `json:"last_name,omitempty"`
	LastType      string `json:"last_type,omitempty"`
	LastQueryID   uint16 `json:"last_query_id"`
	LastReplyID   uint16 `json:"last_reply_id"`
	LastRCode     string `json:"last_rcode,omitempty"`
	LastTruncated bool   `json:"last_truncated,omitempty"`
}

type udpFlowLog struct {
	Event        string     `json:"event"`
	State        string     `json:"state"`
	ID           uint64     `json:"id"`
	Source       string     `json:"src"`
	Destination  string     `json:"dst"`
	AgeMS        int64      `json:"age_ms"`
	IdleMS       int64      `json:"idle_ms"`
	ClosedAgoMS  int64      `json:"closed_ago_ms,omitempty"`
	UpPackets    uint64     `json:"up_packets"`
	DownPackets  uint64     `json:"down_packets"`
	UpBytes      uint64     `json:"up_bytes"`
	DownBytes    uint64     `json:"down_bytes"`
	MaxUpBytes   uint64     `json:"max_up_bytes"`
	MaxDownBytes uint64     `json:"max_down_bytes"`
	DNS          *udpDNSLog `json:"dns,omitempty"`
}

func udpAddress(addr tcpip.Address, port uint16) string {
	ip, _ := netip.AddrFromSlice(addr.AsSlice())
	return netip.AddrPortFrom(ip, port).String()
}

func dnsQuestionType(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 64:
		return "SVCB"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprint(t)
	}
}

func (s udpDetailSnapshot) logRecord(now, sessionStart time.Duration) udpFlowLog {
	d := &s.data
	at := now
	state := "live"
	var closedAgo int64
	if s.closed {
		state = "closed"
		at = d.ended
		closedAgo = max(int64(0), (now - d.ended).Milliseconds())
	}
	r := udpFlowLog{
		Event: "flow", State: state, ID: d.id,
		Source:      udpAddress(d.tuple.RemoteAddress, d.tuple.RemotePort),
		Destination: udpAddress(d.tuple.LocalAddress, d.tuple.LocalPort),
		AgeMS:       max(int64(0), (at - d.started).Milliseconds()),
		IdleMS:      max(int64(0), (at - d.last).Milliseconds()), ClosedAgoMS: closedAgo,
		UpPackets: d.upPackets, DownPackets: d.downPackets,
		UpBytes: d.upBytes, DownBytes: d.downBytes,
		MaxUpBytes: d.maxUpBytes, MaxDownBytes: d.maxDownBytes,
	}
	if d.tuple.LocalPort == 53 {
		r.DNS = &udpDNSLog{
			StartMS: (d.started - sessionStart).Milliseconds(),
			Queries: d.dnsQueries, Replies: d.dnsReplies, Other: d.dnsOther, Unparsed: d.dnsUnparsed,
			LastQueryID: d.lastQuery.ID, LastReplyID: d.lastReplyID, LastTruncated: d.lastTruncated,
		}
		if d.admitResult != "" {
			r.DNS.AdmitMS = new(d.admit.Milliseconds())
			r.DNS.AdmitResult = d.admitResult
		}
		if d.dnsQueries > 0 {
			r.DNS.FirstQueryMS = new((d.firstQueryAt - d.started).Milliseconds())
			r.DNS.FirstQueryID = new(d.firstQuery.ID)
			r.DNS.FirstName = d.firstQuery.Name.String()
			r.DNS.FirstType = dnsQuestionType(d.firstQuery.Type)
			r.DNS.LastName = d.lastQuery.Name.String()
			r.DNS.LastType = dnsQuestionType(d.lastQuery.Type)
		}
		if d.firstMatchAt != 0 {
			r.DNS.FirstMatchMS = new((d.firstMatchAt - d.started).Milliseconds())
		}
		if d.dnsReplies > 0 {
			r.DNS.FirstReplyMS = new((d.firstReplyAt - d.started).Milliseconds())
			r.DNS.FirstReplyID = new(d.firstReplyID)
			r.DNS.LastRCode = fmt.Sprint(d.lastRCode)
		}
	}
	return r
}

// Called only by the existing memory-profile worker, never on a packet path.
func (i *Tracker) logUDP() {
	if i == nil || i.verbose == nil {
		return
	}
	p := &i.diagnostics
	if p.exhausted {
		return
	}
	b := i.takeUDPDetails()
	batchBytes := 0
	emit := func(v any) (written, batchFull bool) {
		data, err := json.Marshal(v)
		if err != nil {
			p.omittedRows++
			return false, false
		}
		n := len(p.prefix) + len(data) + 1
		if n > maxUDPLogRowBytes {
			p.omittedRows++
			return false, false
		}
		if batchBytes+n > maxUDPLogBatchBytes {
			return false, true
		}
		// Reserve space for the one terminal limit notification.
		if p.logBytes+n > maxUDPLogBytes-256 {
			if !p.exhausted {
				line := p.prefix + `{"event":"limit","reason":"session_log_budget","limit_bytes":262144}`
				i.verbose(line)
				p.logBytes += len(line) + 1
				p.exhausted = true
			}
			return false, false
		}
		i.verbose(p.prefix + string(data))
		batchBytes += n
		p.logBytes += n
		return true, false
	}
	emit(struct {
		Event             string `json:"event"`
		Live              int    `json:"live"`
		MaxIdleMS         int64  `json:"max_idle_ms"`
		Detailed          int    `json:"detailed_live"`
		Omitted           int    `json:"omitted_live"`
		ClosedOverwritten uint64 `json:"closed_overwritten_total"`
		RowsOmitted       int    `json:"log_rows_omitted_total"`
		LogBytes          int    `json:"log_bytes"`
		TimingDrops       uint64 `json:"timing_drops_total,omitempty"`
	}{"summary", b.live, b.maxIdle.Milliseconds(), b.detailed, b.live - b.detailed, b.closedOverwritten, p.omittedRows, p.logBytes, i.timingDrops.Load()})
	for range len(i.timings) {
		if p.exhausted {
			return
		}
		if written, _ := emit(<-i.timings); !written {
			i.timingDrops.Add(1)
		}
	}
	for index, row := range b.rows {
		if p.exhausted {
			break
		}
		written, batchFull := emit(row.logRecord(b.now, i.started.Sub(profileEpoch)))
		if batchFull {
			i.retryUDPDetails(b.rows[index:])
			break
		}
		if written {
			row.reported(b.now)
		}
	}
}
