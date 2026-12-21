//go:build darwin && cgo

package diagnostics

/*
#include <mach/mach.h>

static uint64_t footprint(uint64_t *peak) {
    task_vm_info_data_t info = {0};
    mach_msg_type_number_t n = TASK_VM_INFO_COUNT;

    if (task_info(mach_task_self(), TASK_VM_INFO,
        (task_info_t)&info, &n) != KERN_SUCCESS ||
        n < TASK_VM_INFO_REV1_COUNT) {
        return 0;
    }

    if (n >= TASK_VM_INFO_REV3_COUNT) {
        *peak = info.ledger_phys_footprint_peak;
    }

    return info.phys_footprint;
}
*/
import "C"
import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"runtime"
	"runtime/metrics"
	"runtime/pprof"
	"time"
)

func memoryFootprint() (current, peak uint64) {
	var max C.uint64_t
	current = uint64(C.footprint(&max))
	return current, uint64(max)
}

type profileLog struct {
	tracker *Tracker
	done    <-chan struct{}
	prefix  string
	seq     int
}

func (w *profileLog) Write(b []byte) (int, error) {
	written := 0

	for len(b) > 0 {
		select {
		case <-w.done:
			return written, io.ErrClosedPipe
		default:
		}

		if w.seq >= maxChunks {
			return written, io.ErrShortWrite
		}

		n := min(len(b), chunkBytes)

		w.tracker.verbose(fmt.Sprintf(
			"%s%d %s",
			w.prefix,
			w.seq,
			base64.StdEncoding.EncodeToString(b[:n]),
		))

		w.seq++
		b = b[n:]
		written += n
	}

	return written, nil
}

type memoryProfile struct {
	prefix  string
	started time.Time
	samples []metrics.Sample
}

func (p *memoryProfile) writeProfile(
	t *Tracker, done <-chan struct{}, name, kind string,
) error {
	out := &profileLog{
		tracker: t,
		done:    done,
		prefix:  p.prefix + "data " + name + " ",
	}

	hash := sha256.New()

	w := bufio.NewWriterSize(
		io.MultiWriter(out, hash),
		chunkBytes,
	)

	if err := pprof.Lookup(kind).WriteTo(w, 0); err != nil {
		return err
	}

	if err := w.Flush(); err != nil {
		return err
	}

	t.verbose(fmt.Sprintf(
		"%send %s %d %x",
		p.prefix, name, out.seq, hash.Sum(nil),
	))

	return nil
}

func newMemoryProfile(t *Tracker) *memoryProfile {
	return &memoryProfile{
		prefix:  t.memoryPrefix,
		started: t.started,
		samples: []metrics.Sample{
			{Name: "/memory/classes/heap/objects:bytes"},
			{Name: "/memory/classes/heap/stacks:bytes"},
			{Name: "/memory/classes/total:bytes"},
			{Name: "/memory/classes/heap/released:bytes"},
			{Name: "/gc/cycles/total:gc-cycles"},
		},
	}
}

func (p *memoryProfile) row(t *Tracker, counts func() FlowCounts, event string) uint64 {
	current, peak := memoryFootprint()

	metrics.Read(p.samples)

	c := counts()

	t.verbose(fmt.Sprintf(
		"%sstats %d,%s,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d,%d",
		p.prefix,
		time.Since(p.started).Milliseconds(),
		event,
		current,
		peak,
		p.samples[0].Value.Uint64(),
		p.samples[1].Value.Uint64(),
		p.samples[2].Value.Uint64(),
		p.samples[3].Value.Uint64(),
		p.samples[4].Value.Uint64(),
		runtime.NumGoroutine(),
		c.Total,
		c.Opened,
		c.Closed,
		c.Live,
		c.Recent,
		c.DNS,
		c.UDP443,
	))

	return current
}

const (
	chunkBytes    = 720
	maxChunks     = 320
	triggerBytes  = 26 << 20
	skipBytes     = 48 << 20
	recoveryDelay = 12 * time.Minute
)

func (p *memoryProfile) capture(t *Tracker, done <-chan struct{}, counts func() FlowCounts, phase string) {
	for _, kind := range []string{"heap", "goroutine"} {
		select {
		case <-done:
			return
		default:
		}

		name := phase + "." + kind

		current := p.row(t, counts, name+".before")

		if current == 0 || current >= skipBytes {
			p.row(t, counts, name+".skipped")
			return
		}

		if err := p.writeProfile(t, done, name, kind); err != nil {
			p.row(t, counts, name+".error")
			return
		}

		p.row(t, counts, name+".after")
	}
}

func (p *memoryProfile) record(t *Tracker, done <-chan struct{}, counts func() FlowCounts) {
	t.verbose(p.prefix +
		"header elapsed_ms,event,footprint_bytes,process_peak_bytes," +
		"heap_objects_bytes,stack_bytes,go_total_bytes,heap_released_bytes," +
		"gc_cycles,goroutines,flows_total,udp_opened,udp_closed," +
		"udp_live,udp_recent_10s,udp_53,udp_443")

	tick := time.NewTicker(time.Second)
	defer tick.Stop()

	p.capture(t, done, counts, "idle")

	next := time.Now().Add(5 * time.Second)
	var loaded time.Time
	deferred := false
	recovered := false

	for {
		select {
		case <-done:
			p.row(t, counts, "stopping")
			t.logUDP()
			return

		case now := <-tick.C:
			current, _ := memoryFootprint()

			if !now.Before(next) {
				p.row(t, counts, "sample")
				t.logUDP()
				next = now.Add(5 * time.Second)
			}

			switch {
			case loaded.IsZero() && current >= skipBytes:
				if !deferred {
					p.row(t, counts, "load.deferred")
					deferred = true
				}
			case loaded.IsZero() && current >= triggerBytes:
				p.capture(t, done, counts, "load")
				loaded = time.Now()

			case !loaded.IsZero() && !recovered &&
				now.Sub(loaded) >= recoveryDelay:

				p.capture(t, done, counts, "recovered")
				recovered = true
			}
		}
	}
}

// New enables profiling on Darwin with cgo when verbose is non-nil.
func New(verbose func(string)) *Tracker {
	if verbose == nil {
		return nil
	}

	var id [8]byte
	rand.Read(id[:])

	t := &Tracker{
		started:      time.Now(),
		timings:      make(chan timingEvent, 32),
		verbose:      verbose,
		memoryPrefix: fmt.Sprintf("XTQA1 %x ", id),
	}
	t.diagnostics.prefix = fmt.Sprintf("XTUDP1 %x ", id)
	return t
}

// Record runs synchronously until done closes; call it from a single worker.
func (t *Tracker) Record(done <-chan struct{}, counts func() FlowCounts) {
	p := newMemoryProfile(t)
	p.record(t, done, counts)
}
