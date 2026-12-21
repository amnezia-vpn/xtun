//go:build !darwin || !cgo

package diagnostics

// New returns nil when Darwin memory profiling is unavailable.
func New(verbose func(string)) *Tracker { return nil }

// Record is a no-op when Darwin memory profiling is unavailable.
func (t *Tracker) Record(done <-chan struct{}, counts func() FlowCounts) {}
