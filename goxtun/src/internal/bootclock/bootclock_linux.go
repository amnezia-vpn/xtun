//go:build 386 || amd64 || arm || arm64

package bootclock

import (
	"sync/atomic"
	"syscall"
	"unsafe"
)

//go:linkname vdsoClockgettimeSym runtime.vdsoClockgettimeSym
var vdsoClockgettimeSym uintptr

type clockState struct {
	kernel uintptr // the kernel's clock_gettime, or 0 if there is no vDSO
}

var (
	state     clockState
	installed unsafe.Pointer // &state once init is done; shim reads state only through it
	shimPC    uintptr        // address of shim, set in assembly
)

const clockMonotonic, clockBoottime = 1, 7

func init() {
	if _, ok := clockGettime(clockBoottime); !ok {
		return // no CLOCK_BOOTTIME (a system call filter): the runtime keeps its clock
	}

	if k := vdsoClockgettimeSym; k != shimPC {
		state.kernel = k
	}
	atomic.StorePointer(&installed, unsafe.Pointer(&state))
	atomic.StoreUintptr(&vdsoClockgettimeSym, shimPC)
}

// clockGettime reads a kernel clock, in nanoseconds, with a system call.
func clockGettime(id uintptr) (ns int64, ok bool) {
	var ts syscall.Timespec
	_, _, errno := syscall.Syscall(syscall.SYS_CLOCK_GETTIME, id, uintptr(unsafe.Pointer(&ts)), 0)
	return ts.Nano(), errno == 0
}

// Do not ever call it from Go
func shim()
