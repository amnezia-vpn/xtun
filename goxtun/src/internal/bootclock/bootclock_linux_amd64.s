#include "textflag.h"

// int shim(clockid_t id, struct timespec *ts). See bootclock_linux.go.
// It is C code to its caller: id is in DI, ts in SI.
TEXT ·shim(SB),NOSPLIT|NOFRAME,$0-0
	MOVQ	·installed(SB), DX	// *kernel
	TESTQ	DX, DX
	JZ	raw			// before init: pass through
	CMPL	DI, $1			// CLOCK_MONOTONIC
	JNE	call
	MOVL	$7, DI			// CLOCK_BOOTTIME
call:
	MOVQ	(DX), AX		// the kernel's function
	TESTQ	AX, AX
	JZ	raw
	JMP	AX
raw:
	MOVL	$228, AX		// SYS_clock_gettime
	SYSCALL
	RET

DATA	·shimPC(SB)/8, $·shim(SB)
GLOBL	·shimPC(SB), NOPTR, $8
DATA	runtime·vdsoClockgettimeSym(SB)/8, $·shim(SB)
GLOBL	runtime·vdsoClockgettimeSym(SB), NOPTR, $8
