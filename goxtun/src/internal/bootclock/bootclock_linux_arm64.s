#include "textflag.h"

// int shim(clockid_t id, struct timespec *ts). See bootclock_linux.go.
//
// It is C code to its caller, so it keeps to R0-R17. The variable is reached
// through its address: a direct load goes through R27, which the Go assembler
// takes as a temporary and C code must preserve. The kernel's function is
// entered through R16, as branch target identification (BTI) asks.
TEXT ·shim(SB),NOSPLIT|NOFRAME,$0-0
	MOVD	$·installed(SB), R9
	MOVD	(R9), R9		// *kernel
	CBZ	R9, raw			// before init: pass through
	CMPW	$1, R0			// CLOCK_MONOTONIC
	BNE	call
	MOVW	$7, R0			// CLOCK_BOOTTIME
call:
	MOVD	(R9), R16		// the kernel's function
	CBZ	R16, raw
	JMP	(R16)
raw:
	MOVD	$113, R8		// SYS_clock_gettime
	SVC
	RET

DATA	·shimPC(SB)/8, $·shim(SB)
GLOBL	·shimPC(SB), NOPTR, $8
DATA	runtime·vdsoClockgettimeSym(SB)/8, $·shim(SB)
GLOBL	runtime·vdsoClockgettimeSym(SB), NOPTR, $8
