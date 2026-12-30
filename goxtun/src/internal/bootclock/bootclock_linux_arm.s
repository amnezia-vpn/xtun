#include "textflag.h"

// int shim(clockid_t id, struct timespec *ts). See bootclock_linux.go.
//
// It is C code to its caller, so it keeps to R0-R3, R12 and R14. The variable
// is reached through its address: a direct load goes through R11, which the
// Go assembler takes as a temporary and C code must preserve. So must R7, the
// system call number: it is saved.
TEXT ·shim(SB),NOSPLIT|NOFRAME,$0-0
	MOVW	$·installed(SB), R3
	MOVW	(R3), R3		// *kernel
	CMP	$0, R3
	B.EQ	raw			// before init: pass through
	CMP	$1, R0			// CLOCK_MONOTONIC
	B.NE	call
	MOVW	$7, R0			// CLOCK_BOOTTIME
call:
	MOVW	(R3), R12		// the kernel's function
	CMP	$0, R12
	B.EQ	raw
	WORD	$0xe12fff1c		// BX R12: the kernel's function may be Thumb code
raw:
	MOVW.W	R7, -4(R13)
	MOVW	$263, R7		// SYS_clock_gettime
	SWI	$0
	MOVW.P	4(R13), R7
	RET

DATA	·shimPC(SB)/4, $·shim(SB)
GLOBL	·shimPC(SB), NOPTR, $4
DATA	runtime·vdsoClockgettimeSym(SB)/4, $·shim(SB)
GLOBL	runtime·vdsoClockgettimeSym(SB), NOPTR, $4
