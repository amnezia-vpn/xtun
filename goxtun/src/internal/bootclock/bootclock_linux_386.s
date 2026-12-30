#include "textflag.h"

// int shim(clockid_t id, struct timespec *ts), arguments on the stack.
// See bootclock_linux.go.
//
// It is C code to its caller, so BX is saved around a system call. In
// position-independent builds every instruction that names a variable, other
// than a MOVL into a register, is preceded by a call that takes CX; so the
// variable is loaded with MOVL into a register here.
TEXT ·shim(SB),NOSPLIT|NOFRAME,$0-0
	MOVL	·installed(SB), DX	// *kernel
	TESTL	DX, DX
	JZ	raw			// before init: pass through
	CMPL	4(SP), $1		// CLOCK_MONOTONIC
	JNE	call
	MOVL	$7, 4(SP)		// CLOCK_BOOTTIME
call:
	MOVL	(DX), AX		// the kernel's function
	TESTL	AX, AX
	JZ	raw
	JMP	AX
raw:
	MOVL	BX, DX			// the kernel keeps DX
	MOVL	$265, AX		// SYS_clock_gettime
	MOVL	4(SP), BX
	MOVL	8(SP), CX
	INT	$0x80
	MOVL	DX, BX
	RET

DATA	·shimPC(SB)/4, $·shim(SB)
GLOBL	·shimPC(SB), NOPTR, $4
DATA	runtime·vdsoClockgettimeSym(SB)/4, $·shim(SB)
GLOBL	runtime·vdsoClockgettimeSym(SB), NOPTR, $4
