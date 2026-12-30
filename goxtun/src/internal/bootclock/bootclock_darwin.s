#include "textflag.h"

// uint64_t mach_absolute_time(void), as the runtime calls it: C code.
TEXT libc_mach_absolute_time(SB),NOSPLIT|NOFRAME,$0-0
	JMP	xtun_mach_continuous_time(SB)
