package main

import (
	"runtime"
	"runtime/debug"
)

func init() {
	// Match the iOS packet tunnel's runtime limits when profiling on macOS.
	runtime.GOMAXPROCS(2)
	debug.SetMemoryLimit(37.5 * 1024 * 1024)
	debug.SetGCPercent(10)
}
