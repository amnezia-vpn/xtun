package main

import (
	"runtime"
	"runtime/debug"
)

func init() {
	// Xray and AmneziaWG share this Go runtime in the iOS packet tunnel.
	runtime.GOMAXPROCS(2)
	debug.SetMemoryLimit(37.5 * 1024 * 1024)
	debug.SetGCPercent(10)
}
