// This package makes the Go runtime's monotonic clock count the time the
// device spent asleep, for every package in the process. Importing it is
// enough, no need for overlay
//
// time.Since, timers and deadlines run on runtime.nanotime. On Apple systems,
// Linux and Android that clock stops while the device sleeps, so after a wake
// the libraries believe no time has passed: an AmneziaWG session the server
// has already dropped looks fresh, an idle Xray connection looks alive. This package fixes that by:
//
//   - darwin, ios: the runtime is made to read mach_continuous_time instead
//     of mach_absolute_time (bootclock_darwin.go).
//   - linux, android: CLOCK_BOOTTIME instead of CLOCK_MONOTONIC
//     (bootclock_linux.go).
//
// On Windows the runtime clock counts sleep already; there and on other
// systems the package does nothing.
//
// The clock is all the package changes. We are aware about all the things that
// could cause more bugs but prefer to implement it only on demand in order not to
// overengineer it.
package bootclock
