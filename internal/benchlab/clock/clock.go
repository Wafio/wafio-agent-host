// Package clock reads CLOCK_MONOTONIC, the one time base that every process of
// a lab run shares, so timestamps written by different tools compare.
package clock

import "golang.org/x/sys/unix"

// Now is CLOCK_MONOTONIC in nanoseconds; 0 if the clock cannot be read.
func Now() int64 {
	var ts unix.Timespec
	if err := unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts); err != nil {
		return 0
	}
	return ts.Nano()
}

// Ms converts a nanosecond span to milliseconds.
func Ms(ns int64) float64 { return float64(ns) / 1e6 }
