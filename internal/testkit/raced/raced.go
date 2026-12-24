// Package raced gives tests that measure time room for the race detector, which makes everything about ten times slower,
// and more on the small machines that run it for a pull request.
package raced

import "time"

// Limit is d, or much more than that with the race detector on.
func Limit(d time.Duration) time.Duration {
	if On {
		return 12 * d
	}
	return d
}
