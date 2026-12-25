package store

import (
	"sync"
	"time"
)

// clock tells whether the time can be believed. A machine without a battery for its clock starts at some date and jumps
// when it has asked the network, and what goes by age would all go at once.
type clock struct {
	mu   sync.Mutex
	need time.Duration
	from time.Time     // since when it has run evenly, by the clock itself
	up   time.Duration // and by how long this process had run then
}

var (
	began = time.Now()
	wall  = clock{need: 10 * time.Minute, from: began.Round(0)}
)

// Steady reports whether the clock has run without a jump for some minutes. Nothing is removed for its age before.
func Steady() bool { return wall.steady(time.Now().Round(0), time.Since(began)) }

func (c *clock) steady(now time.Time, up time.Duration) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if jump := now.Sub(c.from) - (up - c.up); jump.Abs() > time.Minute {
		c.from, c.up = now, up
	}
	return up-c.up >= c.need
}

// today is the day that a file begun now has in its name.
func today() string { return time.Now().UTC().Format(day) }
