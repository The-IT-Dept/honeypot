package telemetry

import (
	"math"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// Traffic is what the model server is asked for here, and how fast it answers. Each install has its own mix: some
// answer many short questions, others few with long documents in them.
type Traffic struct {
	Rate                 float64 // requests in a second
	Prompt, Output       float64 // tokens of a request
	Cached               float64 // share of a prompt that is still in the cache from another
	Queue, Prefill, Next float64 // seconds before it starts, of reading the prompt, and for each token after the first
	Cache                float64 // tokens that fit the cache
}

// TrafficOf reads it off the seed.
func TrafficOf(m *identity.Machine) Traffic {
	between := func(label string, lo, hi float64) float64 {
		return lo * math.Pow(hi/lo, unit(m, "traffic/"+label))
	}
	t := Traffic{Prompt: between("prompt", 600, 9000), Output: between("output", 120, 900), Cached: between("cached", 0.12, 0.7),
		Queue: between("queue", 0.0004, 0.02), Next: between("next", 0.011, 0.034)}
	t.Prefill = 0.018 + t.Prompt*(1-t.Cached)*between("prefill", 0.00002, 0.00009)
	t.Rate = between("running", 4, 40) / t.Seconds()
	t.Cache = math.Floor(float64(m.GPUMemMiB*len(m.GPUs))*between("cache", 1.1, 2.9)/64) * 64
	return t
}

// Seconds is how long a request takes.
func (t Traffic) Seconds() float64 { return t.Queue + t.Prefill + t.Next*t.Output }

// Running is how many requests are being worked on at a moment.
func (t Traffic) Running(m *identity.Machine, now time.Time) int {
	level := t.Rate * t.Seconds() * (1 + 0.35*wander(m, "traffic/running", now))
	return max(1, int(level+(0.5+0.12*level)*noise(m, "traffic/running", now, 2*time.Second)+0.5))
}

// CacheUse is the share of the cache that they fill: each its own length, so it follows their number only roughly.
func (t Traffic) CacheUse(m *identity.Machine, now time.Time) float64 {
	each := (t.Prompt + t.Output/2) * (1 + 0.3*wander(m, "traffic/length", now) + 0.15*noise(m, "traffic/length", now, 2*time.Second))
	blocks := math.Floor(t.Cache / 64)
	return min(0.97, math.Floor(float64(t.Running(m, now))*each/64)/blocks)
}
