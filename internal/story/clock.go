package story

import (
	"math"
	"strconv"
	"time"
)

// Rate is how often something happens here, given how often it usually does: between a third and three times as often.
func (s *Story) Rate(label string, perSecond float64) float64 {
	return perSecond * math.Pow(3, 2*s.unit("rate/"+label)-1)
}

func (s *Story) unit(label string) float64 { return float64(s.n(label, 1<<30)) / (1 << 30) }

// Counter is a total that has grown since the machine started at about perSecond, and grows on. Its pace changes with
// the time of day and from moment to moment, so it is no constant times the uptime, but it never goes back or stands
// still for longer than its rate explains.
func (s *Story) Counter(label string, perSecond float64, now time.Time) int64 {
	t := now.Sub(s.Since).Seconds() - 240*s.unit("begin/"+label) // the service came up a while after the machine
	if t <= 0 {
		return 0
	}
	x := t
	for i, w := range []struct{ period, share float64 }{{86400, 0.45}, {613, 0.25}, {17, 0.2}} { // together below 1, so it rises
		f := 2 * math.Pi / w.period
		p := 2 * math.Pi * s.unit("phase/"+strconv.Itoa(i)+label)
		x += w.share / f * (math.Sin(f*t+p) - math.Sin(p))
	}
	return int64(s.Rate(label, perSecond) * max(x, 0))
}

// Gauge is a level that wanders between lo and hi.
func (s *Story) Gauge(label string, lo, hi float64, now time.Time) float64 {
	t, v := now.Sub(s.Since).Seconds(), 0.0
	for i, w := range []struct{ period, share float64 }{{86400, 0.4}, {1741, 0.35}, {41, 0.25}} {
		v += w.share * math.Sin(2*math.Pi*(t/w.period+s.unit("wander/"+strconv.Itoa(i)+label)))
	}
	return lo + (hi-lo)*(v+1)/2
}

// Ago is how long it is since something that happens about once in every last did: the age of a cache entry, of the
// latest scrape or of the newest row.
func (s *Story) Ago(label string, every time.Duration, now time.Time) time.Duration {
	at := func(k int64) time.Duration {
		return time.Duration(k)*every + time.Duration(0.8*s.unit("ago/"+label+"/"+strconv.FormatInt(k, 10))*float64(every))
	}
	t := now.Sub(s.Since)
	k := int64(t / max(every, 1))
	last := at(k)
	if last > t {
		last = at(k - 1)
	}
	return t - last
}

// Offset is a length of time between lo and hi: how long after the machine a service started, for one.
func (s *Story) Offset(label string, lo, hi time.Duration) time.Duration {
	return lo + time.Duration(s.unit("offset/"+label)*float64(hi-lo))
}
