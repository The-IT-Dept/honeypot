package miner

import (
	"slices"
	"strconv"
	"strings"
	"time"
)

// line is something that is printed once.
type line struct {
	at   time.Duration
	text string
}

// beat is something that is printed over and over: the kth time after first and k times every, and up to spread later,
// which must be less than every.
type beat struct {
	first, every, spread time.Duration
	what                 int // for noise
	say                  func(k int, at time.Duration) string
}

func (r *Run) time(b beat, k int) time.Duration {
	t := b.first + time.Duration(k)*b.every
	if b.spread > 0 {
		t += time.Duration(r.noise(b.what, k, int(b.spread/time.Millisecond))) * time.Millisecond
	}
	return t
}

// upTo is how many times b has been by t.
func (r *Run) upTo(b beat, t time.Duration) int {
	if t < b.first {
		return 0
	}
	k := int((t - b.first) / b.every)
	if r.time(b, k) <= t {
		k++
	}
	return k
}

const (
	// MaxText is about how much of what a program printed is kept: the beginning, and the last of it.
	MaxText = 384 << 10
	// longest is how much is thrown away at a time, so that a file does not change under who follows it, unless the
	// program was told to say so much that this would be too long.
	longest = time.Hour
	// maxAhead is how far Next looks.
	maxAhead = 10 * time.Minute
)

// between are the lines after from until to, in order.
func (r *Run) between(from, to time.Duration) []line {
	var l []line
	for _, x := range r.head {
		if x.at > from && x.at <= to {
			l = append(l, x)
		}
	}
	for _, b := range r.beats {
		for k := r.upTo(b, from); ; k++ {
			at := r.time(b, k)
			if at > to {
				break
			}
			if s := b.say(k, at); s != "" {
				l = append(l, line{at, s})
			}
		}
	}
	slices.SortStableFunc(l, func(a, b line) int { return int(a.at - b.at) })
	return l
}

// Text is what the program printed after from until to, times since its start. All of it is after -1.
func (r *Run) Text(from, to time.Duration) string {
	var b strings.Builder
	for _, x := range r.between(from, to) {
		b.WriteString(x.text)
	}
	return b.String()
}

// Kept is all that the program has printed by at, less what is too much to keep, without colours. sig is the signal that
// stopped it then, or 0 while it goes on.
func (r *Run) Kept(at time.Duration, sig int) []byte {
	if r.Says != "" {
		return []byte(plain(r.Says))
	}
	cut := r.cut(at)
	s := r.Text(-1, min(at, r.begun()))
	if at > r.begun() {
		s += r.Text(max(cut, r.begun()), at)
	}
	return []byte(plain(s + r.Last(at, sig)))
}

// begun is when the last of what is printed once has been.
func (r *Run) begun() (t time.Duration) {
	for _, x := range r.head {
		t = max(t, x.at)
	}
	return t
}

// cut is until when what was printed has been thrown away by at.
func (r *Run) cut(at time.Duration) time.Duration {
	if len(r.beats) == 0 {
		return 0
	}
	r.weigh.Do(r.measure)
	return max(0, at.Truncate(r.piece)-r.keep)
}

// measure settles how much of the text is kept, by how long one of each thing is that is said over and over.
func (r *Run) measure() {
	hourly := 1.0
	for _, b := range r.beats {
		k := int(longest / b.every)
		hourly += float64(len(plain(b.say(k, r.time(b, k))))) * float64(longest) / float64(b.every)
	}
	for r.piece = longest; hourly*r.piece.Hours() > MaxText/4 && r.piece > 10*time.Second; {
		r.piece /= 2
	}
	r.keep = max(r.piece, time.Duration(MaxText/hourly/r.piece.Hours())*r.piece)
}

// Next is when the program prints something again after at.
func (r *Run) Next(at time.Duration) time.Duration {
	next := at + maxAhead
	for _, x := range r.head {
		if x.at > at {
			next = min(next, x.at)
		}
	}
	for _, b := range r.beats {
		next = min(next, r.time(b, r.upTo(b, at)))
	}
	return next
}

// Last is what the program says when a signal ends it that it can catch.
func (r *Run) Last(at time.Duration, sig int) string {
	if r.last == nil || sig != sigHUP && sig != sigINT && sig != sigTERM {
		return ""
	}
	s := r.last(at, sig)
	if !r.host.Colour || r.NoColour {
		s = plain(s)
	}
	return s
}

const (
	sigHUP  = 1
	sigINT  = 2
	sigTERM = 15
)

// once adds what is printed one time.
func (r *Run) once(at time.Duration, s string) {
	r.head = append(r.head, line{at, s})
}

// seconds makes a length of time out of its seconds.
func seconds(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

// colours leaves them in what the program prints on a terminal, and takes them out of anything else.
func (r *Run) colours() {
	if r.host.Colour && !r.NoColour {
		return
	}
	for i := range r.head {
		r.head[i].text = plain(r.head[i].text)
	}
	for i := range r.beats {
		say := r.beats[i].say
		r.beats[i].say = func(k int, at time.Duration) string { return plain(say(k, at)) }
	}
}

// plain is s without colours.
func plain(s string) string {
	if !strings.Contains(s, "\x1b[") {
		return s
	}
	var b strings.Builder
	for {
		i := strings.Index(s, "\x1b[")
		if i < 0 {
			break
		}
		b.WriteString(s[:i])
		s = s[i+2:]
		if j := strings.IndexByte(s, 'm'); j >= 0 {
			s = s[j+1:]
		}
	}
	b.WriteString(s)
	return b.String()
}

// scale is the unit that rates are told in.
type scale struct {
	name string
	of   float64
}

var (
	kilo = scale{"kH/s", 1e3}
	mega = scale{"MH/s", 1e6}
	giga = scale{"GH/s", 1e9}
	tera = scale{"TH/s", 1e12}
	sols = scale{"Sol/s", 1}
	grph = scale{"g/s", 1}
)

func itoa(n int) string { return strconv.Itoa(n) }

func fixed(f float64, digits int) string { return strconv.FormatFloat(f, 'f', digits, 64) }

func pick[T any](ok bool, a, b T) T {
	if ok {
		return a
	}
	return b
}

// clock is a time as days, hours, minutes and seconds.
func clock(t time.Duration) (d, h, m, s int) {
	n := int(t / time.Second)
	return n / 86400, n / 3600 % 24, n / 60 % 60, n % 60
}
