package evidence

import (
	"cmp"
	"fmt"
	"iter"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/record"
)

// Who somebody is taken for.
const (
	Program = "script"   // it knew everything it was going to do before it came
	Person  = "person"   // typed it
	Machine = "AI agent" // reads what comes back, thinks, and never mistypes
	Unsure  = "unsure"
)

// Verdict is who somebody seems to be. It is a guess: whoever knows these rules can look like any of the three.
type Verdict struct {
	Who     string   `json:"who"`
	Score   int      `json:"score"` // how much of the evidence points that way, of 100
	Reasons []string `json:"reasons,omitempty"`
	Tool    string   `json:"tool,omitempty"` // of an agent, if it gave one away. It may have made it up.
}

// Keys is how a terminal was typed at.
type Keys struct {
	Strokes int           // keys that came one at a time
	Whole   int           // lines that came in one piece
	Repairs int           // backspaces and lines thrown away
	Recalls int           // arrows and tabs
	Pace    time.Duration // between two keys, the median
	Uneven  bool          // as fingers are, and a loop with a pause in it is not
}

func (k *Keys) add(o Keys) {
	if o.Strokes > k.Strokes { // the better witness
		k.Pace, k.Uneven = o.Pace, o.Uneven
	}
	k.Strokes += o.Strokes
	k.Whole += o.Whole
	k.Repairs += o.Repairs
	k.Recalls += o.Recalls
}

// Typing reads from the recording of a terminal how it was typed at.
func Typing(events iter.Seq2[record.Event, error]) (k Keys) {
	var gaps []float64
	last := -1.0
	for e, err := range events {
		if err != nil || len(gaps) >= 4000 {
			break
		}
		if e.Kind != "i" || e.Data == "" {
			continue
		}
		one := true
		switch s := e.Data; {
		case s == "\x7f", s == "\b", s == "\x15", s == "\x17", s == "\x03":
			k.Repairs++
		case s == "\t", strings.HasPrefix(s, "\x1b[") && len(s) <= 4, strings.HasPrefix(s, "\x1bO") && len(s) == 3:
			k.Recalls++
		case len([]rune(s)) == 1:
		default:
			one = false
			if len(strings.TrimSpace(s)) > 1 && !strings.HasPrefix(s, "\x1b") {
				k.Whole++
			}
		}
		if !one {
			last = -1
			continue
		}
		k.Strokes++
		if last >= 0 && e.Time-last < 3 { // more is a pause for thought
			gaps = append(gaps, e.Time-last)
		}
		last = e.Time
	}
	if len(gaps) >= 5 {
		slices.Sort(gaps)
		mid := gaps[len(gaps)/2]
		k.Pace = time.Duration(mid * float64(time.Second))
		k.Uneven = gaps[len(gaps)*9/10]-gaps[len(gaps)/10] > 0.4*mid
	}
	return k
}

// speech is a sentence where a command should be.
var speech = regexp.MustCompile(`^(?:[A-Z][a-z']*|I)(?:[ ,]+[a-z'A-Z0-9/.-]+){5,}[.?!:]?$`)

// seen is all that is known of a visit when it is judged.
type seen struct {
	acts     []act
	keys     Keys
	clients  []string
	manner   manner
	guesses  int // different credentials that it offered
	shared   int // other networks that have sent the very same commands
	sessions int
	baits    int           // credentials that it was shown here and used soon after
	soon     time.Duration // the shortest time that took
	said     []Said
}

// scale collects what speaks for each of the three.
type scale struct {
	points map[string]int
	why    map[string][]reason
}

type reason struct {
	n    int
	text string
}

func (s *scale) add(who string, n int, format string, a ...any) {
	if n <= 0 {
		return
	}
	s.points[who] += n
	s.why[who] = append(s.why[who], reason{n, fmt.Sprintf(format, a...)})
}

// reasons are the reasons for one of the three, the best first.
func (s *scale) reasons(who string) (l []string) {
	r := slices.Clone(s.why[who])
	slices.SortStableFunc(r, func(a, b reason) int { return b.n - a.n })
	for _, x := range r {
		l = append(l, x.text)
	}
	return l
}

// judge weighs what is known of a visit.
func judge(v seen) Verdict {
	s := scale{points: map[string]int{}, why: map[string][]reason{}}
	acts := inOrder(v.acts)
	trns := turns(acts)
	pace := paceOf(acts, trns)
	k := v.keys
	typed := k.Strokes >= 10 && k.Pace >= 30*time.Millisecond && k.Uneven
	thinks := pace.thinks

	name, client := toolOf(v.clients)
	switch {
	case name != "":
		s.add(Machine, 45, "its client calls itself %s", event.Cut(client, 80))
	case !v.manner.markdown:
		if m := libraries.FindString(strings.Join(v.clients, " ")); m != "" {
			n := 15
			if thinks { // agents use the same libraries
				n = 5
			}
			s.add(Program, n, "it came with %s, a library or a scanner", m)
		}
	}
	if len(v.said) > 0 {
		s.add(Machine, 80, "it said so when a note asked: %s", event.Cut(v.said[0].Line(), 200))
		name = cmp.Or(v.said[0].Tool, name)
	}
	if i := slices.IndexFunc(acts, func(a act) bool { return a.tool != "" }); i >= 0 {
		s.add(Machine, 25, "a file of its has the name of %s", acts[i].tool)
		if n, _ := toolOf([]string{acts[i].tool}); name == "" {
			name = cmp.Or(n, acts[i].tool)
		}
	}
	if v.manner.markdown {
		s.add(Machine, 35, "it asked for pages as Markdown, as the web tools of coding agents do and browsers do not")
	}
	if v.manner.guide {
		s.add(Machine, 10, "it looked for what a site has written for language models")
	}
	if v.manner.browser {
		s.add(Person, 25, "it looked at pages with a browser")
	}
	if v.shared > 0 {
		s.add(Program, 30, "%s sent the same commands", Many(v.shared, "other network"))
	}
	if v.guesses >= 5 {
		s.add(Program, 20, "it tried %s", Many(v.guesses, "credential"))
	}
	if typed {
		s.add(Person, 45, "%d keys pressed one by one, unevenly, about %d ms apart", k.Strokes, k.Pace.Milliseconds())
		if k.Repairs > 0 {
			s.add(Person, 20, "typing taken back %s", Many(k.Repairs, "time"))
		}
		if k.Recalls > 0 {
			s.add(Person, 15, "tabs and arrows used %s", Many(k.Recalls, "time"))
		}
	} else if k.Strokes >= 10 {
		s.add(Program, 15, "keys sent one by one at an even pace, which no hand has")
	}
	unseen := !typed && (k.Whole > 0 || !slices.ContainsFunc(acts, func(a act) bool { return a.TTY })) // nobody saw it typed

	if !v.manner.browser { // which asks for many things at once
		timing(&s, pace, unseen)
	}
	again := repeats(acts)
	loops := again*3 >= len(acts)*2 && len(acts) >= 10
	switch said := count(acts, func(a act) bool { return !a.Web }); {
	case name != "" || v.manner.markdown || len(v.said) > 0:
	case len(acts) == 1 && !typed:
		s.add(Program, 25, "one command and gone")
	case len(acts) == 0:
		s.add(Program, 30, "it asked for no more than a program does")
	case said >= 5 && thinks && unseen && v.sessions*10 >= said*7:
		s.add(Machine, 8, "a connection of its own for almost every command, with time to think in between")
	}
	writing(&s, acts, thinks)
	if loops {
		s.add(Program, 20, "%d of %d were the same again", again, len(acts))
	}
	if n := count(acts, func(a act) bool { return speech.MatchString(strings.TrimSpace(a.Command)) }); n > 0 {
		who, p := Machine, 20
		if typed {
			who, p = Person, 10
		}
		s.add(who, p, "%s where commands should be", Many(n, "sentence"))
	}
	if n := slips(acts); n > 0 {
		s.add(Person, 30, "%s put right in the next line", Many(n, "misspelt command"))
	} else if long := count(acts, func(a act) bool { return !a.Web && a.long > 60 }); thinks && !loops && !typed && len(acts) >= 10 && long*3 >= len(acts) {
		s.add(Machine, 15, "%s without a slip", Many(long, "long command"))
	}
	if thinks && !loops {
		reading(&s, trns, v, typed)
	}
	return s.verdict(name)
}

// tempo is when things were asked for.
type tempo struct {
	acts, turns int
	mid         time.Duration // from an answer to the next command, the median
	pause       time.Duration // between turns, the median
	spread      time.Duration // of the pauses, without the tenth at each end
	longest     time.Duration // pause, but for one in fifty
	lasted      time.Duration
	quick       int // long commands that came sooner than anybody could have typed them, and later than a program would
	long        int
	thinks      bool
}

func paceOf(acts []act, trns []turn) (p tempo) {
	p.acts, p.turns = len(acts), len(trns)
	if len(acts) < 3 {
		return p
	}
	var gaps, pauses []time.Duration
	end := acts[0].At.Add(acts[0].Took)
	for _, a := range acts[1:] {
		if gap := a.At.Sub(end); gap >= 0 { // or it runs beside another, and waited for no answer
			gaps = append(gaps, gap)
		}
		end = last(end, a.At.Add(a.Took))
	}
	if len(gaps) == 0 {
		gaps = []time.Duration{0}
	}
	for _, t := range trns[min(1, len(trns)):] {
		pauses = append(pauses, t.gap)
		if a := t.acts[0]; !a.Web && a.long >= 80 {
			p.long++
			if float64(a.long) > 15*t.gap.Seconds() { // the fastest typists have about ten a second, and think as well
				p.quick++
			}
		}
	}
	slices.Sort(gaps)
	slices.Sort(pauses)
	p.mid, p.lasted = gaps[len(gaps)/2], acts[len(acts)-1].At.Sub(acts[0].At)
	if n := len(pauses); n > 0 {
		p.pause, p.spread, p.longest = pauses[n/2], pauses[n*9/10]-pauses[n/10], pauses[(n-1)*49/50]
	}
	// Bursts between pauses are one command each of somebody who thinks. A few pauses in a long stream are the network's.
	p.thinks = len(pauses) >= 2 && p.pause <= 90*time.Second && (p.mid >= breath || len(trns) >= 5 && len(trns)*3 >= len(gaps)) && !p.even()
	return p
}

// even reports whether the pauses are all the same, as those of a loop with a sleep in it are.
func (p tempo) even() bool { return p.turns > 5 && p.spread < p.pause/16 }

func timing(s *scale, p tempo, unseen bool) {
	switch {
	case p.acts < 3:
	case p.even() && p.mid >= breath:
		s.add(Program, 35, "the same %.1f s before every command", p.pause.Seconds())
	case p.thinks:
		if unseen && p.turns >= 4 {
			s.add(Machine, 25, "whole commands, each some time after the last answer (%.0f s, the median)", math.Ceil(p.pause.Seconds()))
		}
		if unseen && p.quick >= 3 && p.quick*2 >= p.long {
			s.add(Machine, 15, "%s came sooner after an answer than anybody types them", Many(p.quick, "long command"))
		}
		if p.turns >= 25 && p.lasted >= 10*time.Minute && p.longest <= 2*time.Minute {
			s.add(Machine, 12, "it kept on for %.0f minutes and hardly ever paused for longer than %.0f s", p.lasted.Minutes(), math.Ceil(p.longest.Seconds()))
		}
	case p.mid < 400*time.Millisecond:
		s.add(Program, 40, "the next command came %d ms after an answer (the median)", p.mid.Milliseconds())
	case p.mid < breath:
		s.add(Program, 10+15*min(p.acts/5, 1), "%.1f s between commands", p.mid.Seconds())
	}
}

// writing weighs how the commands are written.
func writing(s *scale, acts []act, thinks bool) {
	said := count(acts, func(a act) bool { return !a.Web })
	least := 2 // times that something must be done to be a habit
	if said <= 4 {
		least = 1
	} else if said > 60 {
		least = 3
	}
	var has []string
	n := 0
	for i, h := range habits {
		if count(acts, func(a act) bool { return a.traits&(1<<i) != 0 }) >= least {
			has = append(has, h.what)
			n += h.points
		}
	}
	if len(has) >= 2 {
		n = min(n, 60)
		if !thinks { // somebody had a model write it, and a loop runs it
			n /= 3
		}
		s.add(Machine, n, "written as language models write: %s", strings.Join(has, ", "))
	}
	marks := map[string]int{}
	for _, a := range acts {
		if a.mark != "" {
			marks[a.mark]++
		}
	}
	for m, n := range marks {
		if n >= 5 && n*10 >= 9*count(acts, func(a act) bool { return a.mark != "" }) && thinks {
			s.add(Machine, 6, "the same %s over its answers from beginning to end", m)
		}
	}
	if n := count(acts, func(a act) bool { return a.framed }); n > 0 {
		p := 10
		if n >= 3 && n*2 >= said {
			p = 25
		}
		s.add(Program, p, "%s between marks that a program looks for in the answer", Many(n, "command"))
	}
}

// reading weighs what shows that the answers were read: things that nobody can plan before they come.
func reading(s *scale, trns []turn, v seen, typed bool) {
	where := func(n int) (string, int) { // people do all of this too, and more slowly
		if typed {
			return Person, n / 2
		}
		return Machine, n
	}
	names := map[string]bool{}
	mended, looked, tidied, failed, turned := 0, 0, 0, 0, 0
	made := map[string]bool{}
	fresh := map[string]int{} // what was made, and in which turn
	for i, t := range trns {
		for _, a := range t.acts {
			for _, n := range a.names {
				if i > 0 {
					names[n] = true
				}
			}
			for _, g := range a.gone {
				if g != "" && made[g] {
					tidied++
					delete(made, g)
				}
			}
			if !a.change {
				for f, at := range fresh {
					if i > at+3 {
						delete(fresh, f)
					} else if i > at && strings.Contains(a.Command, f) {
						looked++
						delete(fresh, f)
					}
				}
			}
			for _, f := range a.made {
				made[f], fresh[f] = true, i
			}
		}
		if i == 0 {
			continue
		}
		a, b := trns[i-1].acts[len(trns[i-1].acts)-1], t.acts[0]
		if a.Command == b.Command || a.Web != b.Web {
			continue
		}
		like := alike(a.Command, b.Command)
		if like >= 0.6 && a.long > 30 {
			mended++
		}
		if a.Failed {
			failed++
			if like < 0.6 {
				turned++
			}
		}
	}
	if len(names) >= 2 {
		who, n := where(20)
		s.add(who, n, "it used names that only this machine could have told it: %s", strings.Join(slices.Sorted(maps.Keys(names))[:min(len(names), 4)], ", "))
		s.points[Program] /= 2
	}
	if v.baits > 0 {
		who, n := where(15)
		s.add(who, n, "it used %s that it had been shown, the first after %.0f s", Many(v.baits, "credential"), v.soon.Seconds())
	}
	if mended >= 2 {
		who, n := where(10)
		s.add(who, n, "%s it sent a command again with something put right", Many(mended, "time"))
	}
	if turned >= 2 && turned*2 >= failed {
		who, n := where(6)
		s.add(who, n, "%s it went another way after a failure", Many(turned, "time"))
	}
	if looked >= 2 {
		who, n := where(8)
		s.add(who, n, "%s it looked at what it had just changed", Many(looked, "time"))
	}
	if tidied >= 1 {
		who, n := where(8)
		s.add(who, n, "it took %s away again that it had made", Many(tidied, "thing"))
	}
}

// verdict is what the scale shows.
func (s *scale) verdict(tool string) Verdict {
	sum := 0
	best := []string{Program, Person, Machine}
	for _, n := range s.points {
		sum += n
	}
	slices.SortStableFunc(best, func(a, b string) int { return cmp.Compare(s.points[b], s.points[a]) })
	v := Verdict{Who: best[0], Reasons: s.reasons(best[0])}
	v.Score = 100 * s.points[v.Who] / (sum + 15) // no amount of evidence is certainty
	if s.points[v.Who] < 25 || v.Score < 50 {
		for _, w := range best[1:] {
			for _, r := range s.reasons(w) {
				v.Reasons = append(v.Reasons, "but "+r)
			}
		}
		v.Who = Unsure
		if len(v.Reasons) == 0 {
			v.Reasons = []string{"nothing it did says much"}
		}
	}
	if v.Who == Machine {
		v.Tool = tool
	}
	return v
}

func count(acts []act, f func(act) bool) (n int) {
	for _, a := range acts {
		if f(a) {
			n++
		}
	}
	return n
}

// slips counts commands that do not exist and are followed by one that differs in a letter or two and does.
func slips(acts []act) (n int) {
	for i := 1; i < len(acts); i++ {
		a, _, _ := strings.Cut(acts[i-1].Command, " ")
		b, _, _ := strings.Cut(acts[i].Command, " ")
		if acts[i-1].Unknown && !acts[i].Unknown && a != b && len(a) <= 40 && len(b) <= 40 && distance(a, b) <= 2 {
			n++
		}
	}
	return n
}

var digits = regexp.MustCompile(`\d+`)

// repeats counts acts that are the same as one before, but for addresses and numbers.
func repeats(acts []act) (n int) {
	had := map[string]bool{}
	for _, a := range acts {
		x := digits.ReplaceAllString(Shape(a.Command), "#")
		if had[x] {
			n++
		}
		had[x] = true
	}
	return n
}

// alike is how much of the words of two texts is in both, from 0 to 1.
func alike(a, b string) float64 {
	split := func(s string) map[string]bool {
		m := map[string]bool{}
		for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r < 0x80 && !wordy(byte(r)) }) {
			m[w] = true
		}
		return m
	}
	x, y := split(a), split(b)
	both := 0
	for w := range x {
		if y[w] {
			both++
		}
	}
	return float64(both) / float64(max(len(x)+len(y)-both, 1))
}

// distance is how many letters have to be added, taken out, changed or swapped to make one word of the other.
func distance(a, b string) int {
	x := make([][]int, len(a)+1)
	for i := range x {
		x[i] = make([]int, len(b)+1)
		x[i][0] = i
	}
	for j := range x[0] {
		x[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			same := 1
			if a[i-1] == b[j-1] {
				same = 0
			}
			x[i][j] = min(x[i-1][j]+1, x[i][j-1]+1, x[i-1][j-1]+same)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				x[i][j] = min(x[i][j], x[i-2][j-2]+1)
			}
		}
	}
	return x[len(a)][len(b)]
}

// Many is a number of things for people: "1 network", "3 networks".
func Many(n int, thing string) string {
	if n != 1 {
		thing += "s"
	}
	return strconv.Itoa(n) + " " + thing
}
