package evidence

import (
	"cmp"
	"fmt"
	"iter"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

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
}

// act is one command of a visit.
type act struct {
	At      time.Time
	Took    time.Duration
	Command string
	Session string
	TTY     bool
	Failed  bool
	Unknown bool // there is no such program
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

// The habits of a language model at a shell. Each is common enough in scripts that people write; several of them, with
// pauses in between, are not.
var habits = []struct {
	what string
	re   *regexp.Regexp
}{
	{"headings between the parts of an answer", regexp.MustCompile(`\becho\s+(?:-e\s+)?["']?\s*(?:-{3,}|={2,}|#{2,}|\*{3,})`)},
	{"answers cut to a few lines", regexp.MustCompile(`\|\s*(?:head|tail)\s+(?:-n\s*|-)\d+`)},
	{"errors put away", regexp.MustCompile(`2>\s*/dev/null|2>&1`)},
	{"a word for the case that nothing comes", regexp.MustCompile(`\|\|\s*echo\s+["'][^"']{3,}`)},
	{"remarks in the commands", regexp.MustCompile(`(?m)^\s*#\s+[A-Za-z]{2,}\s+[a-z]+`)},
	{"files written with a here document", regexp.MustCompile(`<<-?\s*['"]?[A-Z_]{2,}`)},
	{"the exit status asked for", regexp.MustCompile(`;\s*echo\s+[^;|]*\$\?`)},
	{"a time limit on commands", regexp.MustCompile(`\btimeout\s+(?:-\S+\s+)?\d+s?\s+\S`)},
	{"programs written on the command line", regexp.MustCompile(`\b(?:python3?|node|perl)\s+-[ce]\s+["'][^"']*[\n;]`)},
}

// speech is a sentence where a command should be.
var speech = regexp.MustCompile(`^(?:[A-Z][a-z']*|I)(?:[ ,]+[a-z'A-Z0-9/.-]+){5,}[.?!:]?$`)

// made are names that programs and libraries for agents, and libraries for scripts, give of themselves.
var (
	agents    = regexp.MustCompile(`(?i)\b(?:claude|anthropic|openai|chatgpt|gpt-?[45]|codex|langchain|langgraph|autogen|crewai|llama-?index|cursor|mcp-client|mcp-remote|modelcontextprotocol|pentestgpt|hexstrike|cai-framework)`)
	libraries = regexp.MustCompile(`(?i)libssh|paramiko|asyncssh|SSH-2\.0-Go|ssh2js|jsch|russh|sshlib|phpseclib|python-requests|go-http-client|aiohttp|zgrab|masscan|nmap`)
)

// judge weighs what is known of a visit. shared is how many other networks have sent the very same commands.
func judge(acts []act, k Keys, clients []string, logins, shared int) Verdict {
	points := map[string]int{}
	why := map[string][]string{}
	point := func(who string, n int, format string, a ...any) {
		points[who] += n
		why[who] = append(why[who], fmt.Sprintf(format, a...))
	}
	client := strings.Join(clients, " ")
	if m := agents.FindString(client); m != "" {
		point(Machine, 40, "its client calls itself %s", strings.ToLower(m))
	} else if m := libraries.FindString(client); m != "" {
		point(Program, 15, "it came with %s, a library or a scanner", m)
	}
	if shared > 0 {
		point(Program, 30, "%s sent the same commands", Many(shared, "other network"))
	}
	if logins >= 5 {
		point(Program, 20, "it tried %s", Many(logins, "credential"))
	}

	typed := k.Strokes >= 10 && k.Pace >= 30*time.Millisecond && k.Uneven
	if typed {
		point(Person, 45, "%d keys pressed one by one, unevenly, about %d ms apart", k.Strokes, k.Pace.Milliseconds())
		if k.Repairs > 0 {
			point(Person, 20, "typing taken back %s", Many(k.Repairs, "time"))
		}
		if k.Recalls > 0 {
			point(Person, 15, "tabs and arrows used %s", Many(k.Recalls, "time"))
		}
	} else if k.Strokes >= 10 {
		point(Program, 15, "keys sent one by one at an even pace, which no hand has")
	}

	var gaps []time.Duration // from the end of an answer to the next command
	tty, long := 0, 0
	for i, a := range acts {
		if a.TTY {
			tty++
		}
		if len(a.Command) > 60 {
			long++
		}
		if i > 0 {
			gaps = append(gaps, max(a.At.Sub(acts[i-1].At.Add(acts[i-1].Took)), 0))
		}
	}
	thinks := false
	if len(gaps) >= 2 {
		slices.Sort(gaps)
		mid := gaps[len(gaps)/2]
		slow := gaps[len(gaps)*9/10]
		switch {
		case mid < 400*time.Millisecond:
			point(Program, 40, "the next command came %d ms after an answer (the median)", mid.Milliseconds())
		case mid < 1200*time.Millisecond:
			point(Program, 10, "%.1f s between commands", mid.Seconds())
		case slow-gaps[len(gaps)/10] < mid/20 && len(gaps) >= 5:
			point(Program, 30, "the same %.1f s before every command", mid.Seconds())
		case mid <= 90*time.Second:
			thinks = true
			if !typed && len(gaps) >= 3 && (tty == 0 || k.Whole > 0) { // or nobody saw how they were typed
				point(Machine, 25, "whole commands, each some time after the last answer (%.0f s, the median)", math.Ceil(mid.Seconds()))
			}
		}
	}
	if len(acts) == 1 && !typed {
		point(Program, 25, "one command and gone")
	} else if len(acts) == 0 {
		point(Program, 30, "it asked for no more than a program does")
	}

	var has []string
	for _, h := range habits {
		n := 0
		for _, a := range acts {
			if h.re.MatchString(a.Command) {
				n++
			}
		}
		if n >= 2 || n == 1 && len(acts) <= 4 {
			has = append(has, h.what)
		}
	}
	if len(has) >= 2 {
		n := min(12*len(has), 60)
		if !thinks { // somebody had a model write it, and a loop runs it
			n /= 3
		}
		point(Machine, n, "written as a language model writes: %s", strings.Join(has, ", "))
	}
	if n := count(acts, func(a act) bool { return speech.MatchString(strings.TrimSpace(a.Command)) }); n > 0 {
		who, p := Machine, 20
		if typed {
			who, p = Person, 10
		}
		point(who, p, "%d sentences where commands should be", n)
	}
	if n := slips(acts); n > 0 {
		point(Person, 30, "%d misspelt commands put right in the next line", n)
	} else if thinks && !typed && len(acts) >= 10 && long*3 >= len(acts) {
		point(Machine, 15, "%d long commands without a slip", long)
	}
	if n := retries(acts); n > 0 && thinks && !typed {
		point(Machine, 10, "%d times another way after a failure", n)
	}

	sum := 0
	best := []string{Program, Person, Machine}
	for _, n := range points {
		sum += n
	}
	slices.SortStableFunc(best, func(a, b string) int { return cmp.Compare(points[b], points[a]) })
	v := Verdict{Who: best[0], Reasons: why[best[0]]}
	v.Score = 100 * points[v.Who] / (sum + 15) // no amount of evidence is certainty
	if points[v.Who] < 25 || v.Score < 50 {
		for _, w := range best[1:] {
			for _, r := range why[w] {
				v.Reasons = append(v.Reasons, "but "+r)
			}
		}
		v.Who = Unsure
		if len(v.Reasons) == 0 {
			v.Reasons = []string{"nothing it did says much"}
		}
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

// retries counts failures that are followed by another attempt with the same program.
func retries(acts []act) (n int) {
	for i := 1; i < len(acts); i++ {
		a, _, _ := strings.Cut(acts[i-1].Command, " ")
		b, _, _ := strings.Cut(acts[i].Command, " ")
		if acts[i-1].Failed && a == b && acts[i-1].Command != acts[i].Command {
			n++
		}
	}
	return n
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
