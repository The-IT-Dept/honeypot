package evidence

import (
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// act is one thing that a visitor asked for: a command, a statement, a cell of a notebook, or a request. Of its text
// only the beginning is kept, and what the whole of it shows: there are two hundred of these to a visit.
type act struct {
	At      time.Time
	Took    time.Duration
	Command string
	Session string
	Web     bool // a request
	Cell    bool // code whose commands are events of their own
	TTY     bool
	Failed  bool
	Unknown bool // there is no such program

	long   int      // bytes of the whole
	traits uint32   // which of habits it has
	parts  int      // how many commands are in the line
	mark   string   // what it puts over the parts of an answer
	framed bool     // between two marks that a program looks for
	change bool     // it changes something, or tries to
	made   []string // files and objects that it makes
	gone   []string // and takes away
	tool   string   // whose name is on a file of its
	names  []string // of this machine and its neighbours: nobody knows them who has not read them here
}

const (
	maxText = 240     // bytes of an act that are kept
	maxScan = 4 << 10 // and of it that are looked at
)

// habit is something that language models do at a shell or a database, and what it is worth as evidence. Each is common
// enough in scripts that people write. Several of them, with pauses to think in between, are not.
type habit struct {
	what   string
	points int
	re     *regexp.Regexp
}

var habits = []habit{
	{"headings between the parts of an answer", 12, regexp.MustCompile(`\b(?:echo|printf)\s+(?:-e\s+)?["']?\s*(?:\\n)?(?:-{3,}|={2,}|#{2,}|\*{3,}|>{3,})`)},
	{"answers cut to a few lines or bytes", 10, regexp.MustCompile(`\|\s*(?:head|tail)\s+(?:-[nc]\s*|-)\d+|\|\s*cut\s+-c\s*1?-\d+|--tail[= ]\d+|(?i:\blimit\s+\d{1,3}\b)|\)\[:\d{2,5}\]`)},
	{"errors put away or joined to the answer", 4, regexp.MustCompile(`2>\s*/dev/null|2>&1`)},
	{"a word for the case that nothing comes", 10, regexp.MustCompile(`\|\|\s*echo\s+["']?[A-Za-z(\[][^;|&\n]{1,}`)},
	{"remarks in the commands", 10, regexp.MustCompile(`(?m)^\s*(?:#|--)\s+[A-Za-z]{2,}\s+[a-z]+`)},
	{"files written with a here document", 5, regexp.MustCompile(`<<-?\s*['"]?[A-Za-z_]{2,}`)},
	{"the exit status asked for", 8, regexp.MustCompile(`[;&]\s*echo\s+[^;|\n]*\$\?`)},
	{"a time limit on commands", 6, regexp.MustCompile(`\btimeout\s+(?:-\S+\s+)*\d+s?\s+\S|\bcurl\b[^;|\n]*\s(?:-[a-zA-Z]*m|--max-time|--connect-timeout)[ =]?\d+|ConnectTimeout=\d`)},
	{"only the status of a page asked for", 6, regexp.MustCompile(`%\{http_code\}`)},
	{"programs written on the command line", 6, regexp.MustCompile(`\b(?:python3?|node|perl)\s+-[ce]\s+["'][^"']*[\n;]|\b(?:python3?|node)\s+-\s*<<`)},
	{"JSON read by a small program", 8, regexp.MustCompile(`\|\s*(?:python3?\s+-(?:c|m\s+json)|jq\b)`)},
	{"a loop that says what each answer belongs to", 8, regexp.MustCompile(`\bfor\s+\w+\s+in\b[^\n]{1,400}?\bdo\s+(?:echo|printf)\b`)},
	{"many questions in one line", 8, nil},
}

// many is how many commands in one line are many, and manyTrait the habit that this is.
const many = 4

var manyTrait = len(habits) - 1

var (
	// scratch are files that the tools of agents work with, named after the tool.
	scratch = regexp.MustCompile(`/tmp/\.?(claude|codex|opencode|cursor|gemini|aider|goose|hexstrike|pentestgpt|strix)[-_./]|\b(claude|codex|opencode|aider|goose|pentestgpt|hexstrike)[-_](?:task|session|run|tmp|work|probe|out)\w*`)
	heading = regexp.MustCompile(`\b(?:echo|printf)\s+(?:-e\s+)?["']?\s*(?:\\n)?(-{3,}|={2,}|#{2,}|\*{3,}|>{3,})`)
	framing = regexp.MustCompile(`^\s*echo\s+["']?[\w:=-]*(?:_{2}|[0-9a-f]{8,}|\d{4,})[\w:=-]*["']?\s*[;&\n][\s\S]*echo\s+["']?[\w:=-]*(?:_{2}|[0-9a-f]{8,}|\d{4,})[\w:=$?{}"-]*\s*$`)
	alters  = regexp.MustCompile(`(?i)\b(?:mkdir|touch|useradd|adduser|usermod|chpasswd|chmod|chown|ssh-keygen|tee|install|ln -s|cp|mv|rm|kill|pkill)\s|\bsed\s+-i|\bcrontab\s+-?[^l]|\bsystemctl\s+(?:enable|start|stop|disable|restart|daemon-reload)|\bkubectl\b.*\b(?:apply|create|run|delete|patch|edit)\b|\bdocker\s+(?:run|rm|exec|build)\b|>>?\s*["']?[~/.$]|^\s*(?:insert|update|create|alter|drop|delete|grant|set|config\s+set)\s`)
	silent  = regexp.MustCompile(`[12&]?>\s*(?:/dev/null|&\d)`) // where output goes to nowhere, which changes nothing
	makes   = regexp.MustCompile(`>>?\s*["']?([~/][\w./~-]{3,100})|\b(?:mkdir|touch|tee)\s+(?:-\w+\s+)*["']?([\w./~-]{4,100})|\s-[oO]\s*["']?([~/][\w./~-]{3,100})|\bkubectl\b[^\n;|]*\brun\s+([\w-]{3,63})|"name"\s*:\s*"([\w-]{3,63})"|^\s*(?i:create\s+(?:table|database|user|role|function)\s+(?:if\s+not\s+exists\s+)?)["` + "`" + `]?(\w{3,63})`)
	unmakes = regexp.MustCompile(`\brm\s+(?:-\w+\s+)*([^;|&\n]{3,300})|\bkubectl\b[^\n;|]*\bdelete\s+\w+[ /]([^;|&\n]{3,200})|\b(?i:drop\s+(?:table|database|user|role|function)\s+(?:if\s+exists\s+)?)["` + "`" + `]?(\w{3,63})|\buserdel\s+(?:-\w+\s+)*(\w{3,32})`)
)

// newAct looks an act over. names are those that only this machine has.
func newAct(e *event.Event, names []string) act {
	a := act{At: e.Time, Session: strings.Clone(e.Session), Command: e.Command}
	if e.Kind == event.HTTPRequest {
		a.Web = true
		a.Command = e.Method + " " + e.Path
		if b := text(e, "body"); b != "" {
			a.Command += " " + b
		}
		a.change = e.Method != "GET" && e.Method != "HEAD" && e.Method != "OPTIONS"
		if e.Method == "DELETE" {
			p, _, _ := strings.Cut(e.Path, "?")
			a.gone = []string{strings.Clone(event.Cut(p[strings.LastIndexByte(p, '/')+1:], 100))}
		}
	}
	status := number(e.Data["status"])
	if !a.Web {
		a.Took = time.Duration(min(max(number(e.Data["duration_ms"]), 0), 1e9)) * time.Millisecond
		a.TTY, _ = e.Data["tty"].(bool)
		a.Failed, a.Unknown = status != 0, status == 127
	} else {
		a.Failed = status >= 400
	}
	a.study(names)
	return a
}

// study finds in the text of an act what it shows, and then lets go of all but its beginning.
func (a *act) study(names []string) {
	s := a.Command[:min(len(a.Command), maxScan)]
	a.long = len(a.Command)
	if !a.Web {
		a.parts = parts(s)
		for i, h := range habits {
			if h.re == nil && a.parts >= many || h.re != nil && h.re.MatchString(s) {
				a.traits |= 1 << i
			}
		}
		if m := scratch.FindStringSubmatch(s); m != nil {
			a.tool = m[1] + m[2]
		}
		if m := heading.FindStringSubmatch(s); m != nil {
			a.mark = strings.Clone(event.Cut(m[1], 12))
		}
		a.framed = framing.MatchString(s)
		a.change = alters.MatchString(silent.ReplaceAllString(s, ""))
		for _, w := range fields(unmakes, s) {
			for _, x := range strings.Fields(w) {
				a.gone = with(a.gone, strings.Clone(event.Cut(strings.Trim(x, `"'`), 100)), 6)
			}
		}
	}
	if a.change {
		for _, w := range fields(makes, s) {
			if !strings.HasPrefix(w, "/dev/") {
				a.made = with(a.made, strings.Clone(event.Cut(w, 100)), 6)
			}
		}
	}
	low := strings.ToLower(s)
	for _, n := range names {
		if len(a.names) < 3 && holds(low, n) {
			a.names = append(a.names, n)
		}
	}
	a.Command = strings.Clone(event.Cut(a.Command, maxText))
}

// fields are what the groups of an expression find in the first few places.
func fields(re *regexp.Regexp, s string) (l []string) {
	for _, m := range re.FindAllStringSubmatch(s, 6) {
		for _, x := range m[1:] {
			if x != "" {
				l = append(l, x)
			}
		}
	}
	return l
}

// holds reports whether s has w in it as a word of its own.
func holds(s, w string) bool {
	for from := 0; w != ""; {
		i := strings.Index(s[from:], w)
		if i < 0 {
			return false
		}
		i += from
		end := i + len(w)
		if (i == 0 || !alnum(s[i-1])) && (end == len(s) || !alnum(s[end])) {
			return true
		}
		from = i + 1
	}
	return false
}

func alnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
}

// parts counts the commands of a line: what is between ; && and newlines that are in no quotes.
func parts(s string) int {
	n, any := 0, false
	var in byte
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case in != 0:
			if c == '\\' && in == '"' {
				i++
			} else if c == in {
				in = 0
			}
		case c == '\\':
			i++
		case c == '\'' || c == '"':
			in, any = c, true
		case c == '<' && strings.HasPrefix(s[i:], "<<"): // what follows is a text
			return n + 1
		case c == ';' || c == '\n' || c == '&' && strings.HasPrefix(s[i:], "&&"):
			if any {
				n++
			}
			any = false
			if c == '&' {
				i++
			}
		case c != ' ' && c != '\t':
			any = true
		}
	}
	if any {
		n++
	}
	return n
}

// turn is what somebody sent without waiting to read: one command, or a burst of requests that one program made.
type turn struct {
	acts []act
	gap  time.Duration // since the end of the one before
}

// breath is the shortest pause in which anything could have been read and answered.
const breath = 1200 * time.Millisecond

// inOrder sorts acts by when they began, since a command is only recorded when it has ended, and leaves out those that
// were made by another: the requests of a curl that somebody ran here, the commands of a cell.
func inOrder(l []act) []act {
	l = slices.Clone(l)
	slices.SortStableFunc(l, func(a, b act) int { return a.At.Compare(b.At) })
	out := l[:0]
	var until time.Time // of the commands so far
	cell := act{}
	for _, a := range l {
		switch {
		case a.Web && !until.IsZero() && a.At.Before(until):
			continue
		case !a.Web && !a.Cell && cell.Cell && a.Session == cell.Session && a.At.Sub(cell.At) < 5*time.Second:
			continue
		}
		if a.Cell {
			cell = a
		}
		if end := a.At.Add(a.Took + 300*time.Millisecond); !a.Web && end.After(until) {
			until = end
		}
		out = append(out, a)
	}
	return out
}

// turns puts acts that came at once together.
func turns(l []act) (out []turn) {
	var end time.Time
	for i, a := range l {
		gap := max(a.At.Sub(end), 0)
		if i == 0 || gap >= breath {
			if i == 0 {
				gap = 0
			}
			out = append(out, turn{gap: gap})
		}
		t := &out[len(out)-1]
		t.acts = append(t.acts, a)
		if e := a.At.Add(a.Took); e.After(end) {
			end = e
		}
	}
	return out
}
