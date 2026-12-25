package report

import (
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/evidence"
	"github.com/the-it-dept/honeypot/internal/store"
	"github.com/the-it-dept/honeypot/internal/taken"
)

// Headline says who a party is and what it came to, in one line of safe text.
func Headline(x evidence.Party) string {
	var names []string
	for _, f := range x.Families {
		if n := f.Name + " (" + f.By + ")"; !slices.ContainsFunc(names, func(s string) bool { return strings.HasPrefix(s, f.Name) }) {
			names = append(names, n)
		}
	}
	who := x.Address.String()
	if x.Addresses > 1 {
		if who = strconv.Itoa(x.Addresses) + " addresses"; x.AtLeast {
			who = "at least " + who
		}
		if x.Nets > 1 {
			who += " in " + evidence.Many(x.Nets, "network")
		}
	}
	did := map[string]string{"acted": "got in and changed the machine", "entered": "got in and gave commands", "probed": "looked for a way in", "tried": "tried passwords"}[x.Did]
	if x.Entry == "" && x.Did == "acted" {
		did = "left something behind"
	} else if x.Entry == "" && x.Did == "entered" {
		did = "gave commands"
	}
	if len(x.Taken) > 0 {
		if i := strings.LastIndex(did, " and "); i > 0 {
			did = did[:i] + ", " + did[i+5:]
		}
		did += " and took files"
	}
	s := who + " " + did
	if len(names) > 0 {
		s = strings.Join(names, ", ") + ": " + s
	}
	return store.Show(s)
}

// StepLine is a step in one sentence of safe text.
func StepLine(s evidence.Step) string {
	t := s.What
	if len(s.Items) > 0 {
		t += ": " + strings.Join(s.Items, ", ")
		if s.More > 0 {
			t += fmt.Sprintf(" and %d more", s.More)
		}
	} else if s.N > 1 {
		t += fmt.Sprintf(", %d times", s.N)
	}
	return store.Show(t)
}

// LeftLine is something that was left behind.
func LeftLine(l evidence.Left) string {
	s := l.Kind + " " + l.What
	if l.Size > 0 {
		s += fmt.Sprintf("  %d bytes", l.Size)
	}
	if l.SHA256 != "" {
		s += "  " + l.SHA256
	}
	return store.Show(s)
}

// maxTold is how many of the files that somebody took are told of one by one.
const maxTold = 12

// TakenLines are the files that they took, first the secrets and then the largest.
func TakenLines(l []evidence.Haul) (out []string) {
	var rest int64
	for i, h := range l {
		if i < maxTold {
			out = append(out, store.Show(h.String()))
			continue
		}
		rest += h.Sent
	}
	if n := len(l) - maxTold; n > 0 {
		out = append(out, fmt.Sprintf("and %d more, %s of them", n, taken.Bytes(rest)))
	}
	return out
}

// BaitLine tells of a credential that came back.
func BaitLine(b evidence.Bait) string {
	s := b.By.String() + " came with the " + b.Name + " in " + b.In + " over " + b.Service
	switch {
	case b.TakenBy == "":
		return store.Show(s + "; nobody is known to have been shown it")
	case b.TakenBy == b.By.String():
		s += ", " + event.Span(time.Duration(b.After)*time.Second) + " after it was shown it"
	default:
		s += ", " + event.Span(time.Duration(b.After)*time.Second) + " after " + b.TakenBy + " was shown it"
	}
	if b.Where != "" {
		s += " by " + b.Where
	}
	s += " (session " + b.Taken + ")"
	if !b.Sure {
		s += ". Others were shown it too, so this may not be where it came from"
	}
	return store.Show(s)
}

// Calls are the places that a party's work leads to, a kind to a line.
func Calls(l []evidence.Mark) (out []string) {
	for _, k := range []string{evidence.Wallet, evidence.Drop, evidence.Pool, evidence.Mail, evidence.Host, evidence.URL} {
		var v []string
		more := 0
		for _, m := range l {
			if m.Kind != k {
				continue
			}
			if len(v) >= 8 {
				more++
				continue
			}
			v = append(v, m.Value)
		}
		if len(v) == 0 {
			continue
		}
		s := KindTitle(k) + ": " + strings.Join(v, ", ")
		if more > 0 {
			s += fmt.Sprintf(" and %d more", more)
		}
		out = append(out, store.Show(s))
	}
	return out
}

// when is a time, or the first and last of several.
func when(a, b time.Time) string {
	s := a.UTC().Format("01-02 15:04")
	switch {
	case b.Sub(a) < time.Minute:
	case a.UTC().YearDay() == b.UTC().YearDay():
		s += " to " + b.UTC().Format("15:04")
	default:
		s += " to " + b.UTC().Format("01-02 15:04")
	}
	return s
}

// Quiet reports whether a party got nowhere.
func Quiet(x evidence.Party) bool { return x.Did == "probed" || x.Did == "tried" }

// QuietLine is all that there is to say of one that got nowhere.
func QuietLine(x evidence.Party) string {
	s := Headline(x)
	if len(x.Steps) > 0 {
		s += "; " + StepLine(x.Steps[0])
	}
	if x.Tries > 0 {
		s += fmt.Sprintf("; %d logins", x.Tries)
		if len(x.Users) > 0 {
			s += " as " + store.Show(strings.Join(x.Users, ", "))
		}
	}
	if x.Client != "" {
		s += "; " + store.Show(x.Client)
	}
	return s
}

// Tell writes the story for people. recorded gives the recordings of a session.
func Tell(w io.Writer, st *evidence.Story, recorded func(session string) []string) error {
	p := &printer{w: w}
	n := 0
	for _, x := range st.Parties {
		if Quiet(x) {
			continue
		}
		if n++; n == 1 {
			p.f("\nWhat happened\n")
		}
		p.f("\n%2d. %s\n", n, Headline(x))
		p.party(x, recorded)
	}
	if n == 0 {
		p.f("\nNobody got in and did something.\n")
	}
	if more := st.More["acted"] + st.More["entered"]; more > 0 {
		p.f("\nand %d more who got in: ask for them with -top\n", more)
	}
	first := true
	for _, x := range st.Parties {
		if !Quiet(x) {
			continue
		}
		if first {
			p.f("\nWho did not get so far\n")
			first = false
		}
		p.f("  %s  %s\n", when(x.First, x.Last), QuietLine(x))
	}
	if more := st.More["probed"] + st.More["tried"]; more > 0 {
		p.f("  and %d more\n", more)
	}
	if st.Dropped > 0 {
		p.f("  %d that did least were too many to remember\n", st.Dropped)
	}
	return p.err
}

// Row is one thing that is known of a party, in lines of safe text.
type Row struct {
	Head  string
	Lines []string
}

// Rows are all that is known of a party.
func Rows(x evidence.Party) (out []Row) {
	add := func(head string, l ...string) {
		if len(l) > 0 {
			out = append(out, Row{head, l})
		}
	}
	var from []string
	for _, a := range x.From {
		from = append(from, a.String())
	}
	add("who", few(from, x.Addresses)+"  ("+few(x.Networks, x.Nets)+")")
	if x.Client != "" {
		add("with", store.Show(x.Client))
	}
	s := when(x.First, x.Last)
	if x.Visits > 1 {
		s += ", " + evidence.Many(x.Visits, "visit") + "; the one that did most is told here, by " + x.Address.String()
	}
	add("when", s)
	if x.Entry != "" {
		add("in", store.Show(x.Entry))
	}
	add("took", TakenLines(x.Taken)...)
	var l []string
	for _, s := range x.Steps {
		l = append(l, s.At.UTC().Format("15:04:05")+"  "+StepLine(s))
	}
	add("did", l...)
	l = nil
	for i, y := range x.Left {
		if i == 15 {
			l = append(l, fmt.Sprintf("and %d more", len(x.Left)-i))
			break
		}
		l = append(l, LeftLine(y))
	}
	add("left", l...)
	add("calls", Calls(x.Calls)...)
	l = nil
	for _, b := range x.Baits {
		l = append(l, BaitLine(b))
	}
	add("bait", l...)
	return out
}

// few are some of n things.
func few(l []string, n int) string {
	s := strings.Join(l, ", ")
	if n > len(l) {
		s += fmt.Sprintf(" and %d more", n-len(l))
	}
	return s
}

// party writes what is known of one.
func (p *printer) party(x evidence.Party, recorded func(string) []string) {
	var l []string
	if x.Campaign != "" {
		l = append(l, "honeypot campaigns "+x.Campaign)
	}
	for _, id := range x.Sessions {
		for _, r := range recorded(id) {
			if len(l) < 3 {
				l = append(l, "honeypot replay "+store.Show(r))
			}
		}
	}
	if len(x.Sessions) > 0 {
		l = append(l, "honeypot sessions "+store.Show(x.Sessions[0]))
	}
	for _, r := range append(Rows(x), Row{"more", l}) {
		for i, s := range r.Lines {
			if i > 0 {
				r.Head = ""
			}
			p.f("    %-6s %s\n", r.Head, s)
		}
	}
}
