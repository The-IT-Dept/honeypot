package store

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// What Filter.Machine and Query.Machine may say beside the name of a machine.
const (
	First  = "first"  // the one that visitors reach first
	Others = "others" // any but that
)

// onMachine reports whether an event that was on a machine, "" being the first, is one of those wanted.
func onMachine(machine, want string) bool {
	switch want {
	case "":
		return true
	case First:
		return machine == ""
	case Others:
		return machine != ""
	}
	return strings.EqualFold(machine, want)
}

// maxOn is how many machines a session may name beside its own.
const maxOn = 8

// at notes the machine of an event, if its session goes on there but is not one of that machine.
func (s *Session) at(e *event.Event) {
	if e.Kind == event.ConnOpen {
		s.Machine = event.Cut(e.Machine, 100)
		from, _ := e.Data["from_session"].(string)
		s.From = event.Cut(from, 64)
	}
	if e.Machine != s.Machine && e.Machine != "" && e.Kind != event.BaitTaken && len(s.On) < maxOn && !slices.Contains(s.On, e.Machine) {
		s.On = append(s.On, event.Cut(e.Machine, 100))
	}
}

// on reports whether any of a session was on a machine.
func (s *Session) on(want string) bool {
	return onMachine(s.Machine, want) || slices.ContainsFunc(s.On, func(m string) bool { return onMachine(m, want) })
}

// Where says on which machine a session was, and from which session it was opened, if it is one that a visitor went on
// to from the first machine. It is empty for all others.
func (s *Session) Where() string {
	w := ""
	if s.Machine != "" {
		w = "on " + s.Machine
	}
	if len(s.On) > 0 {
		w = strings.TrimSpace(w + " also on " + strings.Join(s.On, ", "))
	}
	if s.From != "" {
		w = strings.TrimPrefix(w+", from "+s.From, ", ")
	}
	return Show(w)
}

// ScanOpened calls f with the first event of each session that was opened from another one.
func ScanOpened(ctx context.Context, dir, id string, from, to time.Time, f func(event.Event) error) error {
	files, err := Files(dir)
	if err != nil {
		return err
	}
	for _, noise := range []bool{false, true} { // where older versions have it
		of := slices.DeleteFunc(slices.Clone(files), func(x File) bool { return x.Noise != noise })
		if err := scanFor(ctx, dir, of, []byte(`"from_session":"`+id+`"`), from, to, func(e event.Event) error {
			if from, _ := e.Data["from_session"].(string); from != id || e.Kind != event.ConnOpen {
				return nil
			}
			return f(e)
		}); err != nil {
			return err
		}
	}
	return nil
}

// pause is how long a source says nothing before what it does next is another visit.
const pause = 10 * time.Minute

// ScanVisit returns all that the source of a session did in the visit that the session is of, over every service and on
// every machine, in the order in which it happened: at most so many events, of which those before the session go first
// when there are more. If it is known when the session was, from and to save looking for it.
func ScanVisit(ctx context.Context, dir, id string, from, to time.Time, most int) (l []event.Event, more bool, err error) {
	var first, last event.Event
	if err := ScanSession(ctx, dir, id, from, to, func(e event.Event) error {
		if first.ID == "" || e.Time.Before(first.Time) {
			first = e
		}
		if last.ID == "" || e.Time.After(last.Time) {
			last = e
		}
		return nil
	}); err != nil || !first.SrcIP.IsValid() {
		return nil, false, err
	}
	net := source.Of(first.SrcIP)
	files, err := Files(dir)
	if err != nil {
		return nil, false, err
	}
	const back = 24 * time.Hour // of a visit that goes on for longer, this much before the session
	end := last.Time.Add(back)
	files = slices.DeleteFunc(files, func(x File) bool { return x.Day > end.UTC().Format(day) && x.Day <= today() })
	theirs := func(line []byte) bool { // in what a visitor wrote, a quote has a backslash before it
		_, rest, _ := bytes.Cut(line, []byte(`"src_ip":"`))
		addr, _, _ := bytes.Cut(rest[:min(len(rest), 64)], []byte(`"`))
		a, err := netip.ParseAddr(string(addr))
		return err == nil && source.Of(a) == net
	}
	seen, past := false, time.Time{}
	_, err = scan(ctx, dir, files, first.Time.Add(-back), theirs, func(e event.Event) error {
		if !past.IsZero() && e.Time.Sub(past) > pause {
			if seen && !e.Time.Before(last.Time) {
				return Stop
			}
			if !seen {
				l, more = l[:0], false
			}
		}
		if e.Time.After(past) {
			past = e.Time
		}
		if !seen && e.Session == id {
			if seen = true; len(l) > most/2 { // so much of the room is for what it did
				l, more = slices.Delete(l, 0, len(l)-most/2), true
			}
		}
		if len(l) >= most {
			more = true
			if seen {
				return Stop
			}
			l = slices.Delete(l, 0, max(most/4, 1))
		}
		l = append(l, e)
		return nil
	})
	InOrder(l)
	return l, more, err
}
