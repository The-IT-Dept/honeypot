package store

import (
	"net/netip"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Filter picks events. What is empty in it matches everything.
type Filter struct {
	Source  netip.Prefix
	Service string
	Kind    string // and those below it: "persistence" is all of persistence.*
	Machine string // its name, First or Others
	Text    string // somewhere in the event, in any case of letters
}

// Match reports whether an event is one of those.
func (f *Filter) Match(e *event.Event) bool {
	switch {
	case f.Source.IsValid() && !f.Source.Contains(e.SrcIP):
		return false
	case f.Service != "" && e.Service != f.Service:
		return false
	case !onMachine(e.Machine, f.Machine):
		return false
	case f.Kind != "" && string(e.Kind) != f.Kind && !strings.HasPrefix(string(e.Kind), f.Kind+"."):
		return false
	case f.Text == "":
		return true
	}
	low, found := strings.ToLower(f.Text), false
	words(e, true, func(s string) bool {
		found = strings.Contains(strings.ToLower(s), low)
		return !found
	})
	return found
}

// words calls f with every text in an event that somebody may look for, until f returns false: what an attacker sent,
// and what we noted of it. Things that belong together come together, as a list of the dashboard shows them. The
// headers of a request are left out unless all is set: they are the same in most, and long.
func words(e *event.Event, all bool, f func(string) bool) {
	login := ""
	if e.Password != "" || e.Kind == event.Login && e.Key == "" {
		login = or(e.User, "(none)") + " / " + or(e.Password, "(empty)")
	}
	for _, s := range [...]string{or(login, e.User), e.Key, e.Client, e.Command, strings.TrimSpace(e.Method + " " + e.Path), e.Host, e.Machine, e.URL, e.UserAgent, e.File, e.SHA256} {
		if s != "" && !f(s) {
			return
		}
	}
	for _, t := range e.Tags {
		if !f(t) {
			return
		}
	}
	for k, v := range e.Data {
		if !all && (k == "headers" || k == "stack" || k == "cwd") {
			continue
		}
		if !texts(v, f) {
			return
		}
	}
}

func texts(v any, f func(string) bool) bool {
	switch t := v.(type) {
	case string:
		return t == "" || f(t)
	case []string:
		for _, s := range t {
			if !f(s) {
				return false
			}
		}
	case map[string]string:
		for k, s := range t {
			if !f(k + ": " + s) {
				return false
			}
		}
	case []any:
		for _, x := range t {
			if !texts(x, f) {
				return false
			}
		}
	case map[string]any:
		for _, x := range t {
			if !texts(x, f) {
				return false
			}
		}
	}
	return true
}
