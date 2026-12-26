package evidence

import (
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/fetch"
)

// Sources gathers who did something that no search engine or careless click does. Feed it the log.
type Sources struct {
	Ignore []netip.Prefix // the operator's own
	m      map[netip.Addr]*deeds
}

type deeds struct {
	first, last time.Time
	what        map[string]bool
}

const maxSources = 500_000

// deed is what an event shows somebody to be up to, or nothing. Only what takes intent counts: a scan of ports does not,
// for whoever has mapped the internet once has done it.
func deed(e *event.Event) string {
	switch {
	case e.Kind == event.Login:
		return "credential guessing"
	case e.Kind == event.Command, e.Kind == event.Payload && len(e.Tags) > 0:
		return "commands"
	case e.Kind == event.Forward && !byAgent(e):
		return "tunnelling"
	case e.Kind == event.Mining && text(e, "pool") != "":
		return "mining"
	case e.Kind == "http.attack":
		return "web attack"
	case e.Kind == event.FileUpload, e.Kind == event.Download, strings.HasPrefix(string(e.Kind), "malware."), strings.HasPrefix(string(e.Kind), "script."):
		return "malware delivery"
	case strings.HasPrefix(string(e.Kind), "persistence."):
		return "persistence"
	}
	return ""
}

// Write takes an event. The address on a datagram may be anybody's, so what only came in one accuses nobody.
func (s *Sources) Write(e event.Event) {
	what := deed(&e)
	if what == "" || e.Unverified || !fetch.Public(e.SrcIP) || slices.ContainsFunc(s.Ignore, func(p netip.Prefix) bool { return p.Contains(e.SrcIP.Unmap()) }) {
		return
	}
	a := e.SrcIP.Unmap()
	d := s.m[a]
	if d == nil {
		if s.m == nil {
			s.m = map[netip.Addr]*deeds{}
		}
		if len(s.m) >= maxSources {
			return
		}
		d = &deeds{first: e.Time, what: map[string]bool{}}
		s.m[a] = d
	}
	if e.Time.Before(d.first) {
		d.first = e.Time
	}
	if e.Time.After(d.last) {
		d.last = e.Time
	}
	d.what[what] = true
}
