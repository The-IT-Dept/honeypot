package evidence

import (
	"cmp"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/source"
)

// Story is what happened since a time, a party to an entry: first those that did most.
type Story struct {
	Since   time.Time `json:"since"`
	Parties []Party   `json:"parties"`
	// Those that there was no place for in the list, by what they came to.
	More map[string]int `json:"more,omitempty"`
	// Dropped are parties that were forgotten because there were too many.
	Dropped int `json:"dropped,omitempty"`
}

// Party is one or more visitors who are thought to be one, or to have one tool.
type Party struct {
	ID        string       `json:"id"`
	Campaign  string       `json:"campaign,omitempty"` // of the Casebook
	Did       string       `json:"did"`                // acted, entered, probed or tried
	Families  []Family     `json:"families,omitempty"`
	First     time.Time    `json:"first"`
	Last      time.Time    `json:"last"`
	Visits    int          `json:"visits"`
	Addresses int          `json:"addresses"`
	AtLeast   bool         `json:"at_least,omitempty"` // of so many visits only the latest are known by address
	Networks  []string     `json:"networks"`           // the first few, of 256 addresses each
	Nets      int          `json:"network_count"`
	From      []netip.Addr `json:"from"` // the latest few
	Services  []string     `json:"services"`
	Tags      []string     `json:"tags,omitempty"`
	Client    string       `json:"client,omitempty"`
	Users     []string     `json:"users,omitempty"` // names that they tried, in the visit that is told of
	Tries     int          `json:"tries,omitempty"` // logins of all of them
	// Of the visit that did most.
	Address  netip.Addr `json:"address"`
	Entry    string     `json:"entry,omitempty"`
	Began    time.Time  `json:"began"`
	Steps    []Step     `json:"steps,omitempty"`
	Sessions []string   `json:"sessions"`
	// Of all of them.
	Left  []Left `json:"left,omitempty"`
	Calls []Mark `json:"calls_home,omitempty"`
	Baits []Bait `json:"baits,omitempty"`
	Taken []Haul `json:"taken,omitempty"` // first what matters most
	Said  []Said `json:"said,omitempty"`
	// Trail is the way that all of them went, from service to service and address to address.
	Trail []Stage `json:"trail,omitempty"`
	Goal  string  `json:"goal,omitempty"` // in a sentence
	// Judged is who was at the keyboard, if somebody has asked the Casebook.
	Judged *Verdict `json:"judged,omitempty"`

	level int
}

var levels = []string{Tried: "tried", Probed: "probed", Entered: "entered", Acted: "acted"}

const maxShown = 6 // addresses and networks of a party by name

// Tell returns the story since a time, with at most n parties that got somewhere, and as many of those that did not.
func (j *Journal) Tell(since time.Time, n int) Story {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, s := range j.sittings() {
		j.fold(s)
	}
	st := Story{Since: since, More: map[string]int{}, Dropped: j.dropped}
	for p := range j.parties {
		if !p.last.Before(since) && p.best != nil {
			st.Parties = append(st.Parties, p.tell(since))
		}
	}
	slices.SortFunc(st.Parties, func(a, b Party) int {
		return cmp.Or(b.level-a.level, len(b.Baits)-len(a.Baits), min(len(b.Taken), 1)-min(len(a.Taken), 1), min(len(b.Steps)+len(b.Left), 20)-min(len(a.Steps)+len(a.Left), 20), b.Visits-a.Visits, b.Last.Compare(a.Last), strings.Compare(a.ID, b.ID))
	})
	had := map[bool]int{}
	st.Parties = slices.DeleteFunc(st.Parties, func(p Party) bool {
		if had[p.level >= Entered]++; had[p.level >= Entered] <= n {
			return false
		}
		st.More[p.Did]++
		return true
	})
	return st
}

// most are the sessions of a sitting, first those that did most.
func (s *sitting) most() (out []string) {
	for l := Acted; l >= Tried; l-- {
		for i, id := range s.sessions {
			if s.did[i] == l {
				out = append(out, id)
			}
		}
	}
	return out
}

// tell copies what is known of a party. The caller holds the lock.
func (p *party) tell(since time.Time) Party {
	b := p.best
	x := Party{ID: p.id, Did: levels[p.level], level: p.level, Families: slices.Clone(p.families), Last: p.last.UTC(), Services: slices.Clone(b.services), Tags: slices.Clone(p.tags), Client: b.client, Users: slices.Clone(b.users),
		Address: b.hit.from, Entry: b.how, Began: b.hit.start.UTC(), Sessions: b.most(), Left: slices.Clone(p.left), Calls: slices.Clone(p.home), Baits: slices.Clone(p.baits), Taken: slices.Clone(p.hauls)}
	for _, s := range b.steps {
		s.Items, s.At = slices.Clone(s.Items), s.At.UTC()
		x.Steps = append(x.Steps, s)
	}
	slices.SortStableFunc(x.Steps, func(a, b Step) int { return a.At.Compare(b.At) })
	from, nets := map[netip.Addr]bool{}, map[string]bool{}
	for _, h := range slices.Backward(p.hits) {
		if h.end.Before(since) {
			continue
		}
		x.Visits++
		x.Tries += h.tries
		if x.First.IsZero() || h.start.Before(x.First) {
			x.First = h.start.UTC()
		}
		if from[h.from] = true; len(from) > len(x.From) && len(x.From) < maxShown {
			x.From = append(x.From, h.from)
		}
		n := Network(h.from)
		if nets[n] = true; len(nets) > len(x.Networks) && len(x.Networks) < maxShown {
			x.Networks = append(x.Networks, n)
		}
	}
	x.Said, x.Trail = slices.Clone(p.said), p.trail(since)
	what := map[string]bool{}
	for _, s := range x.Steps {
		what[s.What] = true
	}
	for _, s := range x.Trail {
		for _, w := range s.What {
			what[w] = true
		}
	}
	x.Goal = goal(what, x.Families, x.Trail)
	x.Addresses, x.Nets = len(from), len(nets)
	if p.more > 0 { // the oldest, of which only the number is known
		x.Visits += p.more
		x.Tries += p.tries
		x.First, x.AtLeast = last(since, p.first).UTC(), true
	}
	return x
}

// First says in a few words what the visit of a source that is under way has come to, if nobody of its party had been here
// before. Nothing in it was chosen by the visitor.
func (j *Journal) First(from netip.Addr) (what string, ok bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	s := j.open[source.Of(from)]
	if s == nil {
		return "", false
	}
	for _, x := range j.sittings() { // one of the same party may be here too
		j.fold(x)
	}
	p := s.party.root()
	if p == nil || p.more > 0 || slices.ContainsFunc(p.hits, func(h *hit) bool { return h != s.hit && !h.start.After(s.hit.start) }) {
		return "", false
	}
	var names, left []string
	for _, f := range p.families {
		names = with(names, f.Name, 3)
	}
	for _, l := range s.left {
		left = with(left, l.Kind, 10)
	}
	what = s.hit.from.String()
	if over := cmp.Or(s.door, strings.Join(s.services[:min(len(s.services), 1)], "")); over != "" {
		what += " over " + over
	}
	if len(names) > 0 {
		what = strings.Join(names, ", ") + ", " + what
	}
	if len(left) > 0 {
		what += ". Left behind: " + strings.Join(left, ", ")
	}
	return what + ".", true
}

// Network is the network that an address is most likely given out with.
func Network(a netip.Addr) string {
	bits := 24
	if a = a.Unmap(); a.Is6() {
		bits = 48
	}
	p, _ := a.Prefix(bits)
	return p.String()
}
