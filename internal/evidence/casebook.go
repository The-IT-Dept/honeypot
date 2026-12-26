// Package evidence makes sense of what visitors leave: which sessions are the work of one hand, what this sensor has
// never seen before, whether a script, a person or a language model was at the keyboard, and what of it others could
// block. It only reads events. It opens no files and no connections, and what it holds is bounded.
package evidence

import (
	"cmp"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// How much is held. One source gets a small share of each, so nobody can push out what others left by making things up.
const (
	maxSeen      = 200_000 // values, 12 bytes each
	maxFresh     = 100     // new ones of a kind that are listed
	maxCampaigns = 2000
	maxMarks     = 40  // of a campaign
	maxFrom      = 200 // networks of a campaign by name; after that they are only counted
	maxSessions  = 50  // of a campaign by name
	maxOpen      = 5000
	maxVisits    = 1000     // under way, and as many that are over
	maxActs      = 200      // of a visit, and half as many requests
	maxSaid      = 40 << 10 // bytes of their text
	maxShapes    = 40       // of a session
	mayShow      = 60       // new values a day from one source
	mayMark      = 40       // new marks a day from one source
	settled      = 3        // networks that make a campaign one of its own, which nobody can join to another
	visitGap     = 10 * time.Minute
)

// Casebook is an event.Sink that keeps the evidence.
type Casebook struct {
	// Own reports whether a host is this machine under one of its names. Set it before the first event.
	Own func(host string) bool
	// Typed tells how the terminals of a session that is over were typed at. It may be nil.
	Typed func(session string) Keys
	// Names are hosts, people and the like, in lower case, that nobody knows who has not read them on this machine.
	Names []string

	mu     sync.Mutex
	since  time.Time
	seen   map[uint64]days
	fresh  map[string][]Sight
	camps  map[string]*Campaign
	owner  map[Mark]*Campaign
	open   map[string]*draft
	visits map[netip.Prefix]*visit
	past   []Visit // oldest first
	day    uint16
	spent  map[netip.Prefix]*allowance
}

// days are when something was seen first and last, as days since 1970.
type days struct{ first, last uint16 }

type allowance struct{ shown, marked int }

// Sight is something that nobody had shown this sensor before.
type Sight struct {
	Mark
	Text    string    `json:"text"` // as it came
	At      time.Time `json:"at"`
	Session string    `json:"session"`
	Service string    `json:"service"`
	Source  string    `json:"source"`
}

// Campaign is a set of sessions with something in common that two parties do not come by independently.
type Campaign struct {
	ID       string    `json:"id"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Sessions int       `json:"sessions"`
	Networks int       `json:"networks"`
	From     []Origin  `json:"from"`   // the latest of them, oldest first
	Marks    []Held    `json:"marks"`  // in the order in which they came
	Latest   []string  `json:"latest"` // sessions, oldest first
	Services []string  `json:"services"`
	Tags     []string  `json:"tags,omitempty"`
	Line     string    `json:"line,omitempty"`    // a command of theirs
	Related  []string  `json:"related,omitempty"` // campaigns that somebody had marks of as well

	into *Campaign // the one that has taken this one up
}

// Held is a mark with how many sessions had it.
type Held struct {
	Mark
	N     int       `json:"n"`
	First time.Time `json:"first"`
	Last  time.Time `json:"last"`
	Text  string    `json:"text,omitempty"` // what a hash stands for
	// Nets are the first networks that had it, up to settled. One that has seen a mark of its own nowhere but here learns
	// from a public list that this sensor feeds it, so those take what several had.
	Nets []netip.Prefix `json:"nets"`
}

// Origin is a source of a campaign.
type Origin struct {
	Net  netip.Prefix `json:"net"`
	Last time.Time    `json:"last"`
}

// Visit is what one source did in one sitting, over as many connections as it took.
type Visit struct {
	Session  string    `json:"session"` // the last one in which it did something
	Source   string    `json:"source"`
	Services []string  `json:"services"`
	Start    time.Time `json:"start"`
	Last     time.Time `json:"last"`
	Sessions int       `json:"sessions"`
	Commands int       `json:"commands"`
	Line     string    `json:"line,omitempty"`
	Said     []Said    `json:"said,omitempty"` // what it answered to a note for automated assistants
	Verdict

	ids []string
}

type visit struct {
	Visit
	acts    []act
	asked   int // of them, how many are requests
	keys    Keys
	clients []string
	manner  manner
	guesses []string // digests of the credentials it offered
	shared  int
	baits   []string // credentials that it was shown and used soon after
	soon    time.Duration
	weight  int      // bytes of the text in acts
	judged  *Verdict // until something more happens
}

type draft struct {
	camp   *Campaign
	has    map[Mark]bool
	shapes []string
	line   string
	heard  time.Time
	within bool // a program on a machine of ours opened it
}

// New returns an empty Casebook.
func New() *Casebook {
	return &Casebook{Own: Local, seen: map[uint64]days{}, fresh: map[string][]Sight{}, camps: map[string]*Campaign{}, owner: map[Mark]*Campaign{}, open: map[string]*draft{},
		visits: map[netip.Prefix]*visit{}, spent: map[netip.Prefix]*allowance{}}
}

func dayOf(t time.Time) uint16 { return uint16(max(0, min(t.Unix()/86400, 1<<16-1))) } //nolint:gosec // bounded

// Write implements event.Sink. What only a datagram says is no evidence of anything.
func (c *Casebook) Write(e event.Event) {
	if e.Session == "" || e.Unverified || !e.SrcIP.IsValid() {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.since.IsZero() {
		c.since = e.Time.UTC().Round(0)
	}
	if d := dayOf(e.Time); d > c.day {
		c.day = d
		clear(c.spent)
	}
	from := source.Of(e.SrcIP)
	d := c.open[e.Session]
	if d == nil {
		if e.Kind == event.ConnClose {
			return
		}
		if len(c.open) >= maxOpen {
			c.forgetOpen(e.Time)
		}
		d = &draft{has: map[Mark]bool{}}
		c.open[e.Session] = d
	}
	d.heard = e.Time
	d.within = d.within || e.Machine != "" || text(&e, "from_session") != ""
	if d.camp != nil {
		d.camp = d.camp.root()
	}
	marks(&e, c.Own, func(m Mark) {
		c.sight(m, m.Value, &e, from)
		if joins(m.Kind) {
			c.join(d, m, "", &e, from)
		}
	})
	sights(&e, d.within, func(m Mark, text string) { c.sight(m, text, &e, from) })
	if e.Kind == event.Command && len(d.shapes) < maxShapes {
		d.shapes = append(d.shapes, Shape(e.Command))
		if d.line == "" {
			d.line = event.Cut(e.Command, maxValue)
		}
	}
	c.visit(&e, from, d.within)
	if x := d.camp; x != nil {
		x.note(&e, d.line)
	}
	if e.Kind == event.ConnClose {
		c.end(d, &e, from)
		delete(c.open, e.Session)
	}
}

// end joins a session by what it did as a whole. One or two common words are everybody's.
func (c *Casebook) end(d *draft, e *event.Event, from netip.Prefix) {
	size := 0
	for _, s := range d.shapes {
		size += len(s)
	}
	if size < 60 && (len(d.shapes) < 4 || size < 40) {
		return
	}
	m := Mark{Script, digest(d.shapes...)}
	c.join(d, m, event.Cut(strings.Join(d.shapes, " ; "), maxValue), e, from)
	if d.camp != nil {
		d.camp.note(e, d.line)
	}
	if v, x := c.visits[from], c.owner[m]; v != nil && x != nil {
		v.shared, v.judged = max(v.shared, x.Networks-1), nil
	}
}

func (c *Casebook) allowed(from netip.Prefix) *allowance {
	a := c.spent[from]
	if a == nil {
		if len(c.spent) >= 50_000 { // a day with that many sources is a flood of its own
			clear(c.spent)
		}
		a = &allowance{}
		c.spent[from] = a
	}
	return a
}

// sight notes a value, and lists it if it is the first of its sort.
func (c *Casebook) sight(m Mark, text string, e *event.Event, from netip.Prefix) {
	if m.Value == "" {
		return
	}
	m.Value = event.Cut(m.Value, maxValue)
	k := binary.BigEndian.Uint64([]byte(digest(m.Kind, m.Value)))
	now := dayOf(e.Time)
	if s, ok := c.seen[k]; ok {
		if s.last < now {
			s.last = now
			c.seen[k] = s
		}
		return
	}
	a := c.allowed(from)
	if a.shown >= mayShow {
		return
	}
	a.shown++
	if len(c.seen) >= maxSeen {
		c.thin()
	}
	c.seen[k] = days{now, now}
	l := append(c.fresh[m.Kind], Sight{m, event.Cut(text, maxValue), e.Time.UTC().Round(0), e.Session, e.Service, from.Addr().String()})
	c.fresh[m.Kind] = l[max(0, len(l)-maxFresh):]
}

// thin forgets the half of all values that has not been seen for longest.
func (c *Casebook) thin() {
	l := make([]uint16, 0, len(c.seen))
	for _, s := range c.seen {
		l = append(l, s.last)
	}
	slices.Sort(l)
	left := len(c.seen) / 2
	for k, s := range c.seen {
		if s.last < l[len(l)/2] || s.last == l[len(l)/2] && len(c.seen) > left {
			delete(c.seen, k)
		}
	}
}

// root is the campaign that has this one in it now.
func (x *Campaign) root() *Campaign {
	for x.into != nil {
		x = x.into
	}
	return x
}

// join takes a session into the campaign that a mark belongs to, or the mark into the campaign of the session.
func (c *Casebook) join(d *draft, m Mark, text string, e *event.Event, from netip.Prefix) {
	x := c.owner[m]
	if x == nil {
		if d.has[m] || d.camp != nil && len(d.camp.Marks) >= maxMarks {
			return
		}
		a := c.allowed(from)
		if a.marked >= mayMark {
			return
		}
		a.marked++
		if x = d.camp; x == nil {
			x = c.begin(m, e)
		}
		x.Marks = append(x.Marks, Held{Mark: m, First: e.Time.UTC().Round(0), Text: text})
		c.owner[m] = x
	}
	if d.camp == nil {
		d.camp = x
		x.Sessions++
		x.Latest = append(x.Latest, e.Session)
		x.Latest = x.Latest[max(0, len(x.Latest)-maxSessions):]
	} else if d.camp != x {
		d.camp = c.merge(d.camp, x)
	}
	if !d.has[m] {
		d.has[m] = true
		x = c.owner[m]
		h := &x.Marks[slices.IndexFunc(x.Marks, func(h Held) bool { return h.Mark == m })]
		h.N++
		h.Last = e.Time.UTC().Round(0)
		if len(h.Nets) < settled && !slices.Contains(h.Nets, from) {
			h.Nets = append(h.Nets, from)
		}
	}
	d.camp.origin(from, e.Time)
}

// begin makes a campaign that is known by its first mark, so that two sensors give one campaign one name.
func (c *Casebook) begin(m Mark, e *event.Event) *Campaign {
	if len(c.camps) >= maxCampaigns {
		c.drop()
	}
	id := digest(m.Kind, m.Value)
	n := 8
	for c.camps[id[:n]] != nil {
		n += 4
		if n >= len(id) {
			id, n = digest(id, e.Session), 8
		}
	}
	x := &Campaign{ID: id[:n], First: e.Time.UTC().Round(0)}
	c.camps[x.ID] = x
	return x
}

// merge makes one of two campaigns: the bigger if one has proved itself, or else the older. When both have, one visitor with marks of each is not
// enough: they may be from the same shelf, or want them joined. Then they are only related.
func (c *Casebook) merge(a, b *Campaign) *Campaign {
	if a.Networks >= settled && b.Networks >= settled || len(a.Marks)+len(b.Marks) > maxMarks {
		a.Related, b.Related = with(a.Related, b.ID, 10), with(b.Related, a.ID, 10)
		return a
	}
	if b.Networks >= settled || a.Networks < settled && b.First.Before(a.First) {
		a, b = b, a
	}
	for _, m := range b.Marks {
		c.owner[m.Mark] = a
	}
	a.Marks = append(a.Marks, b.Marks...)
	a.Sessions += b.Sessions
	a.Latest = append(a.Latest, b.Latest...)
	a.Latest = a.Latest[max(0, len(a.Latest)-maxSessions):]
	for _, o := range b.From {
		a.origin(o.Net, o.Last)
	}
	for _, s := range b.Services {
		a.Services = with(a.Services, s, 20)
	}
	for _, t := range b.Tags {
		a.Tags = with(a.Tags, t, 40)
	}
	if b.First.Before(a.First) {
		a.First = b.First
	}
	if b.Last.After(a.Last) {
		a.Last = b.Last
	}
	a.Line = cmp.Or(a.Line, b.Line)
	b.into = a
	delete(c.camps, b.ID)
	return a
}

func with(l []string, s string, most int) []string {
	if s == "" || len(l) >= most || slices.Contains(l, s) {
		return l
	}
	return append(l, s)
}

func (x *Campaign) origin(p netip.Prefix, at time.Time) {
	at = at.UTC().Round(0)
	i := slices.IndexFunc(x.From, func(o Origin) bool { return o.Net == p })
	if i >= 0 {
		if at.After(x.From[i].Last) {
			x.From[i].Last = at
		}
		return
	}
	x.Networks++
	x.From = append(x.From, Origin{p, at})
	x.From = x.From[max(0, len(x.From)-maxFrom):]
}

func (x *Campaign) note(e *event.Event, line string) {
	if at := e.Time.UTC().Round(0); at.After(x.Last) {
		x.Last = at
	}
	x.Services = with(x.Services, event.Cut(e.Service, 64), 20)
	for _, t := range e.Tags {
		x.Tags = with(x.Tags, event.Cut(t, 100), 40)
	}
	x.Line = cmp.Or(x.Line, line)
}

// drop lets the campaign go that is worth least: one of few networks before one of many, then the one that was heard of
// longest ago.
func (c *Casebook) drop() {
	var old *Campaign
	for _, x := range c.camps {
		if old == nil || cmp.Or(cmp.Compare(min(x.Networks, settled), min(old.Networks, settled)), x.Last.Compare(old.Last)) < 0 {
			old = x
		}
	}
	c.remove(old)
}

func (c *Casebook) remove(x *Campaign) {
	for _, m := range x.Marks {
		delete(c.owner, m.Mark)
	}
	delete(c.camps, x.ID)
	for _, d := range c.open {
		if d.camp == x {
			d.camp, d.has = nil, map[Mark]bool{}
		}
	}
}

// forgetOpen makes room among the sessions under way: those that were quiet for longest go.
func (c *Casebook) forgetOpen(now time.Time) {
	for k, d := range c.open {
		if now.Sub(d.heard) > visitGap {
			delete(c.open, k)
		}
	}
	for k := range c.open { // a flood of connections that stay: any will do
		if len(c.open) < maxOpen*9/10 {
			break
		}
		delete(c.open, k)
	}
}

// visit follows a source from connection to connection. Of those within our site the client is ours.
func (c *Casebook) visit(e *event.Event, from netip.Prefix, within bool) {
	v := c.visits[from]
	if v != nil && e.Time.Sub(v.Last) > visitGap {
		c.leave(from, v)
		v = nil
	}
	if v == nil {
		if e.Kind == event.ConnClose {
			return
		}
		if len(c.visits) >= maxVisits {
			c.tidy(e.Time)
		}
		v = &visit{Visit: Visit{Source: from.Addr().String(), Start: e.Time.UTC().Round(0)}}
		c.visits[from] = v
	}
	if at := e.Time.UTC().Round(0); at.After(v.Last) {
		v.Last = at
	}
	v.judged = nil
	v.Services = with(v.Services, event.Cut(e.Service, 64), 20)
	if !slices.Contains(v.ids, e.Session) {
		v.Sessions++
		v.ids = append(v.ids, e.Session)
		v.ids = v.ids[max(0, len(v.ids)-maxSessions):]
	}
	agent := event.Cut(e.UserAgent, 200)
	met := slices.Contains(v.clients, agent)
	if !within {
		for _, s := range []string{e.Client, e.UserAgent} {
			v.clients = with(v.clients, event.Cut(s, 200), 8)
		}
	}
	if s, ok := e.Data["client"].(string); ok { // an MCP client says who it is
		v.clients = with(v.clients, event.Cut(s, 200), 8)
	}
	switch e.Kind {
	case event.Login:
		if !within && text(e, "device") == "" && (e.Password != "" || e.Key != "") {
			v.guesses = with(v.guesses, digest(e.User, e.Password, e.Key)[:16], 20)
		}
	case event.HTTPRequest:
		if within { // the command that asked says what there is to know
			break
		}
		v.manner.see(e)
		if v.Line == "" { // more than a scan is who has a model in it, whatever it asks for
			name := ""
			if !met { // a flood of requests has the same one each time
				name, _ = toolOf([]string{agent})
			}
			if name != "" || v.manner.markdown || v.manner.guide {
				v.Session, v.Line = e.Session, event.Cut(e.Method+" "+e.Path, 200)
			}
		}
		if v.asked < maxActs/2 {
			v.asked++
			v.keep(newAct(e, c.Names))
		}
	case "jupyter.cell", "python.code", "javascript.code":
		if e.Command != "" {
			v.Session, v.Line = e.Session, event.Cut(e.Command, 200)
			if len(v.acts)-v.asked < maxActs {
				a := newAct(e, c.Names)
				a.Cell = true
				v.keep(a)
			}
		}
	case event.Command:
		v.Commands++
		v.Session, v.Line = e.Session, event.Cut(e.Command, 200)
		if len(v.acts)-v.asked < maxActs {
			v.keep(newAct(e, c.Names))
		}
	case event.AgentSaid:
		v.Said = add(v.Said, saidIn(e), 5)
		v.Session, v.Line = e.Session, cmp.Or(v.Line, event.Cut(e.Command, 200))
	case event.BaitUsed:
		if after := number(e.Data["after_s"]); after >= 3 && after <= 900 && v.has(text(e, "taken_session")) {
			if d := time.Duration(after) * time.Second; len(v.baits) == 0 || d < v.soon {
				v.soon = d
			}
			v.baits = with(v.baits, event.Cut(text(e, "bait"), 100), 8)
		}
	case event.Prompt, event.FileUpload, event.Download, event.Forward:
		if byAgent(e) {
			break
		}
		v.Session = e.Session
		v.Line = cmp.Or(v.Line, event.Cut(cmp.Or(e.Command, e.URL, e.File), 200))
	case event.ConnClose:
		if c.Typed != nil && slices.ContainsFunc(v.acts, func(a act) bool { return a.TTY && a.Session == e.Session }) {
			v.keys.add(c.Typed(e.Session))
		}
	}
	v.Session = cmp.Or(v.Session, e.Session)
}

// number is a number in an event's data, whether it came from us or from the log.
func number(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(min(max(n, -1e15), 1e15))
	}
	return 0
}

// has reports whether a session is one of a visit.
func (v *visit) has(session string) bool { return session != "" && slices.Contains(v.ids, session) }

// keep adds an act. When a visit has said a lot, only what its acts showed is kept of the rest, and the first words.
func (v *visit) keep(a act) {
	if v.weight >= maxSaid {
		a.Command, a.made, a.gone = strings.Clone(event.Cut(a.Command, 40)), nil, nil
	}
	v.weight += len(a.Command)
	for _, l := range [][]string{a.made, a.gone} {
		for _, s := range l {
			v.weight += len(s) + 16
		}
	}
	v.acts = append(v.acts, a)
}

// verdict says who a visit was. It is worked out once, until something more happens.
func (v *visit) verdict() Verdict {
	if v.judged == nil {
		x := v.weigh()
		v.judged = &x
	}
	return *v.judged
}

func (v *visit) weigh() Verdict {
	return judge(seen{acts: v.acts, keys: v.keys, clients: v.clients, manner: v.manner, guesses: len(v.guesses), shared: v.shared, sessions: v.Sessions, baits: len(v.baits), soon: v.soon, said: v.Said})
}

// leave ends a visit. One without a command, a prompt or a file in it was a scan, and is not listed.
func (c *Casebook) leave(from netip.Prefix, v *visit) {
	delete(c.visits, from)
	if v.Line == "" {
		return
	}
	v.Verdict = v.verdict()
	c.past = append(c.past, v.Visit)
	if len(c.past) > maxVisits { // scripts are most of them, and the least worth reading about
		i := slices.IndexFunc(c.past[:maxVisits/2], func(x Visit) bool { return x.Who == Program })
		c.past = slices.Delete(c.past, max(i, 0), max(i, 0)+1)
	}
}

// tidy ends the visits that are over, and if that is not enough the quietest tenth of the rest.
func (c *Casebook) tidy(now time.Time) {
	var l []netip.Prefix
	for p, v := range c.visits {
		if now.Sub(v.Last) > visitGap {
			c.leave(p, v)
		} else {
			l = append(l, p)
		}
	}
	if len(l) < maxVisits {
		return
	}
	slices.SortFunc(l, func(a, b netip.Prefix) int { return c.visits[a].Last.Compare(c.visits[b].Last) })
	for _, p := range l[:len(l)/10] {
		c.leave(p, c.visits[p])
	}
}

// Forget lets go of what was last seen before a time.
func (c *Casebook) Forget(before time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, s := range c.seen {
		if s.last < dayOf(before) {
			delete(c.seen, k)
		}
	}
	for k, l := range c.fresh {
		c.fresh[k] = slices.DeleteFunc(l, func(s Sight) bool { return s.At.Before(before) })
	}
	c.past = slices.DeleteFunc(c.past, func(v Visit) bool { return v.Last.Before(before) })
	for _, x := range slices.Collect(maps.Values(c.camps)) {
		if x.Last.Before(before) {
			c.remove(x)
			continue
		}
		x.From = slices.DeleteFunc(x.From, func(o Origin) bool { return o.Last.Before(before) })
		x.Marks = slices.DeleteFunc(x.Marks, func(h Held) bool {
			old := h.Last.Before(before)
			if old {
				delete(c.owner, h.Mark)
			}
			return old
		})
		if len(x.Marks) == 0 {
			c.remove(x)
		}
	}
}

// About is what tells a campaign apart for a person: a command of theirs, or what they had in common first.
func (x *Campaign) About() string {
	if x.Line == "" && len(x.Marks) > 0 {
		return cmp.Or(x.Marks[0].Text, x.Marks[0].Value)
	}
	return x.Line
}

// Since is when this sensor began to know what it has seen. For a day after that everything is new.
func (c *Casebook) Since() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.since }

// New lists what was seen for the first time since a time: at most n of each kind, latest first, the kinds that say most
// at the front.
func (c *Casebook) New(since time.Time, n int) []Sight {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Sight
	for _, k := range Kinds {
		l := c.fresh[k]
		for i, had := len(l)-1, 0; i >= 0 && had < n && !l[i].At.Before(since); i-- {
			out = append(out, l[i])
			had++
		}
	}
	return out
}

// Campaigns lists those that were heard of since a time and have two sessions or more, latest first.
func (c *Casebook) Campaigns(since time.Time) []Campaign {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Campaign
	for _, x := range c.camps {
		if x.Sessions > 1 && !x.Last.Before(since) {
			out = append(out, x.copied())
		}
	}
	slices.SortFunc(out, func(a, b Campaign) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.ID, b.ID)) })
	return out
}

// everything are all campaigns, also those of one session.
func (c *Casebook) everything(since time.Time) []Campaign {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []Campaign
	for _, k := range slices.Sorted(maps.Keys(c.camps)) {
		if x := c.camps[k]; !x.Last.Before(since) {
			out = append(out, x.copied())
		}
	}
	return out
}

func (x *Campaign) copied() Campaign {
	y := *x
	y.From, y.Marks, y.Latest, y.Services, y.Tags, y.Related = slices.Clone(x.From), slices.Clone(x.Marks), slices.Clone(x.Latest), slices.Clone(x.Services), slices.Clone(x.Tags), slices.Clone(x.Related)
	return y
}

// Campaign returns one by its ID.
func (c *Casebook) Campaign(id string) (Campaign, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if x := c.camps[id]; x != nil {
		return x.copied(), true
	}
	return Campaign{}, false
}

// Of returns the ID of the campaign that a session belongs to and that others belong to as well, or nothing.
func (c *Casebook) Of(session string) string {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, x := range c.camps {
		if x.Sessions > 1 && slices.Contains(x.Latest, session) {
			return x.ID
		}
	}
	return ""
}

// Visit returns the visit that a session was part of. Keys, if given, is how its terminal is typed at so far.
func (c *Casebook) Visit(session string) (Visit, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, v := range c.visits {
		if slices.Contains(v.ids, session) {
			x := *v
			if c.Typed != nil && c.open[session] != nil {
				x.keys.add(c.Typed(session))
				x.judged = nil
			}
			x.Verdict = x.verdict()
			return x.Visit, x.Line != ""
		}
	}
	for i := len(c.past) - 1; i >= 0; i-- {
		if v := c.past[i]; v.Session == session || slices.Contains(v.ids, session) {
			return v, true
		}
	}
	return Visit{}, false
}

// Visits lists the visits since a time in which somebody did something, latest first, and how many of them were of
// each sort.
func (c *Casebook) Visits(since time.Time) (l []Visit, who map[string]int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	who = map[string]int{}
	for _, v := range c.visits {
		if v.Line != "" && !v.Last.Before(since) {
			x := v.Visit
			x.Verdict = v.verdict()
			l = append(l, x)
		}
	}
	for _, v := range c.past {
		if !v.Last.Before(since) {
			l = append(l, v)
		}
	}
	for _, v := range l {
		who[v.Who]++
	}
	slices.SortFunc(l, func(a, b Visit) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.Session, b.Session)) })
	return l, who
}

// snapshot is a Casebook on disk.
type snapshot struct {
	Version   int                `json:"version"`
	Since     time.Time          `json:"since"`
	Seen      string             `json:"seen"` // 12 bytes each: the hash, the first day and the last
	Fresh     map[string][]Sight `json:"fresh"`
	Campaigns []Campaign         `json:"campaigns"`
	Visits    []Visit            `json:"visits"`
}

// Save writes everything but the sessions under way. A visit under way is written as if it were over.
func (c *Casebook) Save(w io.Writer) error {
	x := snapshot{Version: 1, Campaigns: c.everything(time.Time{})}
	x.Visits, _ = c.Visits(time.Time{})
	slices.Reverse(x.Visits)
	c.mu.Lock()
	x.Since, x.Fresh = c.since, map[string][]Sight{}
	for k, l := range c.fresh {
		x.Fresh[k] = slices.Clone(l)
	}
	b := make([]byte, 0, 12*len(c.seen))
	for k, s := range c.seen {
		b = binary.BigEndian.AppendUint64(b, k)
		b = binary.BigEndian.AppendUint16(b, s.first)
		b = binary.BigEndian.AppendUint16(b, s.last)
	}
	c.mu.Unlock()
	x.Seen = base64.StdEncoding.EncodeToString(b)
	return json.NewEncoder(w).Encode(x)
}

// Load takes up what Save wrote. Call it before the first event.
func (c *Casebook) Load(r io.Reader) error {
	var x snapshot
	if err := json.NewDecoder(io.LimitReader(r, 128<<20)).Decode(&x); err != nil {
		return err
	}
	b, err := base64.StdEncoding.DecodeString(x.Seen)
	if err != nil || x.Version != 1 || len(b)%12 != 0 || len(b) > 12*maxSeen {
		return errors.New("evidence: not a casebook of this version")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.since = x.Since
	for ; len(b) > 0; b = b[12:] {
		c.seen[binary.BigEndian.Uint64(b)] = days{binary.BigEndian.Uint16(b[8:]), binary.BigEndian.Uint16(b[10:])}
	}
	for _, k := range Kinds {
		l := x.Fresh[k]
		c.fresh[k] = l[max(0, len(l)-maxFresh):]
	}
	for i := range x.Campaigns[:min(len(x.Campaigns), maxCampaigns)] {
		y := &x.Campaigns[i]
		c.camps[y.ID] = y
		for _, m := range y.Marks {
			c.owner[m.Mark] = y
		}
	}
	c.past = x.Visits[max(0, len(x.Visits)-maxVisits):]
	return nil
}
