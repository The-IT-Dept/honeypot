// Package bait follows the pretend credentials that lie about on the machine: who was shown one, and who came back with
// it. None of them works anywhere else, and nobody has one who was not here before, or who was not told by somebody that
// was. So one that comes in is the surest sign there is that two visits belong together.
package bait

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/source"
)

// Item is a pretend credential.
type Item struct {
	Name  string // for people: "database password"
	Value string // the credential itself, or enough of it to know it by
	Key   string // the fingerprint, for the private half of an SSH key
}

// Paper begins the names of what is only a text to read. Whoever is shown one is noted like a taker of a credential, but
// saying its number is no use of it.
const Paper = "document "

var lists []func(*identity.Machine) []Item

// Register adds credentials to those that are followed. Call it from init.
func Register(f func(*identity.Machine) []Item) { lists = append(lists, f) }

// Of are the credentials of a machine.
func Of(m *identity.Machine) (l []Item) {
	for _, f := range lists {
		l = append(l, f(m)...)
	}
	return l
}

// How much is held.
const (
	shortest  = 10     // characters of a credential that is looked for
	maxTakers = 300    // of each credential, the latest
	maxKnown  = 5_000  // sources of each that are counted
	maxTold   = 10_000 // uses remembered, so that each is told of once in a while
	tellEach  = time.Hour
	keep      = 60 * 24 * time.Hour // as long as what visitors change on the machine
)

// Taking is one time that a source was shown a credential.
type Taking struct {
	From    netip.Addr `json:"from"`
	Session string     `json:"session"`
	Service string     `json:"service"`
	Where   string     `json:"where,omitempty"` // what they asked for: a path, a command
	At      time.Time  `json:"at"`
}

// taken is what is known of one credential.
type taken struct {
	Last []Taking `json:"last"`
	N    int      `json:"n"` // sources

	known map[netip.Prefix]bool
}

// Ledger knows who was shown what. It is safe for concurrent use, and a nil one knows of nothing.
type Ledger struct {
	items []Item
	find  matcher

	mu    sync.Mutex
	by    map[string]*taken // by the name of the credential
	told  map[use]time.Time
	typed map[use]bool // who has said which himself
}

type use struct {
	name, service string
	from          netip.Prefix
}

// New makes a Ledger for these credentials. Each is also looked for in base 64, the form in which a secret of Kubernetes
// or a login of a registry has it.
func New(items []Item) *Ledger {
	l := &Ledger{by: map[string]*taken{}, told: map[use]time.Time{}, typed: map[use]bool{}}
	for _, x := range items {
		if len(x.Value) < shortest || slices.ContainsFunc(l.items, func(y Item) bool { return y.Value == x.Value }) {
			continue
		}
		l.items = append(l.items, x)
		l.find.add(x.Value, x.Name)
		l.find.add(strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(x.Value)), "="), x.Name)
	}
	return l
}

// Passwords are those of the credentials that somebody would type, rather than give to a program.
func (l *Ledger) Passwords() (out []string) {
	if l == nil {
		return nil
	}
	had := ""
	for _, x := range l.items { // a second one of the same name is another form of it
		if strings.HasSuffix(x.Name, "password") && x.Name != had {
			out = append(out, x.Value)
		}
		had = x.Name
	}
	return out
}

// Took notes that a source was shown credentials.
func (l *Ledger) Took(names []string, t Taking) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, n := range names {
		x := l.by[n]
		if x == nil {
			x = &taken{}
			l.by[n] = x
		}
		x.take(t)
	}
}

func (x *taken) take(t Taking) {
	if x.known == nil {
		x.known = map[netip.Prefix]bool{}
	}
	if p := source.Of(t.From); !x.known[p] && len(x.known) < maxKnown {
		x.known[p] = true
		x.N++
	}
	from, n := source.Of(t.From), 0
	x.Last = slices.DeleteFunc(x.Last, func(o Taking) bool { // of one source the first and the latest, or it pushes the others out
		if source.Of(o.From) == from {
			n++
		}
		return n > 1 && source.Of(o.From) == from
	})
	x.Last = append(x.Last, t)
	x.Last = x.Last[max(0, len(x.Last)-maxTakers):]
}

// Use is a credential that came back.
type Use struct {
	Name string
	Taking
	How   string        // why Taking is thought to be where it was had from
	After time.Duration // since then
	N     int           // sources that were shown it
}

// Why a source is thought to be the one that a credential was had from.
const (
	byLast  = "it is the last that was shown it"
	byAlone = "nobody else was shown it"
	byNear  = "it is a neighbour of that address"
	bySame  = "it is the same address"
	byNone  = "nobody is known to have been shown it"
	byFile  = "it used it from its file here"
)

// Used says where a source has a credential from, most likely. ok is false when that was told not long ago.
func (l *Ledger) Used(name, service string, from netip.Addr, now time.Time) (u Use, ok bool) {
	return l.used(name, service, from, now, "")
}

// used is Used for a credential that came of what the visitor was running here: "ssh -i FILE" uses a key that he has
// never seen, and has from nobody.
func (l *Ledger) used(name, service string, from netip.Addr, now time.Time, within string) (u Use, ok bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	k := use{name, service, source.Of(from)}
	if t, had := l.told[k]; had && now.Sub(t) < tellEach {
		return Use{}, false
	}
	if len(l.told) >= maxTold {
		clear(l.told)
	}
	l.told[k] = now
	u = Use{Name: name, How: byNone}
	x := l.by[name]
	if within != "" && !l.typed[use{name: name, from: source.Of(from)}] && (x == nil || !x.known[source.Of(from)]) {
		u.How, u.Where = byFile, within
		if x != nil {
			u.N = x.N
		}
		return u, true
	}
	if x == nil || len(x.Last) == 0 {
		return u, true
	}
	u.N = x.N
	best := 0
	for _, t := range x.Last { // the latest of those that fit best
		if best == 4 && now.Sub(t.At) < echo { // it is what he is typing now, which his terminal shows him
			continue
		}
		fit, how := 1, byLast
		switch {
		case source.Of(t.From) == source.Of(from):
			fit, how = 4, bySame
		case near(t.From) == near(from):
			fit, how = 3, byNear
		case x.N == 1:
			fit, how = 2, byAlone
		}
		if fit >= best && !t.At.After(now) {
			best, u.Taking, u.How, u.After = fit, t, how, now.Sub(t.At)
		}
	}
	return u, true
}

// echo is how long a line is under way from the keyboard, about, and too short for anybody to read a credential and use
// it.
const echo = 3 * time.Second

// near is the network of a from which one party comes with several addresses.
func near(a netip.Addr) netip.Prefix {
	if a = a.Unmap(); a.Is4() {
		p, _ := a.Prefix(24)
		return p
	}
	return source.Wide(a)
}

// Taker is the source that from has the private half with this fingerprint from, if there are only few that it can be, or
// one that is its neighbour. One that was shown it itself has it from nobody.
func (l *Ledger) Taker(from netip.Addr, fingerprint string) (netip.Prefix, bool) {
	name := l.KeyOf(fingerprint)
	if name == "" {
		return netip.Prefix{}, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	x := l.by[name]
	if x == nil {
		return netip.Prefix{}, false
	}
	var last, close netip.Prefix
	for _, t := range x.Last {
		switch p := source.Of(t.From); {
		case p == source.Of(from):
			return netip.Prefix{}, false
		case near(t.From) == near(from):
			close = p
		default:
			last = p
		}
	}
	if close.IsValid() {
		return close, true
	}
	return last, last.IsValid() && x.N <= fewTakers
}

const fewTakers = 3

// Sure reports whether the use shows that the two are one party or in touch with each other, and not only that somebody
// was shown it last.
func (u Use) Sure() bool { return u.How != byLast && u.How != byNone }

// In are the names of the credentials in a text.
func (l *Ledger) In(text []byte) []string {
	if l == nil {
		return nil
	}
	return in(&l.find, text, nil)
}

// KeyOf is the name of the credential whose fingerprint that is, or nothing.
func (l *Ledger) KeyOf(fingerprint string) string {
	if l == nil || fingerprint == "" {
		return ""
	}
	for _, x := range l.items {
		if x.Key == fingerprint {
			return x.Name
		}
	}
	return ""
}

// Keeper is what the Ledger is kept in from one run to the next: svc.Shelf.
type Keeper interface {
	Load(key string) []byte
	Save(key string, b []byte)
}

const file = "taken"

// Keep loads what an earlier run saved.
func (l *Ledger) Keep(k Keeper) {
	var by map[string]*taken
	if l == nil {
		return
	}
	if json.Unmarshal(k.Load(file), &by) != nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for n, x := range by {
		if x == nil || !slices.ContainsFunc(l.items, func(i Item) bool { return i.Name == n }) {
			continue
		}
		y, had := &taken{}, x.N
		for _, t := range x.Last[max(0, len(x.Last)-maxTakers):] {
			if t.From.IsValid() && time.Since(t.At) < keep {
				y.take(t)
			}
		}
		if len(y.Last) > 0 {
			y.N = max(y.N, min(had, maxKnown)) // of the others only the number was written down
			l.by[n] = y
		}
	}
}

// Save writes down who was shown what, but not the credentials.
func (l *Ledger) Save(k Keeper) {
	l.mu.Lock()
	b, err := json.Marshal(l.by)
	l.mu.Unlock()
	if err == nil {
		k.Save(file, b)
	}
}

// Forget lets go of what was before a time.
func (l *Ledger) Forget(before time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for n, x := range l.by {
		if x.Last = slices.DeleteFunc(x.Last, func(t Taking) bool { return t.At.Before(before) }); len(x.Last) == 0 {
			delete(l.by, n)
		}
	}
}

// Tap looks for credentials in a stream that comes in pieces. The zero value is ready.
type Tap struct {
	held []byte // the end of what came, in which one may have begun
	n    int
}

// maxTapped is how much of a stream is looked at.
const maxTapped = 8 << 20

// See returns the names of those that p completes, or that it has said of an earlier piece already.
func (t *Tap) See(l *Ledger, p []byte) []string {
	if l == nil || t.n >= maxTapped || len(p) == 0 {
		return nil
	}
	p = p[:min(len(p), maxTapped-t.n)]
	t.n += len(p)
	var out []string
	most := l.find.longest - 1
	if len(t.held) > 0 {
		b := append(t.held, p[:min(len(p), most)]...)
		out = in(&l.find, b, out)
		t.held = b
	}
	out = in(&l.find, p, out)
	if len(p) >= most {
		t.held = append(t.held[:0], p[len(p)-most:]...)
	} else if t.held = append(t.held[:max(0, len(t.held)-min(len(p), most))], p...); len(t.held) > most {
		t.held = append(t.held[:0], t.held[len(t.held)-most:]...)
	}
	return out
}

// Next begins another answer: nothing in it goes on from the one before.
func (t *Tap) Next() { t.held = t.held[:0] }

// matcher finds any of some texts in one pass.
type matcher struct {
	first   [1 << 13]bool // hashes of the first four bytes of each
	texts   map[[4]byte][]entry
	longest int
}

type entry struct{ text, name string }

func hash4(a, b, c, d byte) uint32 {
	return (uint32(a) | uint32(b)<<8 | uint32(c)<<16 | uint32(d)<<24) * 2654435761 >> 19
}

func (m *matcher) add(text, name string) {
	if m.texts == nil {
		m.texts = map[[4]byte][]entry{}
	}
	k := [4]byte([]byte(text))
	m.first[hash4(k[0], k[1], k[2], k[3])] = true
	m.texts[k] = append(m.texts[k], entry{text, name})
	m.longest = max(m.longest, len(text))
	slices.SortFunc(m.texts[k], func(a, b entry) int { return cmp.Compare(len(b.text), len(a.text)) })
}

// in adds to out the names of those in b that are not there yet.
func in[T string | []byte](m *matcher, b T, out []string) []string {
	for i := 0; i+4 <= len(b); i++ {
		if !m.first[hash4(b[i], b[i+1], b[i+2], b[i+3])] {
			continue
		}
		for _, x := range m.texts[[4]byte{b[i], b[i+1], b[i+2], b[i+3]}] {
			if len(b)-i >= len(x.text) && string(b[i:i+len(x.text)]) == x.text && !slices.Contains(out, x.name) {
				out = append(out, x.name)
			}
		}
	}
	return out
}
