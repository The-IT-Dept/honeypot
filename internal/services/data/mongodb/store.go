package mongodb

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/story"
)

// collection is a list of documents. They are never changed, only replaced.
type collection struct {
	docs    []doc
	size    int // of all of them
	base    bool
	options doc
	indexes []doc     // besides _id_
	unique  []*unique // see uniques
}

type database map[string]*collection

// store is what one source sees.
type store struct {
	mu      sync.Mutex
	q       *wire.Quota
	base    map[string]database
	dbs     map[string]database
	users   *wire.Accounts
	cursors map[int64]*open
}

const (
	maxDBs   = 64
	maxColls = 128
)

// newID makes an ObjectId from the seed.
func newID(m *identity.Machine, label string, at time.Time) oid {
	var o oid
	b, _ := hex.DecodeString(fmt.Sprintf("%08x", uint32(at.Unix())) + m.Seed.Hex("mongo/process", 10) + m.Seed.Hex("mongo/"+label, 6))
	copy(o[:], b)
	return o
}

// company returns a function that gives the made-up company's part of its data that is in MongoDB: what its assistants
// were asked, and the documents they looked in. It moves on with the clock.
func company(m *identity.Machine) func() map[string]database {
	var mu sync.Mutex
	var made time.Time
	var dbs map[string]database
	return func() map[string]database {
		mu.Lock()
		defer mu.Unlock()
		if now := time.Now().UTC(); now.Sub(made) > time.Hour {
			dbs, made = demo(m, now), now
		}
		return dbs
	}
}

var (
	asks    = strings.Fields("summarise explain rewrite compare check translate shorten")
	things  = []string{"the last incident review", "our leave policy", "the cooling runbook", "this contract clause", "the Q3 capacity plan", "a failed evaluation run", "the vendor quote", "the onboarding checklist", "the network diagram notes", "yesterday's stand-up", "the checkpoint naming scheme", "a customer complaint"}
	answers = []string{"Here is a short version with the three points that matter.", "I found two passages that cover this. The newer one replaces the older.", "The document does not say. The closest section is the one on escalation.", "In short: yes, but only after sign-off from the team lead.", "The figures differ because one table counts nodes and the other counts GPUs.", "Done. I kept the headings and cut the repetition."}
	subject = []string{"Capacity review", "Escalation path", "Rack power budget", "Data retention", "Model release notes", "Leave and travel", "Backup rotation", "Vendor contacts", "Incident review", "Evaluation protocol", "Labelling guide", "Access requests"}
	bodies  = []string{"Requests go to the team lead, who answers within two working days.", "Nightly copies are kept for a month and the last of each month for a year.", "A run that fails twice is taken out of the queue until somebody has looked at it.", "Each row is fed from two sides; do not load either past sixty percent.", "Numbers in the table are averages over the last three releases.", "Changes are announced a week ahead, except for security fixes.", "Take the draft from the shared folder and do not mail copies.", "Ask before moving anything that has a red tag."}
)

func demo(m *identity.Machine, now time.Time) map[string]database {
	st := m.Story
	since := sqldb.Began(m)
	chats, feedback, docs, chunks := &collection{base: true}, &collection{base: true}, &collection{base: true}, &collection{base: true}
	add := func(c *collection, d doc) {
		c.docs = append(c.docs, d)
		n, _ := size(d, maxDocument)
		c.size += n
	}
	who := func(r sqldb.Dice) string {
		if r.IntN(3) == 0 {
			return st.People[r.IntN(len(st.People))].Login
		}
		_, login := r.Person()
		return login
	}
	sqldb.Each(m, "mongo/chat", since, 7*time.Hour, 500, now, func(k int, at time.Time, r sqldb.Dice) {
		id, user := newID(m, fmt.Sprint("chat", k), at), who(r)
		var l array
		when := at
		for range 1 + r.IntN(3) {
			l = append(l, doc{{"role", "user"}, {"content", "Can you " + r.Pick(asks...) + " " + r.Pick(things...) + "?"}, {"ts", when}})
			when = when.Add(time.Duration(2+r.IntN(20)) * time.Second)
			l = append(l, doc{{"role", "assistant"}, {"content", r.Pick(answers...)}, {"ts", when}})
			when = when.Add(time.Duration(10+r.IntN(300)) * time.Second)
		}
		add(chats, doc{{"_id", id}, {"user", user + "@" + st.Domain}, {"model", st.Model(r.IntN(4))}, {"messages", l}, {"tokens", doc{{"prompt", int32(200 + r.IntN(4000))}, {"completion", int32(40 + r.IntN(900))}}}, {"createdAt", at}, {"updatedAt", when}})
		if r.IntN(4) == 0 {
			add(feedback, doc{{"_id", newID(m, fmt.Sprint("feedback", k), when)}, {"conversation", id}, {"rating", int32(1 + r.IntN(5))}, {"createdAt", when}})
		}
	})
	sqldb.Each(m, "mongo/doc", since, 53*time.Hour, 300, now, func(k int, at time.Time, r sqldb.Dice) {
		id := newID(m, fmt.Sprint("doc", k), at)
		n := 2 + r.IntN(4)
		add(docs, doc{{"_id", id}, {"title", r.Pick(subject...) + " " + at.Format("2006-01")}, {"owner", who(r)}, {"source", r.Pick("wiki", "drive", "upload", "mail")}, {"sha256", r.Letters(64, sqldb.HexDigits)}, {"chunks", int32(n)}, {"indexed", r.IntN(12) > 0}, {"createdAt", at}})
		for i := range n {
			add(chunks, doc{{"_id", newID(m, fmt.Sprint("chunk", k, ".", i), at)}, {"document", id}, {"n", int32(i)}, {"text", r.Pick(bodies...) + " " + r.Pick(bodies...)}, {"model", "bge-m3"}})
		}
	})
	version := &collection{base: true}
	add(version, doc{{"_id", "featureCompatibilityVersion"}, {"version", "7.0"}})
	started := &collection{base: true}
	add(started, doc{{"_id", m.Hostname + "-" + fmt.Sprint(m.Boot.UnixMilli())}, {"hostname", m.Hostname}, {"startTime", m.Boot.Add(46 * time.Second).UTC()}, {"startTimeLocal", m.Boot.Add(46 * time.Second).UTC().Format("Mon Jan _2 15:04:05.000")}})
	return map[string]database{"admin": {"system.version": version}, "config": {"system.sessions": {base: true}}, "local": {"startup_log": started},
		st.Name(story.Database, "chats"): {st.Name(story.Table, "chats"): chats, "feedback": feedback}, st.Name(story.Database, "documents"): {st.Name(story.Table, "documents"): docs, "chunks": chunks}}
}

func newStore(base map[string]database, q *wire.Quota) *store {
	s := &store{q: q, base: base, dbs: map[string]database{}, users: wire.NewAccounts(nil, q), cursors: map[int64]*open{}}
	for n, d := range base {
		s.dbs[n] = database{}
		for k, c := range d {
			u := *c
			s.dbs[n][k] = &u
		}
	}
	return s
}

func (s *store) coll(db, name string) *collection { return s.dbs[db][name] }

// open returns a collection that something is to be stored in, making it and its database if need be.
func (s *store) open(db, name string) *collection {
	if c := s.coll(db, name); c != nil {
		return c
	}
	if db == "" || name == "" || len(db) > 63 || len(name) > 255 || s.dbs[db] == nil && len(s.dbs) >= maxDBs || len(s.dbs[db]) >= maxColls || !s.q.Add(256) {
		return nil
	}
	if s.dbs[db] == nil {
		s.dbs[strings.Clone(db)] = database{}
	}
	c := &collection{}
	s.dbs[db][strings.Clone(name)] = c
	return c
}

// weigh is what a document takes, in memory and not on the wire.
func weigh(d doc) int {
	n, fields := size(d, 4*maxDocument)
	return n + 48*fields
}

// own makes a collection the source's own, which counts against its room from then on.
func (s *store) own(c *collection) bool {
	if !c.base {
		return true
	}
	n := 0
	for _, d := range c.docs {
		n += weigh(d)
	}
	if !s.q.Add(n) {
		return false
	}
	c.docs, c.size, c.base = slices.Clone(c.docs), n, false
	return true
}

// key is what makes two _id the same.
func key(id any) string {
	if n, ok := number(id); ok {
		id = n
	}
	b := put(nil, "", id)
	if len(b) > 64 {
		h := sha256.Sum256(b)
		b = h[:]
	}
	return string(b)
}

// add puts in a document of which nothing need be checked.
func (s *store) add(c *collection, d doc) bool {
	n := weigh(d)
	if !s.own(c) || !s.q.Add(n) {
		return false
	}
	c.docs, c.size, c.unique = append(c.docs, d), c.size+n, nil
	return true
}

// remove takes out the documents that gone says are, and returns how many those were.
func (s *store) remove(c *collection, gone func(doc) bool) int {
	var out, keep []doc
	for _, d := range c.docs {
		if gone(d) {
			out = append(out, d)
			continue
		}
		keep = append(keep, d)
	}
	if len(out) == 0 {
		return 0
	}
	if c.base { // whose part of the company's documents is small
		c.docs, c.size, c.base, c.unique = keep, 0, false, nil
		for _, d := range keep {
			c.size += weigh(d)
		}
		s.q.Add(c.size)
		return len(out)
	}
	n := 0
	for _, d := range out {
		n += weigh(d)
		for i, u := range c.uniques() {
			k, _ := u.of(d)
			if i > 0 {
				n += perKey * len(k.of)
			}
			for name := range k.of {
				delete(u.keys, name)
			}
		}
	}
	c.docs, c.size = keep, c.size-n
	s.q.Add(-n)
	return len(out)
}

func (s *store) drop(db, name string) {
	if c := s.coll(db, name); c != nil {
		if s.q.Add(0); !c.base {
			s.q.Add(-c.size)
		}
		if delete(s.dbs[db], name); len(s.dbs[db]) == 0 {
			delete(s.dbs, db)
		}
	}
}

func names[T any](m map[string]T) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// Save implements wire.Kept. What nobody changed is only named.
func (s *store) Save() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	dbs := doc{}
	for _, n := range names(s.dbs) {
		colls := doc{}
		for _, k := range names(s.dbs[n]) {
			c := s.dbs[n][k]
			if c.base {
				colls = append(colls, field{k, nil})
				continue
			}
			l, ix := make(array, len(c.docs)), make(array, len(c.indexes))
			for i, d := range c.docs {
				l[i] = d
			}
			for i, d := range c.indexes {
				ix[i] = d
			}
			colls = append(colls, field{k, doc{{"docs", l}, {"indexes", ix}, {"options", c.options}}})
		}
		dbs = append(dbs, field{n, colls})
	}
	return doc{{"dbs", dbs}, {"users", string(s.users.Save())}}.append(nil)
}

// Load implements wire.Kept.
func (s *store) Load(b []byte) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, _, err := (&decoder{left: 4_000_000, deep: 2 * maxNesting}).doc(b, 0)
	if err != nil {
		return
	}
	dbs, _ := all.get("dbs").(doc)
	s.dbs = map[string]database{}
	for _, d := range dbs {
		colls, _ := d.v.(doc)
		for _, f := range colls {
			o, ok := f.v.(doc)
			if !ok {
				if c := s.base[d.k][f.k]; c != nil {
					if s.dbs[d.k] == nil {
						s.dbs[d.k] = database{}
					}
					u := *c
					s.dbs[d.k][f.k] = &u
				}
				continue
			}
			c := s.open(d.k, f.k)
			if c == nil {
				continue
			}
			c.base = false
			docs, _ := o.get("docs").(array)
			for _, v := range docs {
				if x, ok := v.(doc); ok && !s.add(c, x) {
					break
				}
			}
			if v, _ := o.get("options").(doc); weigh(v) <= maxOptions {
				c.options = v
			}
			ix, _ := o.get("indexes").(array)
			for _, v := range ix[:min(len(ix), maxIndexes)] {
				if x, ok := v.(doc); ok {
					_ = s.index(newSearch(context.Background()), "", c, x)
				}
			}
		}
	}
	s.users.Load([]byte(all.str("users")))
}

// arith gives a result the type that sums of the operands have.
func arith(r float64, in ...any) any {
	wide := math.Abs(r) >= 1<<31
	for _, v := range in {
		switch v.(type) {
		case float64:
			return r
		case int64:
			wide = true
		}
	}
	if r != math.Trunc(r) || math.Abs(r) >= 1<<63 {
		return r
	}
	if wide {
		return int64(r)
	}
	return int32(r)
}
