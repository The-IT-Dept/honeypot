package store

import (
	"cmp"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
)

// Lists are what Stats keeps the most frequent values of.
var Lists = []string{"sources", "users", "passwords", "pairs", "keys", "commands", "prompts", "models", "urls", "paths", "agents",
	"clients", "hassh", "targets", "loot", "pools", "names", "tags"}

// Counts are the totals of some span of time.
type Counts struct {
	Events   uint64            `json:"events"`
	Kinds    map[string]uint64 `json:"kinds"`    // by event kind
	Services map[string]uint64 `json:"services"` // by service
	Nets     sketch            `json:"nets"`     // different source networks
	Top      map[string]*Top   `json:"top"`
}

func newCounts(top int) *Counts {
	c := &Counts{Kinds: map[string]uint64{}, Services: map[string]uint64{}, Top: map[string]*Top{}}
	for _, l := range Lists {
		c.Top[l] = NewTop(top)
	}
	return c
}

// Networks is about how many different source networks there were: IPv4 addresses and IPv6 /64s.
func (c *Counts) Networks() int { return c.Nets.count() }

// List returns the most frequent values of one of Lists.
func (c *Counts) List(name string, n int) []Item {
	if t := c.Top[name]; t != nil {
		return t.List(n)
	}
	return nil
}

// Sorted returns a map of counts as a list, largest first.
func Sorted(m map[string]uint64) []Item {
	var out []Item
	for k, n := range m {
		out = append(out, Item{Key: k, N: n})
	}
	slices.SortFunc(out, func(a, b Item) int { return cmp.Or(cmp.Compare(b.N, a.N), cmp.Compare(a.Key, b.Key)) })
	return out
}

// bump counts key in a map whose keys come from our own code. The bound is for the case where one does not.
func bump(m map[string]uint64, key string, n uint64) {
	if _, ok := m[key]; !ok && len(m) >= 512 {
		key = "other"
	}
	m[event.Cut(key, 64)] += n
}

func (c *Counts) merge(o *Counts) {
	c.Events += o.Events
	for k, n := range o.Kinds {
		bump(c.Kinds, k, n)
	}
	for k, n := range o.Services {
		bump(c.Services, k, n)
	}
	c.Nets.merge(o.Nets)
	for k, t := range c.Top {
		t.merge(o.Top[k])
	}
}

// Sample is a file that attackers left or used.
type Sample struct {
	SHA256  string    `json:"sha256"`
	Size    int64     `json:"size,omitempty"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	N       uint64    `json:"n"`
	Service string    `json:"service"` // of the first time, as are the next three
	Source  string    `json:"source"`
	File    string    `json:"file,omitempty"`
	URL     string    `json:"url,omitempty"`
}

const (
	hours      = 24
	maxSamples = 2000
)

// Stats is an event.Sink that counts, for all time and for each of the last 24 hours.
type Stats struct {
	mu      sync.Mutex
	size    int // of the lists for all time
	since   time.Time
	all     *Counts
	hour    map[int64]*Counts // by hour since 1970
	samples map[string]*Sample
	clients map[string]string // the client counted already, by session
}

// NewStats keeps the size most frequent values of each list for all time, and an eighth of that for each hour.
func NewStats(size int) *Stats {
	return &Stats{size: size, all: newCounts(size), hour: map[int64]*Counts{}, samples: map[string]*Sample{}, clients: map[string]string{}}
}

func hourOf(t time.Time) int64 { return t.Unix() / 3600 }

// Weight is how many occurrences an event stands for: services that see floods record only some of them.
func Weight(e event.Event) uint64 {
	switch n := e.Data["sampled"].(type) {
	case int:
		return uint64(min(max(n, 1), 1e6))
	case float64: // read back from a log
		return uint64(min(max(n, 1), 1e6))
	}
	return 1
}

// Write implements event.Sink.
func (s *Stats) Write(e event.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.since.IsZero() || e.Time.Before(s.since) {
		s.since = e.Time
	}
	c, now := hourOf(e.Time), hourOf(time.Now())
	spans := []*Counts{s.all}
	if c > now-hours && c <= now {
		h := s.hour[c]
		if h == nil {
			h = newCounts(max(s.size/8, 16))
			s.hour[c] = h
			for k := range s.hour {
				if k <= now-hours {
					delete(s.hour, k)
				}
			}
		}
		spans = append(spans, h)
	}
	var src string
	if e.SrcIP.IsValid() && !e.Unverified { // or anybody could put anybody else on the list
		src = networkOf(&e)
	}
	client, agent := e.Client, e.UserAgent
	if e.Machine != "" { // there the client is a program of ours
		client, agent = "", ""
	}
	if client != "" && e.Session != "" {
		if len(s.clients) >= 4096 {
			clear(s.clients)
		}
		if s.clients[e.Session] == client {
			client = ""
		} else {
			s.clients[e.Session] = client
		}
	}
	hassh, _ := e.Data["hassh"].(string)
	target, _ := e.Data["target"].(string)
	if target == "agent" { // of keys, for the use of which here no tunnel is needed
		target = ""
	}
	n := Weight(e)
	for _, c := range spans {
		c.Events += n
		bump(c.Kinds, string(e.Kind), n)
		if e.Service != "" {
			bump(c.Services, e.Service, n)
		}
		if src != "" {
			c.Nets.add(src)
			c.Top["sources"].Add(src, n, e.Time)
		}
		if client != "" {
			c.Top["clients"].Add(client, n, e.Time)
			c.Top["hassh"].Add(hassh, n, e.Time)
		}
		switch e.Kind {
		case event.Login:
			c.Top["users"].Add(e.User, n, e.Time)
			c.Top["keys"].Add(e.Key, n, e.Time)
			if e.Key == "" {
				pw := cmp.Or(e.Password, "(empty)")
				c.Top["passwords"].Add(pw, n, e.Time)
				c.Top["pairs"].Add(cmp.Or(e.User, "(none)")+" / "+pw, n, e.Time)
			}
		case "persistence.key":
			c.Top["keys"].Add(e.Key, n, e.Time)
		case event.Command:
			c.Top["commands"].Add(e.Command, n, e.Time)
		case event.Prompt:
			c.Top["prompts"].Add(e.Command, n, e.Time)
			asked, _ := e.Data["asked_model"].(string)
			if asked == "" {
				asked, _ = e.Data["model"].(string)
			}
			c.Top["models"].Add(asked, n, e.Time)
		case event.HTTPRequest:
			c.Top["paths"].Add(e.Path, n, e.Time)
			c.Top["agents"].Add(agent, n, e.Time)
		case event.DNSQuery:
			c.Top["names"].Add(e.Host, n, e.Time)
		case event.Download:
			c.Top["urls"].Add(e.URL, n, e.Time)
		case event.Forward:
			c.Top["targets"].Add(target, n, e.Time)
		case event.LootSent:
			place, _ := e.Data["place"].(string)
			c.Top["loot"].Add(cmp.Or(place, e.Host), n, e.Time)
		case event.Mining:
			wallet, _ := e.Data["wallet"].(string)
			pool, _ := e.Data["pool"].(string)
			c.Top["pools"].Add(strings.TrimSpace(pool+" "+wallet), n, e.Time)
		}
		for _, t := range e.Tags {
			c.Top["tags"].Add(t, n, e.Time)
		}
	}
	if len(e.SHA256) == 64 {
		s.sample(e, src)
	}
}

func (s *Stats) sample(e event.Event, src string) {
	x := s.samples[e.SHA256]
	if x == nil {
		if len(s.samples) >= maxSamples {
			var old *Sample
			for _, v := range s.samples {
				if old == nil || v.Last.Before(old.Last) {
					old = v
				}
			}
			delete(s.samples, old.SHA256)
		}
		x = &Sample{SHA256: e.SHA256, First: e.Time, Service: e.Service, Source: src, File: event.Cut(e.File, maxKey), URL: event.Cut(e.URL, maxKey)}
		s.samples[e.SHA256] = x
	}
	x.N++
	x.Size = max(x.Size, e.Size)
	x.Last = e.Time
}

// networkOf is the source of an event as people count sources: an IPv4 address or an IPv6 /64.
func networkOf(e *event.Event) string {
	return strings.TrimSuffix(svc.Source(e.SrcIP).String(), "/32")
}

// Hour is one bar of a chart.
type Hour struct {
	Start  time.Time
	Counts *Counts
}

// View is a copy of the counts at one moment.
type View struct {
	Since time.Time // when counting began
	All   *Counts
	Day   *Counts // the last 24 hours
	Hours []Hour  // 24 of them, oldest first; without lists
}

// View returns the counts, with at most n values in each list.
func (s *Stats) View(n int) View {
	s.mu.Lock()
	defer s.mu.Unlock()
	v := View{Since: s.since, All: newCounts(n), Day: newCounts(max(s.size, n))}
	v.All.merge(s.top(s.all, n))
	now := hourOf(time.Now())
	for h := now - hours + 1; h <= now; h++ {
		x := Hour{Start: time.Unix(h*3600, 0).UTC(), Counts: newCounts(0)}
		if c := s.hour[h]; c != nil {
			v.Day.merge(c)
			x.Counts.Events, x.Counts.Kinds, x.Counts.Services = c.Events, cloned(c.Kinds), cloned(c.Services)
		}
		v.Hours = append(v.Hours, x)
	}
	return v
}

// Services lists the services there have been events of, by name.
func (s *Stats) Services() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Sorted(maps.Keys(s.all.Services))
}

// top is c with only the first n of each list.
func (s *Stats) top(c *Counts, n int) *Counts {
	x := *c
	x.Top = map[string]*Top{}
	for k, t := range c.Top {
		x.Top[k] = NewTop(n)
		x.Top[k].load(t.List(n))
	}
	return &x
}

func cloned(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Forget drops from the lists and the samples what was last seen before a time. The totals stay: they say nothing of
// anybody.
func (s *Stats) Forget(before time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, t := range s.all.Top {
		t.forget(before)
	}
	for k, x := range s.samples {
		if x.Last.Before(before) {
			delete(s.samples, k)
		}
	}
}

// Samples returns the files seen, latest first.
func (s *Stats) Samples() []Sample {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Sample, 0, len(s.samples))
	for _, x := range s.samples {
		out = append(out, *x)
	}
	slices.SortFunc(out, func(a, b Sample) int { return cmp.Or(b.Last.Compare(a.Last), cmp.Compare(a.SHA256, b.SHA256)) })
	return out
}

// saved is the form of a snapshot on disk.
type saved struct {
	Version int                   `json:"version"`
	Since   time.Time             `json:"since"`
	All     savedCounts           `json:"all"`
	Hours   map[int64]savedCounts `json:"hours"`
	Samples map[string]*Sample    `json:"samples"`
}

type savedCounts struct {
	Counts
	Top map[string][]Item `json:"top"` // hides the one in Counts
}

func (c *Counts) save() savedCounts {
	out := savedCounts{Counts: Counts{Events: c.Events, Kinds: cloned(c.Kinds), Services: cloned(c.Services), Nets: slices.Clone(c.Nets)}, Top: map[string][]Item{}}
	for k, t := range c.Top {
		out.Top[k] = t.List(t.Len())
	}
	return out
}

func (x savedCounts) counts(top int) (*Counts, error) {
	c := newCounts(top)
	c.merge(&x.Counts)
	for k, l := range x.Top {
		if t := c.Top[k]; t != nil {
			t.load(l)
		}
	}
	return c, x.Nets.valid()
}

// Save writes a snapshot in one step, so a crash leaves the old one or the new one.
func (s *Stats) Save(path string) error {
	s.mu.Lock()
	x := saved{Version: 1, Since: s.since, All: s.all.save(), Hours: map[int64]savedCounts{}, Samples: map[string]*Sample{}}
	for h, c := range s.hour {
		x.Hours[h] = c.save()
	}
	for k, v := range s.samples {
		c := *v
		x.Samples[k] = &c
	}
	s.mu.Unlock()
	f, err := os.CreateTemp(filepath.Dir(path), ".stats-*") // made with mode 0600
	if err != nil {
		return err
	}
	z, _ := gzip.NewWriterLevel(f, gzip.BestSpeed)
	if err = errors.Join(json.NewEncoder(z).Encode(x), z.Close(), f.Sync(), f.Close()); err == nil {
		err = os.Rename(f.Name(), path)
	}
	if err != nil {
		_ = os.Remove(f.Name())
	}
	return err
}

// Load takes up a snapshot. Call it before the first Write. Without one the counts begin at nothing.
func (s *Stats) Load(path string) error {
	f, err := os.Open(path) //nolint:gosec // the operator's own
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	z, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	var x saved
	if err := json.NewDecoder(io.LimitReader(z, 256<<20)).Decode(&x); err != nil {
		return err
	}
	if x.Version != 1 {
		return fmt.Errorf("store: a snapshot of version %d", x.Version)
	}
	all, err := x.All.counts(s.size)
	if err != nil {
		return err
	}
	hour := map[int64]*Counts{}
	for h, c := range x.Hours {
		if h > hourOf(time.Now())-hours {
			if hour[h], err = c.counts(max(s.size/8, 16)); err != nil {
				return err
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.since, s.all, s.hour = x.Since, all, hour
	if x.Samples != nil {
		s.samples = x.Samples
	}
	return nil
}
