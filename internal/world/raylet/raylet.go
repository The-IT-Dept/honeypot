// Package raylet is what the pretend Ray cluster knows of the programs of one source: the objects that they gave it, who
// has which of its processors and GPUs, and which jobs, actors and tasks there were. Nothing in it runs anything: the
// workers are processes that the program forks, see lib/own/dist/ray.
package raylet

import (
	"context"
	"errors"
	"maps"
	"math"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	maxClusters = 256
	maxStore    = 24 << 20 // bytes of a source's objects and calls
	maxShared   = 4 << 20  // and of what other programs of it share
	maxThings   = 8192     // objects and calls
	maxRecords  = 256      // of each kind that the dashboard lists
	maxDrivers  = 64
	maxClaims   = 512
)

// ErrFull is what a source gets that keeps more than there is room for.
var ErrFull = errors.New("the object store is full")

// Cluster is the state of a source.
type Cluster struct {
	mu      sync.Mutex
	changed chan struct{} // closed when anything is different
	times   int64         // how often that was
	used    time.Time
	jobs    int
	size    int
	most    int // that size may be
	objects map[string]object
	queues  map[string][]object
	closed  map[string]bool
	total   map[string]float64
	free    map[string]float64
	gpus    []float64 // what is free of each
	claims  map[int64]claim
	next    int64
	drivers []Driver
	records map[string][]Record
}

type object struct {
	job  int
	data string
	at   time.Time
}

type claim struct {
	pid  int
	need map[string]float64
	gpus []int
}

// Driver is a program that connected to the cluster.
type Driver struct {
	Job, PID   int
	Entry      string
	Submission string // the job of the API that it belongs to
	Start, End time.Time
}

// Record is something that the state API lists: Fields is JSON.
type Record struct {
	ID, Fields string
	Job        int
}

type key struct {
	homes  weak.Pointer[vfs.Homes]
	source string
}

var clusters struct {
	sync.Mutex
	m map[key]*Cluster
}

// Of is the cluster as a source has left it, with what it has to hand out.
func Of(homes *vfs.Homes, source string, total map[string]float64) *Cluster {
	return of(key{weak.Make(homes), source}, total, maxStore)
}

// Shared is where programs of a source meet that have nothing to do with Ray: the ranks of a training with PyTorch.
func Shared(homes *vfs.Homes, source string) *Cluster {
	return of(key{weak.Make(homes), source + " shared"}, nil, maxShared)
}

func of(k key, total map[string]float64, most int) *Cluster {
	clusters.Lock()
	defer clusters.Unlock()
	c := clusters.m[k]
	if c == nil {
		if clusters.m == nil {
			clusters.m = map[key]*Cluster{}
		}
		for len(clusters.m) >= maxClusters {
			var old key
			for k, x := range clusters.m {
				if o := clusters.m[old]; o == nil || x.last().Before(o.last()) {
					old = k
				}
			}
			delete(clusters.m, old)
		}
		c = New(total)
		c.most = most
		clusters.m[k] = c
	}
	c.mu.Lock()
	c.used = time.Now()
	c.mu.Unlock()
	return c
}

func (c *Cluster) last() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.used }

// New is a cluster that only the program which started it knows.
func New(total map[string]float64) *Cluster {
	c := &Cluster{most: maxStore, changed: make(chan struct{}), used: time.Now(), jobs: 1, total: total, free: maps.Clone(total), objects: map[string]object{}, queues: map[string][]object{}, closed: map[string]bool{}, claims: map[int64]claim{}, records: map[string][]Record{}}
	for range int(total["GPU"]) {
		c.gpus = append(c.gpus, 1)
	}
	return c
}

// tell wakes those who wait. c.mu is held.
func (c *Cluster) tell() {
	c.times++
	close(c.changed)
	c.changed = make(chan struct{})
}

// Wake is for those who wait for something else than what is here.
func (c *Cluster) Wake() { c.mu.Lock(); defer c.mu.Unlock(); c.tell() }

// until waits for ok, which is called with c.mu held, and reports whether it came true. A wait below 0 has no end.
func (c *Cluster) until(ctx context.Context, wait time.Duration, ok func() bool) bool {
	var over <-chan time.Time
	if wait >= 0 {
		t := time.NewTimer(wait)
		defer t.Stop()
		over = t.C
	}
	for {
		c.mu.Lock()
		done, changed := ok(), c.changed
		c.mu.Unlock()
		if done {
			return true
		}
		select {
		case <-changed:
		case <-over:
			return false
		case <-ctx.Done():
			return false
		}
	}
}

func (c *Cluster) things() int {
	n := len(c.objects)
	for _, q := range c.queues {
		n += len(q)
	}
	return n
}

func (c *Cluster) room(n int) error {
	full := func() bool { return c.size+n > c.most || c.things() >= maxThings }
	if c.most == maxShared && full() { // of those who left without a word
		for id, o := range c.objects {
			if time.Since(o.at) > 5*time.Minute {
				c.size -= len(o.data) + len(id)
				delete(c.objects, id)
			}
		}
	}
	if full() {
		return ErrFull
	}
	c.size += n
	return nil
}

// Put keeps an object.
func (c *Cluster) Put(job int, id, data string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if old, ok := c.objects[id]; ok {
		c.size -= len(old.data) + len(id)
		delete(c.objects, id)
	}
	if err := c.room(len(data) + len(id)); err != nil {
		return err
	}
	c.objects[id] = object{job, data, time.Now()}
	c.tell()
	return nil
}

// Get is an object, or false.
func (c *Cluster) Get(id string) (string, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	o, ok := c.objects[id]
	return o.data, ok
}

// Drop forgets objects.
func (c *Cluster) Drop(ids []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, id := range ids {
		if o, ok := c.objects[id]; ok {
			c.size -= len(o.data) + len(id)
			delete(c.objects, id)
		}
	}
}

// Wait waits until n of some objects are there, and says which are.
func (c *Cluster) Wait(ctx context.Context, ids []string, n int, wait time.Duration) (there []string) {
	c.until(ctx, wait, func() bool {
		there = there[:0]
		for _, id := range ids {
			if _, ok := c.objects[id]; ok {
				there = append(there, id)
			}
		}
		return len(there) >= n
	})
	return there
}

// Push puts something at the end of a queue, unless that is closed.
func (c *Cluster) Push(job int, queue, data string) (open bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed[queue] {
		return false, nil
	}
	if err := c.room(len(data)); err != nil {
		return true, err
	}
	c.queues[queue] = append(c.queues[queue], object{job, data, time.Now()})
	c.tell()
	return true, nil
}

// Pop takes the first of a queue. open is false when it is closed and nothing is left.
func (c *Cluster) Pop(ctx context.Context, queue string, wait time.Duration) (data string, ok, open bool) {
	open = true
	c.until(ctx, wait, func() bool {
		q := c.queues[queue]
		if len(q) == 0 {
			open = !c.closed[queue]
			return !open
		}
		data, ok = q[0].data, true
		c.size -= len(data)
		if c.queues[queue] = q[1:]; len(q) == 1 {
			delete(c.queues, queue)
		}
		return true
	})
	return data, ok, open
}

// Close ends a queue: nobody can put anything there any more. What was left there is given back.
func (c *Cluster) Close(queue string) (left []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, o := range c.queues[queue] {
		left = append(left, o.data)
		c.size -= len(o.data)
	}
	delete(c.queues, queue)
	if len(c.closed) < maxThings {
		c.closed[queue] = true
	}
	c.tell()
	return left
}

const small = 1e-9

// Fits reports whether the cluster would have enough for need if nobody else had any of it.
func (c *Cluster) Fits(need map[string]float64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	for k, n := range need {
		if n > c.total[k]+small {
			return false
		}
	}
	return true
}

// Take gives process pid what it needs, if it is free: a number to give it back by, and which GPUs.
func (c *Cluster) Take(pid int, need map[string]float64) (id int64, gpus []int, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.claims) >= maxClaims {
		return 0, nil, false
	}
	for k, n := range need {
		if n > c.free[k]+small {
			return 0, nil, false
		}
	}
	part := need["GPU"]
	if part > 0 && part < 1 { // several may share one
		i := slices.IndexFunc(c.gpus, func(f float64) bool { return f >= part-small && f < 1 })
		if i < 0 {
			i = slices.Index(c.gpus, 1)
		}
		if i < 0 {
			return 0, nil, false
		}
		gpus = []int{i}
	} else {
		for i, f := range c.gpus {
			if len(gpus) < int(math.Ceil(part-small)) && f == 1 {
				gpus = append(gpus, i)
			}
		}
		if len(gpus) < int(math.Ceil(part-small)) {
			return 0, nil, false
		}
		part = 1
	}
	for _, i := range gpus {
		c.gpus[i] -= part
	}
	for k, n := range need {
		c.free[k] -= n
	}
	c.next++
	c.claims[c.next] = claim{pid, maps.Clone(need), gpus}
	return c.next, gpus, true
}

// Belong says that process pid has what was taken.
func (c *Cluster) Belong(id int64, pid int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if x, ok := c.claims[id]; ok {
		x.pid = pid
		c.claims[id] = x
	}
}

// Give is the end of a Take.
func (c *Cluster) Give(id int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.give(id)
}

func (c *Cluster) give(id int64) {
	x, ok := c.claims[id]
	if !ok {
		return
	}
	delete(c.claims, id)
	part := x.need["GPU"]
	if part >= 1 {
		part = 1
	}
	for _, i := range x.gpus {
		if c.gpus[i] += part; c.gpus[i] > 1-small {
			c.gpus[i] = 1
		}
	}
	for k, n := range x.need {
		if c.free[k] += n; math.Abs(c.free[k]-c.total[k]) < small {
			c.free[k] = c.total[k]
		}
	}
	c.tell()
}

// Reclaim takes back what processes have that are not there any more, and ends the drivers among them.
func (c *Cluster) Reclaim(alive func(pid int) bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for id, x := range c.claims {
		if !alive(x.pid) {
			c.give(id)
		}
	}
	for i := range c.drivers {
		if d := &c.drivers[i]; d.End.IsZero() && !alive(d.PID) {
			c.end(d, time.Now())
		}
	}
}

// Changed waits until something is different from the time that since was the answer, or for a while.
func (c *Cluster) Changed(ctx context.Context, since int64, wait time.Duration) (times int64) {
	c.until(ctx, wait, func() bool { times = c.times; return times != since })
	return times
}

// Total is all that there is to have, and Free what nobody has.
func (c *Cluster) Total() map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.total)
}

func (c *Cluster) Free() map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return maps.Clone(c.free)
}

// Join is a new driver. Its number is that of its job in Ray's own count.
func (c *Cluster) Join(pid int, entry, submission string, now time.Time) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.jobs++
	if len(c.drivers) >= maxDrivers {
		c.drivers = slices.Delete(c.drivers, 0, 1)
	}
	c.drivers = append(c.drivers, Driver{Job: c.jobs, PID: pid, Entry: entry, Submission: submission, Start: now})
	return c.jobs
}

// Leave is its end. Its objects go with it.
func (c *Cluster) Leave(job int, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for i := range c.drivers {
		if c.drivers[i].Job == job {
			c.end(&c.drivers[i], now)
		}
	}
}

func (c *Cluster) end(d *Driver, now time.Time) {
	if !d.End.IsZero() {
		return
	}
	d.End = now
	for id, o := range c.objects {
		if o.job == d.Job {
			c.size -= len(o.data) + len(id)
			delete(c.objects, id)
		}
	}
	for k, q := range c.queues {
		q = slices.DeleteFunc(slices.Clone(q), func(o object) bool {
			if o.job == d.Job {
				c.size -= len(o.data)
			}
			return o.job == d.Job
		})
		if c.queues[k] = q; len(q) == 0 {
			delete(c.queues, k)
		}
	}
	c.tell()
}

// Drivers lists them, the first that came first.
func (c *Cluster) Drivers() []Driver {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.drivers)
}

// Note keeps what the state API says of something: kind is "actor", "task" or "placement_group". fields is JSON.
func (c *Cluster) Note(job int, kind, id, fields string) {
	if len(fields) > 8<<10 || len(id) > 200 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l := c.records[kind]
	if i := slices.IndexFunc(l, func(r Record) bool { return r.ID == id }); i >= 0 {
		l[i].Fields = fields
		return
	}
	if len(l) >= maxRecords {
		l = slices.Delete(l, 0, 1)
	}
	c.records[kind] = append(l, Record{id, fields, job})
}

// Noted lists what Note was told.
func (c *Cluster) Noted(kind string) []Record {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.records[kind])
}

// Claims says who has something, for the dashboard: what, by process.
func (c *Cluster) Claims() map[int]map[string]float64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	out := map[int]map[string]float64{}
	for _, x := range c.claims {
		if out[x.pid] == nil {
			out[x.pid] = map[string]float64{}
		}
		for k, n := range x.need {
			out[x.pid][k] += n
		}
	}
	return out
}

// Names are the resources in the order in which ray status lists them.
func Names(m map[string]float64) []string {
	l := slices.Collect(maps.Keys(m))
	sort.Slice(l, func(i, j int) bool {
		a, b := l[i], l[j]
		if x, y := strings.ToUpper(a[:1]) == a[:1], strings.ToUpper(b[:1]) == b[:1]; x != y {
			return x
		}
		return a < b
	})
	return l
}
