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
	"sync"
	"sync/atomic"
	"time"
	"weak"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	maxClusters = 2048
	maxStore    = 24 << 20 // bytes of a source's objects and calls
	maxShared   = 4 << 20  // and of what other programs of it share
	maxThings   = 8192     // objects and calls
	maxRecords  = 256      // of each kind that the dashboard lists
	maxDrivers  = 64
	maxClaims   = 512
	maxGPUs     = 1024 // that somebody's own cluster says it has
	maxName     = 1000 // bytes of whatever has a name
	each        = 160  // bytes that a thing takes beside what is in it
)

// kinds are what Note keeps.
var kinds = []string{"actor", "task", "placement_group"}

// ErrFull is what a source gets that keeps more than there is room for.
var ErrFull = errors.New("the object store is full")

// Cluster is the state of a source.
type Cluster struct {
	mu      sync.Mutex
	changed chan struct{} // closed when anything is different
	times   int64         // how often that was
	used    atomic.Int64  // when somebody last asked for it, in Unix nanoseconds
	jobs    int
	size    int // bytes of all that is kept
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

	// What is kept is charged to its source on a holding of its own, since a program that leaves something here may be gone
	// long before it is taken.
	open Open
	hold *budget.Hold
}

// Open begins a holding for the source of a cluster, as budget.Account.Open does.
type Open func() (context.Context, *budget.Hold)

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
func Of(homes *vfs.Homes, source string, open Open, total map[string]float64) *Cluster {
	return of(key{weak.Make(homes), source}, open, total, maxStore)
}

// Shared is where programs of a source meet that have nothing to do with Ray: the ranks of a training with PyTorch.
func Shared(homes *vfs.Homes, source string, open Open) *Cluster {
	return of(key{weak.Make(homes), source + " shared"}, open, nil, maxShared)
}

func of(k key, open Open, total map[string]float64, most int) *Cluster {
	clusters.Lock()
	c := clusters.m[k]
	if clusters.m == nil {
		clusters.m = map[key]*Cluster{}
	}
	var out *Cluster // whoever has not been here for longest
	if c == nil {
		if len(clusters.m) >= maxClusters {
			var old key
			for k, x := range clusters.m {
				if out == nil || x.used.Load() < out.used.Load() {
					old, out = k, x
				}
			}
			delete(clusters.m, old)
		}
		c = New(open, total)
		c.most = most
		clusters.m[k] = c
	}
	c.used.Store(time.Now().UnixNano())
	clusters.Unlock()
	if out != nil {
		out.Clear()
	}
	return c
}

// New is a cluster that only the program which started it knows. Clear it when that ends.
func New(open Open, total map[string]float64) *Cluster {
	c := &Cluster{most: maxStore, changed: make(chan struct{}), jobs: 1, total: total, free: maps.Clone(total), open: open, claims: map[int64]claim{}}
	c.empty()
	for range int(min(max(total["GPU"], 0), maxGPUs)) {
		c.gpus = append(c.gpus, 1)
	}
	return c
}

func (c *Cluster) empty() {
	c.objects, c.queues, c.closed, c.records, c.size = map[string]object{}, map[string][]object{}, map[string]bool{}, map[string][]Record{}, 0
}

// take is before n bytes are kept, and back when they are not any more. c.mu is held.
func (c *Cluster) take(n int) error {
	if c.size+n > c.most {
		return ErrFull
	}
	if c.hold == nil {
		ctx, h := c.open()
		c.hold = h
		context.AfterFunc(ctx, func() { c.lose(h) }) // when the memory is wanted back
	}
	if c.hold.Charge(int64(n)) != nil {
		return ErrFull
	}
	c.size += n
	return nil
}

func (c *Cluster) back(n int) {
	c.size -= n
	if c.hold.Release(int64(n)); c.size <= 0 && c.hold != nil {
		c.hold.Close()
		c.hold = nil
	}
}

// lose forgets all that was charged to h.
func (c *Cluster) lose(h *budget.Hold) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.hold != h {
		return
	}
	c.empty()
	h.Close()
	c.hold = nil
	c.tell()
}

// Clear forgets all that is kept.
func (c *Cluster) Clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.empty(); c.hold != nil {
		c.hold.Close()
		c.hold = nil
	}
	c.tell()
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
				c.drop(id)
			}
		}
	}
	if full() {
		return ErrFull
	}
	return c.take(n)
}

func (c *Cluster) drop(id string) {
	if o, ok := c.objects[id]; ok {
		delete(c.objects, id)
		c.back(len(id) + len(o.data) + each)
	}
}

// Put keeps an object.
func (c *Cluster) Put(job int, id, data string) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.drop(id)
	if err := c.room(len(data) + len(id) + each); err != nil {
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
		c.drop(id)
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
	if err := c.room(len(data) + len(queue) + each); err != nil {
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
		q[0] = object{} // or the array would keep it
		if c.queues[queue] = q[1:]; len(q) == 1 {
			delete(c.queues, queue)
		}
		c.back(len(data) + len(queue) + each)
		return true
	})
	return data, ok, open
}

// Close ends a queue: nobody can put anything there any more. What was left there is given back.
func (c *Cluster) Close(queue string) (left []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, o := range c.queues[queue] {
		left = append(left, o.data)
		n += len(o.data) + len(queue) + each
	}
	delete(c.queues, queue)
	if len(c.closed) < maxThings && !c.closed[queue] && c.take(len(queue)+each) == nil {
		c.closed[queue] = true
	}
	if n > 0 {
		c.back(n)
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

// Take gives process pid, or a job that has none yet if that is 0, what it needs, if it is free: a number to give it back by, and which GPUs.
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
		if x.pid != 0 && !alive(x.pid) {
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
	entry, submission = event.Cut(entry, 4096), event.Cut(submission, 200)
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
			c.drop(id)
		}
	}
	for k, q := range c.queues {
		n := 0
		q = slices.DeleteFunc(slices.Clone(q), func(o object) bool {
			if o.job == d.Job {
				n += len(o.data) + len(k) + each
			}
			return o.job == d.Job
		})
		if c.queues[k] = q; len(q) == 0 {
			delete(c.queues, k)
		}
		if n > 0 {
			c.back(n)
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

// Note keeps what the state API says of something: kind is one of kinds. fields is JSON.
func (c *Cluster) Note(job int, kind, id, fields string) {
	if len(fields) > 8<<10 || len(id) > 200 || !slices.Contains(kinds, kind) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	size := func(r Record) int { return len(r.ID) + len(r.Fields) + each }
	x := Record{id, fields, job}
	if c.take(size(x)) != nil {
		return
	}
	l := c.records[kind]
	if i := slices.IndexFunc(l, func(r Record) bool { return r.ID == id }); i >= 0 {
		old := l[i]
		x.Job, l[i] = old.Job, x
		c.back(size(old))
		return
	}
	if len(l) >= maxRecords {
		c.back(size(l[0]))
		l = slices.Delete(l, 0, 1)
	}
	c.records[kind] = append(l, x)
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
		if x, y := a < "a", b < "a"; x != y {
			return x
		}
		return a < b
	})
	return l
}
