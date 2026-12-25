package raylet

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func total() map[string]float64 { return map[string]float64{"CPU": 8, "GPU": 4} }

func TestGPUsAreHandedOutOnce(t *testing.T) {
	c := New(unlimited, total())
	a, gpus, ok := c.Take(1, map[string]float64{"CPU": 1, "GPU": 2})
	if !ok || !slices.Equal(gpus, []int{0, 1}) {
		t.Fatal(gpus, ok)
	}
	half := map[string]float64{"GPU": 0.5}
	_, x, _ := c.Take(2, half)
	_, y, _ := c.Take(3, half)
	if !slices.Equal(x, y) || x[0] != 2 {
		t.Errorf("two halves are on %v and %v", x, y)
	}
	if _, _, ok := c.Take(4, map[string]float64{"GPU": 2}); ok {
		t.Error("two were left of one")
	}
	if c.Fits(map[string]float64{"GPU": 5}) || !c.Fits(map[string]float64{"GPU": 4}) {
		t.Error("what fits")
	}
	c.Give(a)
	c.Give(a)
	c.Reclaim(func(pid int) bool { return pid != 2 && pid != 3 })
	if f := c.Free(); f["GPU"] != 4 || f["CPU"] != 8 {
		t.Errorf("left over: %v", f)
	}
	if _, gpus, ok = c.Take(5, map[string]float64{"GPU": 4}); !ok || len(gpus) != 4 {
		t.Error(gpus, ok)
	}
}

func TestWhatASourceKeepsHasAnEnd(t *testing.T) {
	c := New(unlimited, total())
	big := strings.Repeat("x", 1<<20)
	n := 0
	for ; n < 100; n++ {
		if err := c.Put(2, fmt.Sprint(n), big); err != nil {
			if !errors.Is(err, ErrFull) {
				t.Error(err)
			}
			break
		}
	}
	if n > 24 {
		t.Errorf("%d MB kept", n)
	}
	c.Leave(2, time.Now()) // nobody joined as 2
	job := c.Join(77, "python3 x.py", "", time.Now())
	c.Leave(job, time.Now())
	for i := range 100 {
		c.Drop([]string{fmt.Sprint(i)})
	}
	for i := range 20000 {
		if _, err := c.Push(3, "q", "x"); err != nil {
			if i < 1000 {
				t.Errorf("full after %d", i)
			}
			break
		} else if i == 19999 {
			t.Error("a queue without an end")
		}
	}
	for i := range 2000 {
		c.Note(2, "task", fmt.Sprint(i), "{}")
		c.Join(i, "", "", time.Now())
	}
	if len(c.Noted("task")) > maxRecords || len(c.Drivers()) > maxDrivers {
		t.Error(len(c.Noted("task")), len(c.Drivers()))
	}
}

func TestWhoWaitsIsWoken(t *testing.T) {
	c := New(unlimited, total())
	var all sync.WaitGroup
	all.Go(func() {
		if l := c.Wait(t.Context(), []string{"a", "b"}, 2, time.Minute); len(l) != 2 {
			t.Error(l)
		}
	})
	all.Go(func() {
		if s, ok, open := c.Pop(t.Context(), "q", -1); s != "x" || !ok || !open {
			t.Error(s, ok, open)
		}
		if _, ok, open := c.Pop(t.Context(), "q", -1); ok || open {
			t.Error("a closed queue is open")
		}
	})
	_ = c.Put(2, "a", "1")
	_, _ = c.Push(2, "q", "x")
	time.Sleep(5 * time.Millisecond)
	_ = c.Put(2, "b", "2")
	c.Close("q")
	all.Wait()
	if open, _ := c.Push(2, "q", "y"); open {
		t.Error("open again")
	}
	if l := c.Wait(t.Context(), []string{"none"}, 1, time.Millisecond); len(l) != 0 {
		t.Error(l)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	c.Changed(ctx, c.Changed(t.Context(), -1, 0), time.Minute)
}

func TestAJobTakesItsObjectsWithIt(t *testing.T) {
	c := New(unlimited, total())
	job := c.Join(10, "python3 x.py", "sub", time.Now())
	if job != 2 {
		t.Errorf("the first is %d", job)
	}
	_ = c.Put(job, "mine", "1")
	_ = c.Put(1, "stays", "1")
	c.Reclaim(func(int) bool { return false })
	if _, ok := c.Get("mine"); ok {
		t.Error("its object is still there")
	}
	if _, ok := c.Get("stays"); !ok {
		t.Error("somebody else's went too")
	}
	if d := c.Drivers(); len(d) != 1 || d[0].End.IsZero() {
		t.Errorf("%+v", d)
	}
}

// What the ranks of a training leave for each other belongs to one visitor, and has an end.
func TestSharedIsOfOneSource(t *testing.T) {
	homes := &vfs.Homes{}
	a, b := Shared(homes, "a", unlimited), Shared(homes, "b", unlimited)
	if a == b || a != Shared(homes, "a", unlimited) || a == Of(homes, "a", unlimited, nil) {
		t.Error("two sources have one place, or one has two")
	}
	var err error
	for i := 0; i < 10 && err == nil; i++ {
		err = a.Put(1, fmt.Sprint(i), strings.Repeat("x", 1<<20))
	}
	if err == nil || b.Put(1, "x", "x") != nil {
		t.Errorf("the place of one has no end, or takes that of the other: %v", err)
	}
	runtime.KeepAlive(homes)
}

func unlimited() (context.Context, *budget.Hold) {
	return (*budget.Account)(nil).Open(context.Background(), netip.Addr{})
}

// Whatever a program leaves in a cluster is charged to its source, and what is over is given back.
func TestWhatIsKeptIsCharged(t *testing.T) {
	a := budget.New(budget.Options{Limit: 1100 << 20})
	src := netip.MustParseAddr("192.0.2.1")
	var last *budget.Hold
	c := New(func() (context.Context, *budget.Hold) {
		ctx, h := a.Open(context.Background(), src)
		last = h
		return ctx, h
	}, map[string]float64{"GPU": 3e9, "": 1})
	Names(c.Total())
	if len(c.gpus) > maxGPUs {
		t.Fatal("as many GPUs as somebody says")
	}
	long := strings.Repeat("x", 1<<20)
	for _, x := range []struct {
		name string
		do   func(i string)
	}{
		{"objects", func(i string) { _ = c.Put(1, i, long) }},
		{"names of objects", func(i string) { _ = c.Put(1, i+long, "") }},
		{"queues", func(i string) { _, _ = c.Push(1, i+long, "") }},
		{"closed", func(i string) { c.Close(i + long) }},
		{"records", func(i string) { c.Note(1, "task", i, long[:8000]) }},
		{"kinds of records", func(i string) { c.Note(1, i, "", long[:8000]) }},
		{"drivers", func(i string) { c.Join(1, i+long, long, time.Now()) }},
	} {
		for i := range 100 {
			x.do(strconv.Itoa(i))
		}
		if one, _ := a.Used(src); one > maxStore || one != int64(c.size) {
			t.Errorf("%s: %d are charged for %d", x.name, one, c.size)
		}
		c.Clear()
		if one, _ := a.Used(src); one != 0 || c.size != 0 {
			t.Errorf("%s: %d are left, and %d", x.name, one, c.size)
		}
	}
	_ = c.Put(1, "a", long)
	last.Close() // as when the memory is needed for others
	for range 200 {
		if _, ok := c.Get("a"); !ok {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := c.Put(1, "b", long); err != nil {
		t.Error("nothing can be kept after that:", err)
	}
	if one, _ := a.Used(src); one != int64(c.size) || c.size > 2<<20 {
		t.Errorf("%d are charged for %d", one, c.size)
	}
}

// What was taken from a queue is not kept by it.
func TestTakenIsGone(t *testing.T) {
	c := New(unlimited, nil)
	for range 100 {
		_, _ = c.Push(1, "q", "")
	}
	q := c.queues["q"]
	for range 99 {
		c.Pop(t.Context(), "q", 0)
	}
	_, _ = c.Push(1, "q", "large")
	c.Pop(t.Context(), "q", 0)
	c.Pop(t.Context(), "q", 0)
	for _, o := range q[:cap(q)] {
		if o.data != "" {
			t.Fatal("it is still there")
		}
	}
	if c.size != 0 {
		t.Errorf("%d are left", c.size)
	}
}
