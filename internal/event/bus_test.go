package event

import (
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// slow is a sink that cannot keep up with a flood.
type slow struct {
	Memory
	each time.Duration
}

func (s *slow) Write(e Event) { time.Sleep(s.each); s.Memory.Write(e) }

// A source that floods loses its own events and nobody else's, and what matters most of its own is kept too.
func TestAFloodLosesOnlyItsOwn(t *testing.T) {
	defer func(d time.Duration) { noticeEach = d }(noticeEach)
	noticeEach = 200 * time.Millisecond
	m := &slow{each: 20 * time.Microsecond}
	b := NewBus("s", m)
	b.Pace(100, 1000)
	bad, good := netip.MustParseAddr("198.51.100.66"), netip.MustParseAddr("198.51.100.7")
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					return
				default:
				}
				b.Emit(Event{Kind: Command, SrcIP: bad, Command: "SET a b"})
			}
		})
	}
	time.Sleep(100 * time.Millisecond) // the flood is on
	if w := b.Emit(Event{Kind: Download, SrcIP: bad, URL: "http://198.51.100.9/x"}); w <= 0 {
		t.Error("nobody asks the flood to wait")
	}
	for i := range 200 {
		if w := b.Emit(Event{Kind: Command, SrcIP: good, Command: fmt.Sprint("good ", i)}); w != 0 {
			t.Errorf("the other source is to wait %v", w)
		}
		time.Sleep(time.Millisecond)
	}
	close(stop)
	wg.Wait()
	b.Close()
	kept := 0
	for _, e := range m.Events(Command) {
		if e.SrcIP == good {
			kept++
		}
	}
	if kept != 200 || len(m.Events(Download)) != 1 {
		t.Errorf("%d of 200 events of the other source, %d downloads", kept, len(m.Events(Download)))
	}
	if _, dropped := b.Counts(); dropped == 0 {
		t.Error("nothing was dropped, so this proves nothing")
	}
	l := m.Events(Internal)
	if len(l) == 0 {
		t.Fatal("the log does not say that events are missing")
	}
	if s := fmt.Sprint(l[0].Data["sources"]); s != "[198.51.100.66/32]" || l[0].Data["lost"].(int) == 0 {
		t.Errorf("%+v", l[0].Data)
	}
}

func TestLongEventsOfAFloodAreCut(t *testing.T) {
	m := &Memory{}
	b := NewBus("s", m)
	b.Pace(1, 50)
	from := netip.MustParseAddr("198.51.100.66")
	for range 20 {
		b.Emit(Event{Kind: HTTPRequest, SrcIP: from, Data: map[string]any{"query": map[string]string{"X": strings.Repeat("x", 30_000)}}})
	}
	b.Close()
	size := func(e Event) int { return len(e.Data["query"].(map[string]string)["X"]) }
	l := m.Events()
	if len(l) != 20 || size(l[0]) < 8000 || size(l[19]) > 1024 {
		t.Errorf("%d events, the first with %d bytes and the last with %d", len(l), size(l[0]), size(l[len(l)-1]))
	}
}

func TestQueueIsBoundedInBytes(t *testing.T) {
	block := make(chan struct{})
	b := NewBus("s", blocked(block))
	big := strings.Repeat("x", 8000)
	for range 3000 {
		b.rest.send(queued{e: Event{Command: big}, size: 8000}, 0)
	}
	if n := b.rest.held.Load(); n > maxHeld+8000 {
		t.Errorf("%d bytes are waiting", n)
	}
	close(block)
	b.Close()
}

type blocked chan struct{}

func (b blocked) Write(Event) { <-b }

// A hundred sources that each keep to their rate can still bring more than can be written. Somebody who does little
// neither waits for them nor loses anything.
func TestManySourcesDoNotHoldUpOne(t *testing.T) {
	m := &slow{each: 100 * time.Microsecond}
	b := NewBus("s", m)
	b.Pace(200, 2000)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for i := range 100 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					time.Sleep(min(b.Emit(Event{Kind: Command, SrcIP: netip.AddrFrom4([4]byte{198, 51, 100, byte(i)})}), 100*time.Millisecond))
				}
			}
		})
	}
	time.Sleep(200 * time.Millisecond)
	one := netip.MustParseAddr("203.0.113.1")
	var most time.Duration
	for range 30 {
		at := time.Now()
		b.Emit(Event{Kind: Command, SrcIP: one})
		most = max(most, time.Since(at))
		time.Sleep(5 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	b.Close()
	n := 0
	for _, e := range m.Events() {
		if e.SrcIP == one {
			n++
		}
	}
	if n != 30 || most > raced.Limit(300*time.Millisecond) {
		t.Errorf("%d of 30 events, and one took %v", n, most)
	}
}

type held struct {
	Memory
	flushed atomic.Int64
}

func (h *held) Flush() { h.flushed.Store(int64(len(h.Events()))) }

// What was emitted before Settle is flushed when it returns, and what comes after it without anybody asking.
func TestSettle(t *testing.T) {
	h := &held{}
	b := NewBus("", h)
	for range 100 {
		b.Emit(Event{Kind: Command})
	}
	b.Settle(5 * time.Second)
	if n := h.flushed.Load(); n != 100 {
		t.Errorf("%d are flushed", n)
	}
	b.Emit(Event{Kind: Command})
	for end := time.Now().Add(5 * time.Second); h.flushed.Load() != 101; time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the last event waits for another")
		}
	}
	b.Close()
	b.Settle(time.Hour)
}
