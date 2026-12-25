package store

import (
	"cmp"
	"container/heap"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"math"
	"math/bits"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

// maxKey is the longest value a list keeps. Longer ones that begin alike are counted together.
const maxKey = 400

// Item is one value and how often it was seen. The true count is between N-Err and N.
type Item struct {
	Key string `json:"key"`
	N   uint64 `json:"n"`
	Err uint64 `json:"err,omitempty"`
	// Last is when it was last seen, to the second.
	Last time.Time `json:"last,omitzero"`
	at   int
}

// Low is the least the true count can be.
func (i Item) Low() uint64 { return i.N - i.Err }

// Top finds the most frequent values of an endless stream in fixed space (the space-saving algorithm): a new value
// takes the place of the rarest and inherits its count, so nothing frequent is ever missed.
type Top struct {
	max int
	m   map[string]*Item
	h   items
}

type items []*Item

func (h items) Len() int           { return len(h) }
func (h items) Less(i, j int) bool { return h[i].N < h[j].N }
func (h items) Swap(i, j int)      { h[i], h[j] = h[j], h[i]; h[i].at, h[j].at = i, j }
func (h *items) Push(x any)        { i := x.(*Item); i.at = len(*h); *h = append(*h, i) }
func (h *items) Pop() any          { l := *h; i := l[len(l)-1]; *h = l[:len(l)-1]; return i }

// NewTop keeps max values.
func NewTop(max int) *Top { return &Top{max: max, m: map[string]*Item{}} }

// Add counts key n more times.
func (t *Top) Add(key string, n uint64, at time.Time) {
	t.add(Item{Key: key, N: n, Last: at.UTC().Truncate(time.Second)})
}

func (t *Top) add(x Item) {
	x.Key = event.Cut(x.Key, maxKey)
	if x.Key == "" || x.N == 0 || t.max <= 0 {
		return
	}
	if i := t.m[x.Key]; i != nil {
		i.N += x.N
		i.Err += x.Err
		if x.Last.After(i.Last) {
			i.Last = x.Last
		}
		heap.Fix(&t.h, i.at)
		return
	}
	key := strings.Clone(x.Key) // not a piece of a much longer string
	if len(t.h) < t.max {
		i := &Item{Key: key, N: x.N, Err: x.Err, Last: x.Last}
		t.m[key] = i
		heap.Push(&t.h, i)
		return
	}
	i := t.h[0]
	delete(t.m, i.Key)
	i.Key, i.Err, i.Last = key, i.N+x.Err, x.Last
	i.N += x.N
	t.m[key] = i
	heap.Fix(&t.h, 0)
}

// List returns the n most frequent values, by what is known of each and not by what may be: in a flood of different
// values each inherits the count of another, and those would all stand above what was really seen often.
func (t *Top) List(n int) []Item {
	out := make([]Item, 0, len(t.h))
	for _, i := range t.h {
		out = append(out, Item{Key: i.Key, N: i.N, Err: i.Err, Last: i.Last})
	}
	slices.SortFunc(out, func(a, b Item) int {
		return cmp.Or(cmp.Compare(b.Low(), a.Low()), cmp.Compare(b.N, a.N), cmp.Compare(a.Key, b.Key))
	})
	return slices.Clip(out[:min(n, len(out))])
}

// forget drops the values that were last seen before a time.
func (t *Top) forget(before time.Time) {
	l := t.List(len(t.h))
	t.m, t.h = map[string]*Item{}, nil
	for _, i := range l {
		if !i.Last.Before(before) {
			t.add(i)
		}
	}
}

// Len is how many values are held.
func (t *Top) Len() int { return len(t.h) }

func (t *Top) merge(o *Top) {
	if o != nil {
		for _, i := range o.h {
			t.add(*i)
		}
	}
}

// MarshalJSON writes the values, most frequent first.
func (t *Top) MarshalJSON() ([]byte, error) { return json.Marshal(t.List(len(t.h))) }

// load fills t from what MarshalJSON wrote.
func (t *Top) load(l []Item) {
	for _, i := range l {
		if i.Last.IsZero() {
			i.Last = time.Now().UTC().Truncate(time.Second)
		}
		t.add(i)
	}
}

// sketch estimates how many different values were seen, within about one per cent, in 16 KiB (HyperLogLog).
type sketch []byte

const sketchBits = 14

func (s *sketch) add(v string) {
	if len(*s) == 0 {
		*s = make(sketch, 1<<sketchBits)
	}
	h := sha256.Sum256([]byte(v))
	x := binary.BigEndian.Uint64(h[:])
	i := x >> (64 - sketchBits)
	(*s)[i] = max((*s)[i], byte(bits.LeadingZeros64(x<<sketchBits|1)+1))
}

func (s *sketch) merge(o sketch) {
	if len(o) != 1<<sketchBits {
		return
	}
	if len(*s) == 0 {
		*s = make(sketch, 1<<sketchBits)
	}
	for i, v := range o {
		(*s)[i] = max((*s)[i], v)
	}
}

func (s sketch) count() int {
	if len(s) == 0 {
		return 0
	}
	const m = 1 << sketchBits
	sum, zero := 0.0, 0
	for _, v := range s {
		sum += math.Ldexp(1, -int(v))
		if v == 0 {
			zero++
		}
	}
	n := 0.7213 / (1 + 1.079/m) * m * m / sum
	if n <= 2.5*m && zero > 0 {
		n = m * math.Log(float64(m)/float64(zero))
	}
	return int(math.Round(n))
}

func (s sketch) valid() error {
	if len(s) != 0 && len(s) != 1<<sketchBits {
		return errors.New("store: a sketch of the wrong size")
	}
	return nil
}
