package budget

import (
	"context"
	"errors"
	"strings"
	"unicode/utf8"
)

// ErrLong is why a Text stops at its own limit.
var ErrLong = errors.New("longer than it may be")

// Text is a string that grows out of what a visitor sent. A few hundred bytes of a script can ask for gigabytes (a
// width, a replacement, a list inside a list a thousand times over), so to build it and then look how long it is would
// be too late. A Text takes the memory from the budget before it grows, stops at a limit of its own, and stops when
// whoever it is for has gone. All that makes text out of a visitor's values writes to one of these.
type Text struct {
	ctx   context.Context
	most  int
	short func(error)
	b     strings.Builder
	has   int // bytes there is room for
	since int // bytes written since the last look at the context
	err   error
}

const (
	pocket = 4 << 10  // what a Text may hold without asking: most are shorter
	breath = 64 << 10 // bytes between looks at the context
)

// NewText makes a Text of at most most bytes, charged to the holding of ctx until String is called; what is kept after
// that is the caller's to charge. ctx may be nil, for no holding and no end. When there is no room, short is called with
// ErrLong, ErrSpent or the error of ctx: an interpreter panics there, as the program it stands for would die. If short
// is nil or returns, nothing more is written and Err says why.
func NewText(ctx context.Context, most int, short func(error)) *Text {
	return &Text{ctx: ctx, most: most, short: short, has: min(pocket, most)}
}

// Room reports whether n more bytes fit, and makes sure that they do.
func (t *Text) Room(n int) bool {
	if t.err != nil {
		return false
	}
	if n < 0 || n > t.most-t.b.Len() {
		return t.fail(ErrLong)
	}
	if t.since += n; t.since > breath && t.ctx != nil {
		t.since = 0
		if err := Rest(t.ctx); err != nil {
			return t.fail(err)
		}
	}
	need := t.b.Len() + n
	if need <= t.has {
		return true
	}
	size := min(max(2*t.has, need), t.most)
	if t.ctx != nil && From(t.ctx).Charge(int64(size)) != nil { // for a moment there are two of it
		return t.fail(ErrSpent)
	}
	old := t.b.String()
	t.b.Reset()
	t.b.Grow(size)
	t.b.WriteString(old)
	t.release()
	t.has = size
	return true
}

func (t *Text) release() {
	if t.has > pocket && t.ctx != nil {
		From(t.ctx).Release(int64(t.has))
	}
}

func (t *Text) fail(err error) bool {
	t.err = err
	t.release()
	t.has = 0
	if t.short != nil {
		t.short(err)
	}
	return false
}

// WriteString implements io.StringWriter.
func (t *Text) WriteString(s string) (int, error) {
	if !t.Room(len(s)) {
		return 0, t.err
	}
	return t.b.WriteString(s)
}

// Write implements io.Writer.
func (t *Text) Write(b []byte) (int, error) {
	if !t.Room(len(b)) {
		return 0, t.err
	}
	return t.b.Write(b)
}

// WriteByte implements io.ByteWriter.
func (t *Text) WriteByte(c byte) error {
	if !t.Room(1) {
		return t.err
	}
	return t.b.WriteByte(c)
}

// WriteRune writes r in UTF-8.
func (t *Text) WriteRune(r rune) (int, error) {
	if !t.Room(utf8.UTFMax) {
		return 0, t.err
	}
	return t.b.WriteRune(r)
}

// Repeat writes s n times.
func (t *Text) Repeat(s string, n int) {
	if n <= 0 || s == "" {
		return
	}
	if n > t.most/len(s) {
		n = t.most + 1 // for Room to refuse: the product may not fit an int
	} else {
		n *= len(s)
	}
	if !t.Room(n) {
		return
	}
	for ; n > len(s); n -= len(s) {
		t.b.WriteString(s)
	}
	t.b.WriteString(s)
}

// Len is how long it is so far.
func (t *Text) Len() int { return t.b.Len() }

// Err is why it stopped, if it did.
func (t *Text) Err() error { return t.err }

// String is what was written, and the end of the charge for it.
func (t *Text) String() string {
	t.release()
	t.has = min(t.b.Len(), pocket) // whatever is written after this is charged anew
	return t.b.String()
}

// Replaced is how long s will be with the first n of old in it replaced by new, or all if n is negative.
func Replaced(s, old, new string, n int) int {
	c := strings.Count(s, old)
	if n >= 0 {
		c = min(c, n)
	}
	return len(s) + c*(len(new)-len(old))
}
