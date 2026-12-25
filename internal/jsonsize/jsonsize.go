// Package jsonsize says what JSON text would cost before anybody decodes it or lays it out. A few megabytes of
// brackets decode to a hundred times as much, and indented they grow with the square of their depth.
package jsonsize

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/the-it-dept/honeypot/internal/budget"
)

// What a request may hold to be read as JSON: more than any client sends, and far less than would hurt.
const (
	MaxValues = 50_000
	MaxDepth  = 64
)

// ErrTooMuch is for text past those, or past what its sender may have in memory.
var ErrTooMuch = errors.New("too much JSON")

// Decode is json.Unmarshal for what an attacker sent. What it makes is charged to the holding of ctx.
func Decode(ctx context.Context, b []byte, into any) error {
	if s := Of(b, 0); s.Values > MaxValues || s.Depth > MaxDepth || budget.From(ctx).Charge(s.Cost()+int64(len(b))) != nil {
		return ErrTooMuch
	}
	return json.Unmarshal(b, into)
}

// Unmarshal is Decode where nobody holds anything: the limits alone keep what it makes to a few megabytes.
func Unmarshal(b []byte, into any) error { return Decode(context.Background(), b, into) }

// Size is what text holds. It means nothing for text that is not JSON, but then the decoder stops in time.
type Size struct {
	Depth  int   // of arrays and objects inside one another
	Values int   // scalars, keys, arrays and objects
	Laid   int64 // the length of the text when each value has a line of its own, one unit further in for each level
}

// Of scans b. indent is the width of a unit.
func Of(b []byte, indent int) (s Size) {
	depth, line := 0, func(n int) { s.Laid += int64(1 + n*indent) }
	bare := false // in a number or a word
	for i := 0; i < len(b); i++ {
		c := b[i]
		switch c {
		case ' ', '\t', '\n', '\r':
			bare = false
			continue
		case '"':
			s.Values++
			from := i
			for i++; i < len(b) && b[i] != '"'; i++ {
				if b[i] == '\\' {
					i++
				}
			}
			s.Laid += int64(i - from + 1)
			continue
		case '{', '[':
			s.Values++
			depth++
			s.Depth = max(s.Depth, depth)
			line(depth)
		case '}', ']':
			depth = max(depth-1, 0)
			line(depth)
		case ',':
			line(depth)
		case ':':
			s.Laid++
		default:
			if !bare {
				s.Values++
			}
		}
		s.Laid++
		bare = c != '{' && c != '[' && c != '}' && c != ']' && c != ',' && c != ':'
	}
	return s
}

// Cost is roughly the memory the decoded values take, besides their text.
func (s Size) Cost() int64 { return 120 * int64(s.Values) }
