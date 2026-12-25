// Package yamlsize reads YAML that a visitor sent. An alias stands for all that its anchor holds, so that a few hundred
// kilobytes can say gigabytes, and the library only counts how many aliases there are. This is the one place where such
// text is decoded.
package yamlsize

import (
	"bytes"
	"context"
	"errors"
	"io"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const (
	// Max is how much text is read: more than any manifest that people hand round.
	Max = 256 << 10
	// maxOut is what a document may come to with its aliases written out.
	maxOut = 1 << 20
	// perValue is what a value costs in memory, as a node and as what it is decoded into.
	perValue = 400
)

// errMuch is what the library says of too many aliases.
var errMuch = errors.New("yaml: document contains excessive aliasing")

// Decoder reads a stream of documents.
type Decoder struct {
	d   *yaml.Decoder
	bad error
}

// NewDecoder reads at most Max bytes of text. What it makes is charged to the holding of ctx.
func NewDecoder(ctx context.Context, text []byte) *Decoder {
	text = text[:min(len(text), Max)]
	values := 1
	for _, c := range text {
		switch c {
		case '\n', ',', '[', '{', ':', '-', '?', '&':
			values++
		}
	}
	return &Decoder{d: yaml.NewDecoder(bytes.NewReader(text)), bad: budget.From(ctx).Charge(int64(perValue * values))}
}

// Decode reads the next document into v. The end of them is io.EOF.
func (d *Decoder) Decode(v any) error {
	if d.bad != nil {
		return d.bad
	}
	var n yaml.Node
	if d.bad = d.d.Decode(&n); d.bad != nil {
		return d.bad
	}
	if size(&n, map[*yaml.Node]int{}) > maxOut {
		return errMuch
	}
	return n.Decode(v)
}

// Unmarshal reads one document into v, and leaves v alone if there is none.
func Unmarshal(ctx context.Context, text []byte, v any) error {
	if err := NewDecoder(ctx, text).Decode(v); err != io.EOF { //nolint:errorlint // it is never wrapped
		return err
	}
	return nil
}

// size is the length of n written out, or some length past maxOut. known has the sizes of anchors.
func size(n *yaml.Node, known map[*yaml.Node]int) int {
	if n.Kind == yaml.AliasNode {
		if n.Alias == nil {
			return 1
		}
		s, ok := known[n.Alias]
		if !ok {
			known[n.Alias] = 0 // an anchor that holds itself is an error of the decoder's
			s = size(n.Alias, known)
			known[n.Alias] = s
		}
		return s
	}
	s := len(n.Value) + 4
	for _, c := range n.Content {
		if s += size(c, known); s > maxOut {
			return maxOut + 1
		}
	}
	return s
}

// Values counts what a document that was read holds, each alias as one.
func Values(n *yaml.Node) int {
	sum := 1
	for _, x := range n.Content {
		sum += Values(x)
	}
	return sum
}
