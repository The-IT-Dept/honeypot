package world

import (
	"bytes"
	"encoding/json"
	"math/rand/v2"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/big"
)

// The tensors of each model fill the files that its makers published, all but a little.
func TestPublishedModelsHoldTheirTensors(t *testing.T) {
	for _, name := range downloads {
		p := planOf(name)
		n, want := 0, len(p.tensorsAgain(name))
		var worst int64
		for i, f := range p.names {
			b := big.Safe{Tensors: p.shard(i), Size: f.size}.Blob(nil)
			if b.Size() != f.size {
				t.Errorf("%s: %s has %d bytes, not %d", name, f.path, b.Size(), f.size)
			}
			b = big.Safe{Tensors: p.shard(i)}.Blob(nil)
			gap := f.size - b.Size()
			if gap < -31 {
				t.Errorf("%s: %s is %d too long", name, f.path, -gap)
			}
			worst = max(worst, gap)
			n += len(p.shards[i])
		}
		l := p.text()
		var index struct {
			WeightMap map[string]string `json:"weight_map"`
		}
		if err := json.Unmarshal(l, &index); err != nil || len(index.WeightMap) != n || int64(len(l)) != p.index {
			t.Errorf("%s: index of %d in %d bytes, not %d: %v", name, len(index.WeightMap), len(l), p.index, err)
		}
		t.Logf("%s: %d of %d tensors, %d bytes in all, worst gap %d", name, n, want, p.total, worst)
		if n < want-3 || worst > 16<<20 {
			t.Errorf("%s does not fit", name)
		}
	}
}

// text is all of the index at once, for listing to be compared with.
func (p *plan) text() []byte {
	type at struct{ name, file string }
	var l []at
	for i, s := range p.shards {
		for _, x := range s {
			l = append(l, at{p.name(x), p.names[i].path})
		}
	}
	slices.SortFunc(l, func(a, b at) int { return strings.Compare(a.name, b.name) })
	b := []byte(p.indexHead())
	for i, x := range l {
		b = append(b, `    "`+x.name+`": "`+x.file+pick(i == len(l)-1, "\"\n", "\",\n")...)
	}
	return append(b, "  }\n}\n"...)
}

// What is made of an index a piece at a time is the whole one, and costs a small part of it.
func TestAnIndexIsMadeInPieces(t *testing.T) {
	r := rand.New(rand.NewPCG(1, 2))
	for _, name := range downloads {
		p := planOf(name)
		want := p.text()
		got := make([]byte, len(want))
		p.list.Fill(got, 0, 0)
		if !bytes.Equal(got, want) {
			t.Fatalf("%s: read whole it is another", name)
		}
		for i := range 3000 {
			off := r.IntN(len(want))
			switch i % 3 {
			case 1:
				off = r.IntN(400)
			case 2:
				off = len(want) - 1 - r.IntN(400)
			}
			n := min(1+r.IntN(20_000), len(want)-off)
			if p.list.Fill(got[:n], int64(off), 0); !bytes.Equal(got[:n], want[off:off+n]) {
				t.Fatalf("%s: %d bytes from %d are others", name, n, off)
			}
		}
		if held := cap(p.list.order)*int(reflect.TypeFor[listed]().Size()) + 8*cap(p.list.at); held > len(want)/8+4096 {
			t.Errorf("%s: %d bytes are held for a text of %d", name, held, len(want))
		}
	}
}

func (*plan) tensorsAgain(name string) []piece { return (&plan{}).tensors(name) }
