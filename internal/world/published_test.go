package world

import (
	"encoding/json"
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
		l := p.list()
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

func (*plan) tensorsAgain(name string) []piece { return (&plan{}).tensors(name) }
