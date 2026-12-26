package world

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// The files of a published model hold the tensors that its architecture has, in about the order in which its makers
// wrote them, and are as long as theirs.

// piece is a tensor of such a model: one of the kinds it has, in a layer, of an expert.
type piece struct {
	kind          uint8
	layer, expert int16
}

// plan says which tensors are in which file.
type plan struct {
	kinds  []big.Tensor
	shards [][]piece
	total  int64  // of the numbers
	names  []blob // of the files
	index  int64  // how long the list of them all is
	list   listing
}

func (p *plan) name(x piece) string {
	n := p.kinds[x.kind].Name
	if strings.Contains(n, "%") {
		n = strings.Replace(n, "%", strconv.Itoa(int(x.layer)), 1)
		n = strings.Replace(n, "%", strconv.Itoa(int(x.expert)), 1)
	}
	return n
}

func (p *plan) shard(i int) []big.Tensor {
	out := make([]big.Tensor, len(p.shards[i]))
	for k, x := range p.shards[i] {
		out[k] = p.kinds[x.kind]
		out[k].Name = p.name(x)
	}
	return out
}

// plans are the same in every install, as the models are.
var plans sync.Map // name to func() *plan

func planOf(name string) *plan {
	f, ok := plans.Load(name)
	if !ok {
		f, _ = plans.LoadOrStore(name, sync.OnceValue(func() *plan { return newPlan(name) }))
	}
	return f.(func() *plan)()
}

func newPlan(name string) *plan {
	p := &plan{}
	p.list.p = p
	p.names, _ = published(name)
	all := p.tensors(name)
	left, used := make([]int64, len(p.names)), make([]int64, len(p.names))
	p.shards = make([][]piece, len(p.names))
	for i, f := range p.names {
		left[i] = f.size - 8 - int64(len("{}")) - 8 // a header may do without the part that is about itself
	}
	put := func(i int, x piece) bool {
		t := p.kinds[x.kind]
		t.Name = p.name(x)
		n := t.Room(used[i])
		if n > left[i] {
			return false
		}
		left[i] -= n
		used[i] += t.Bytes()
		p.total += t.Bytes()
		p.shards[i] = append(p.shards[i], x)
		p.index += int64(len(t.Name) + len(p.names[i].path) + len("    \"\": \"\",\n"))
		return true
	}
	// What is as big as a file goes first, into the last that have the room: the words, on the way out. A few experts of
	// the last layer may find none.
	all = slices.DeleteFunc(all, func(x piece) bool {
		k := p.kinds[x.kind]
		if k.Bytes() < 1<<30 && k.Name != "model.norm.weight" || k.Name == "model.embed_tokens.weight" && p.names[0].size > 1<<30 {
			return false
		}
		for i := len(left) - 1; i >= 0; i-- {
			if put(i, x) {
				return true
			}
		}
		return false
	})
	for i := range p.shards {
		window := 4000 // how far to look for something that fits into what is left
		if name != "GLM-5-FP8" && i < len(p.shards)-4 {
			window = 1 // since these are in the order of their makers
		}
		most := int64(1) << 62
		if strings.HasPrefix(name, "Qwen") {
			most = 4e9 // of numbers in a file, as they had set it
		}
		kept := all[:0:0]
		for k, x := range all {
			n := p.kinds[x.kind].Bytes()
			if len(kept) == window || left[i] < 200 {
				kept = append(kept, all[k:]...)
				break
			}
			if n > most || !put(i, x) {
				kept = append(kept, x)
			}
			most -= n
		}
		all = kept
	}
	p.index += int64(len(p.indexHead()) + len(indexTail) - 1)
	return p
}

func (p *plan) indexHead() string {
	return fmt.Sprintf("{\n  \"metadata\": {\n    \"total_size\": %d\n  },\n  \"weight_map\": {\n", p.total)
}

// listing is the file that says where every tensor is. As a text it is up to eight megabytes, and whoever looks for a word
// in all files reads those of every model on every machine: so there is one for all of them, which knows the order alone.
type listing struct {
	p     *plan
	once  sync.Once
	order []listed
	at    []int64 // where in the text every listStep-th of them begins
}

// listed is a tensor and the file it is in.
type listed struct {
	piece
	file uint16
}

const listStep = 64

var _ vfs.Maker = (*listing)(nil)

// Unmarked implements vfs.Unmarked.
func (*listing) Unmarked() {}

func (l *listing) sort() {
	type named struct {
		name string
		listed
	}
	var all []named
	for i, s := range l.p.shards {
		for _, x := range s {
			all = append(all, named{l.p.name(x), listed{x, uint16(i)}}) //nolint:gosec // there are two hundred files at most
		}
	}
	slices.SortFunc(all, func(a, b named) int { return strings.Compare(a.name, b.name) })
	l.order = make([]listed, len(all))
	n := int64(len(l.p.indexHead()))
	for i, x := range all {
		if l.order[i] = x.listed; i%listStep == 0 {
			l.at = append(l.at, n)
		}
		n += int64(len(l.line(nil, i)))
	}
}

// line adds the i-th line to b.
func (l *listing) line(b []byte, i int) []byte {
	x := l.order[i]
	b = append(append(append(append(b, `    "`...), l.p.name(x.piece)...), `": "`...), l.p.names[x.file].path...)
	return append(b, pick(i == len(l.order)-1, "\"\n", "\",\n")...)
}

// Fill implements vfs.Maker.
func (l *listing) Fill(b []byte, off int64, _ uint64) {
	l.once.Do(l.sort)
	take := func(s []byte) { // s is what is at off, or begins before it
		if n := copy(b, s); n > 0 {
			b, off = b[n:], off+int64(n)
		}
	}
	if head := l.p.indexHead(); off < int64(len(head)) {
		take([]byte(head[off:]))
	}
	var text []byte
	for i, _ := slices.BinarySearch(l.at, off+1); len(b) > 0 && i > 0 && i <= len(l.at); i++ {
		text = text[:0]
		for k := (i - 1) * listStep; k < min(i*listStep, len(l.order)); k++ {
			text = l.line(text, k)
		}
		if skip := off - l.at[i-1]; skip < int64(len(text)) {
			take(text[skip:])
		}
	}
	if end := l.p.index - off; len(b) > 0 && end <= int64(len(indexTail)) {
		take([]byte(indexTail[int64(len(indexTail))-end:]))
	}
}

const indexTail = "  }\n}\n"

// tensors lists those of a model, in the order of its layers.
func (p *plan) tensors(name string) (all []piece) {
	kind := func(name string, k big.Kind, dev float64, shape ...int64) uint8 {
		t := big.Tensor{Name: name, Kind: k, Dev: dev, Shape: shape}
		switch {
		case strings.HasSuffix(name, "norm.weight"):
			t.Mid = 0.6
		case strings.HasSuffix(name, "_scale_inv"), strings.HasSuffix(name, "_scale"):
			t.Square = true
		}
		p.kinds = append(p.kinds, t)
		return uint8(len(p.kinds) - 1) //nolint:gosec // about a hundred
	}
	bf := func(name string, shape ...int64) []uint8 {
		return []uint8{kind(name+".weight", big.BF16, 0.02, shape...)}
	}
	fp8 := func(name string, o, i int64) []uint8 {
		return []uint8{kind(name+".weight", big.F8, 90, o, i), kind(name+".weight_scale_inv", big.F32, 3e-4, (o+127)/128, (i+127)/128)}
	}
	int4 := func(name string, o, i int64) []uint8 {
		return []uint8{kind(name+".weight_packed", big.Bits, 0, o, i/8), kind(name+".weight_scale", big.BF16, 2e-3, o, i/32),
			kind(name+".weight_shape", big.Tokens, 0, 2)}
	}
	const layer, attn, expert = "model.layers.%.", "model.layers.%.self_attn.", "model.layers.%.mlp.experts.%."
	var words, dim, layers, dense, experts int64
	var plain, sparse, each, after, last, end []uint8 // of a layer without experts, one with them, an expert, what comes after those, and the last layer besides
	// The family of DeepSeek V3, to which three of them belong.
	latent := func(q, heads, k, value, rope, inner, wide int64, lin, ex func(string, int64, int64) []uint8, sparseIndex int64) {
		a := slices.Concat(lin(attn+"q_a_proj", q, dim), bf(attn+"q_a_layernorm", q), lin(attn+"q_b_proj", heads*(value+rope), q),
			lin(attn+"kv_a_proj_with_mqa", k+rope, dim), bf(attn+"kv_a_layernorm", k), lin(attn+"kv_b_proj", heads*2*value, k))
		if name == "GLM-5-FP8" { // whose values are wider than the keys
			a = slices.Concat(lin(attn+"q_a_proj", q, dim), bf(attn+"q_a_layernorm", q), lin(attn+"q_b_proj", heads*256, q),
				lin(attn+"kv_a_proj_with_mqa", k+rope, dim), bf(attn+"kv_a_layernorm", k), lin(attn+"kv_b_proj", heads*(192+256), k), lin(attn+"o_proj", dim, heads*256))
		} else {
			a = append(a, lin(attn+"o_proj", dim, heads*value)...)
		}
		if sparseIndex > 0 {
			a = slices.Concat(a, bf(attn+"indexer.weights_proj", sparseIndex, dim), bf(attn+"indexer.k_norm", 128),
				[]uint8{kind(attn+"indexer.k_norm.bias", big.BF16, 0.02, 128)}, lin(attn+"indexer.wq_b", sparseIndex*128, q), lin(attn+"indexer.wk", 128, dim))
		}
		norms := slices.Concat(bf(layer+"input_layernorm", dim), bf(layer+"post_attention_layernorm", dim))
		mlp := func(at string, n int64, l func(string, int64, int64) []uint8) []uint8 {
			return slices.Concat(l(at+"gate_proj", n, dim), l(at+"down_proj", dim, n), l(at+"up_proj", n, dim))
		}
		plain = slices.Concat(a, mlp(layer+"mlp.", wide, lin), norms)
		sparse = slices.Concat(a, bf(layer+"mlp.gate", experts, dim), []uint8{kind(layer+"mlp.gate.e_score_correction_bias", big.F32, 1.5, experts)},
			mlp(layer+"mlp.shared_experts.", inner, lin))
		after = norms
		each = mlp(expert, inner, ex)
	}
	flat := func(n string, o, i int64) []uint8 { return bf(n, o, i) }
	switch name {
	case "DeepSeek-V3.2":
		words, dim, layers, dense, experts = 129280, 7168, 62, 3, 256
		latent(1536, 128, 512, 128, 64, 2048, 18432, fp8, fp8, 64)
		last = slices.Concat(bf(layer+"enorm", dim), bf(layer+"hnorm", dim), bf(layer+"eh_proj", dim, 2*dim), bf(layer+"embed_tokens", words, dim),
			bf(layer+"shared_head.norm", dim), bf(layer+"shared_head.head", words, dim))
	case "GLM-5-FP8":
		words, dim, layers, dense, experts = 154880, 6144, 79, 3, 256
		latent(2048, 64, 512, 192, 64, 2048, 12288, fp8, fp8, 32)
		last = slices.Concat(bf(layer+"enorm", dim), bf(layer+"hnorm", dim), bf(layer+"eh_proj", dim, 2*dim), bf(layer+"shared_head.norm", dim))
	case "Kimi-K2-Thinking":
		words, dim, layers, dense, experts = 163840, 7168, 61, 1, 384
		latent(1536, 64, 512, 128, 64, 2048, 18432, flat, int4, 0)
	default: // Qwen3-235B-A22B-Instruct-2507
		words, dim, layers, experts = 151936, 4096, 94, 128
		sparse = slices.Concat(bf(attn+"q_proj", 8192, dim), bf(attn+"k_proj", 512, dim), bf(attn+"v_proj", 512, dim), bf(attn+"o_proj", dim, 8192),
			bf(attn+"q_norm", 128), bf(attn+"k_norm", 128))
		after = slices.Concat(bf(layer+"mlp.gate", experts, dim), bf(layer+"input_layernorm", dim), bf(layer+"post_attention_layernorm", dim))
		each = slices.Concat(bf(expert+"gate_proj", 1536, dim), bf(expert+"up_proj", 1536, dim), bf(expert+"down_proj", dim, 1536))
	}
	first := bf("model.embed_tokens", words, dim)
	end = slices.Concat(bf("model.norm", dim), bf("lm_head", words, dim))
	add := func(l []uint8, layer, expert int64) {
		for _, k := range l {
			all = append(all, piece{k, int16(layer), int16(expert)}) //nolint:gosec // some hundreds
		}
	}
	add(first, 0, 0)
	for i := range layers {
		if i == layers-1 {
			add(last, i, 0)
		}
		if i < dense {
			add(plain, i, 0)
			continue
		}
		add(sparse, i, 0)
		for e := range experts {
			add(each, i, e)
		}
		add(after, i, 0)
	}
	add(end, 0, 0)
	return all
}
