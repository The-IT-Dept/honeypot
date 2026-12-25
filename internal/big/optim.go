package big

import (
	"encoding/binary"
	"math"
	"strconv"
)

// Group is what torch.optim.AdamW keeps of some of the parameters.
type Group struct {
	LR, Decay float64
	Params    []int // their numbers
}

// AdamW is the state of the optimizer after so many steps, as the file that torch.save makes of it: for every
// parameter how many steps there were, and the mean of its gradients and of their squares.
func AdamW(k *Key, name string, params []Tensor, groups []Group, first float64, seed uint64, steps int) *Blob {
	t := Torch{Name: name, Device: "cpu", Seed: seed, Step: int64(steps)}
	count := binary.LittleEndian.AppendUint32(nil, math.Float32bits(float32(steps)))
	for i, p := range params {
		n := strconv.Itoa(i)
		// The gradients of weights this small are about as large as those of any others.
		t.Tensors = append(t.Tensors, Tensor{Name: n + ".step", Held: count},
			Tensor{Name: n + ".exp_avg", Shape: p.Shape, Dev: 2e-5}, Tensor{Name: n + ".exp_avg_sq", Shape: p.Shape, Dev: 6e-9, Square: true})
	}
	t.Pickle = func(p *Pickler, tensor func(i int)) {
		text := func(s string, v func()) { p.Text(s); v() }
		p.Dict(2, func(i int) {
			if i == 0 {
				p.Text("state")
				p.Dict(len(params), func(i int) {
					p.Int(int64(i))
					p.Dict(3, func(j int) {
						p.Text([]string{"step", "exp_avg", "exp_avg_sq"}[j])
						tensor(3*i + j)
					})
				})
				return
			}
			p.Text("param_groups")
			p.List(len(groups), func(i int) {
				g := groups[i]
				l := []func(){
					func() { text("weight_decay", func() { p.Float(g.Decay) }) },
					func() { text("lr", func() { p.Float(g.LR) }) },
					func() { text("betas", func() { p.Tuple(0.9, 0.999) }) },
					func() { text("eps", func() { p.Float(1e-8) }) },
					func() { text("amsgrad", func() { p.Bool(false) }) },
					func() { text("maximize", func() { p.Bool(false) }) },
					func() { text("foreach", p.None) },
					func() { text("capturable", func() { p.Bool(false) }) },
					func() { text("differentiable", func() { p.Bool(false) }) },
					func() { text("fused", func() { p.Bool(true) }) },
					func() { text("decoupled_weight_decay", func() { p.Bool(true) }) },
					func() { text("initial_lr", func() { p.Float(first) }) },
					func() {
						p.Text("params")
						p.List(len(g.Params), func(i int) { p.Int(int64(g.Params[i])) })
					},
				}
				p.Dict(len(l), func(i int) { l[i]() })
			})
		})
	}
	return t.Blob(k)
}

// Schedule is the state of a schedule that brings the rate down to nothing, after so many steps.
func Schedule(k *Key, name string, first, rate float64, groups, steps int, seed uint64) *Blob {
	return Torch{Name: name, Seed: seed, Step: int64(steps), Pickle: func(p *Pickler, _ func(int)) {
		rates := func(v float64) { p.List(groups, func(int) { p.Float(v) }) }
		l := []func(){
			func() { p.Text("base_lrs"); rates(first) },
			func() { p.Text("last_epoch"); p.Int(int64(steps)) },
			func() { p.Text("_step_count"); p.Int(int64(steps) + 1) },
			func() { p.Text("_is_initial"); p.Bool(false) },
			func() { p.Text("_get_lr_called_within_step"); p.Bool(false) },
			func() { p.Text("_last_lr"); rates(rate) },
			func() { p.Text("lr_lambdas"); p.List(groups, func(int) { p.None() }) },
		}
		p.Dict(len(l), func(i int) { l[i]() })
	}}.Blob(k)
}
