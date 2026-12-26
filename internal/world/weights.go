package world

import (
	"encoding/json"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Marks gives the mark of what is made for whoever a key of vfs.Homes stands for: an address, or a prefix.
func Marks(m *identity.Machine) func(key string) uint64 {
	k := big.NewKey(m.Seed)
	return func(key string) uint64 {
		if p, err := netip.ParsePrefix(key); err == nil {
			return k.Mark(p)
		}
		if a, err := netip.ParseAddr(key); err == nil {
			return k.Mark(netip.PrefixFrom(a, a.BitLen()))
		}
		return 0
	}
}

// lazy lays a file out when somebody reads it, and forgets that when enough others have been read since.
type lazy struct {
	mu    sync.Mutex
	build func() *big.Blob
	blob  *big.Blob
	held  int64 // what that weighs, under the lock of recent; 0 when it is not there
}

var _ vfs.Maker = (*lazy)(nil)

// recent are the files that are laid out now, the last read at the end. The list of tensors of one takes up to a megabyte.
var recent struct {
	sync.Mutex
	l    []*lazy
	held int64
}

const (
	maxRecent = 24
	maxLaid   = 8 << 20 // bytes, over all of them but the last
)

func (l *lazy) get() *big.Blob {
	l.mu.Lock()
	b := l.blob
	if b == nil {
		b = l.build()
		l.blob = b
	}
	l.mu.Unlock()
	recent.Lock()
	if n := len(recent.l); n > 0 && recent.l[n-1] == l { // as most are, for a file is read in pieces
		recent.Unlock()
		return b
	}
	if i := slices.Index(recent.l, l); i >= 0 {
		recent.l = slices.Delete(recent.l, i, i+1)
	} else {
		l.held = b.Weight()
		recent.held += l.held
	}
	recent.l = append(recent.l, l)
	old := unlay(func() bool { return len(recent.l) > maxRecent || len(recent.l) > 1 && recent.held > maxLaid })
	recent.Unlock()
	old()
	return b
}

// unlay forgets the files that were read longest ago while more says so. Call what it returns once the lock of recent,
// which the caller holds, is free.
func unlay(more func() bool) (forget func()) {
	var old []*lazy
	for len(recent.l) > 0 && more() {
		x := recent.l[0]
		recent.l, recent.held, x.held = slices.Delete(recent.l, 0, 1), recent.held-x.held, 0
		old = append(old, x)
	}
	return func() {
		for _, x := range old {
			x.mu.Lock()
			x.blob = nil
			x.mu.Unlock()
		}
	}
}

// Unlay forgets how all big files are laid out, which is found again when somebody reads them.
func Unlay() {
	recent.Lock()
	forget := unlay(func() bool { return true })
	recent.Unlock()
	forget()
}

func (l *lazy) Fill(b []byte, off int64, mark uint64) { l.get().Fill(b, off, mark) }

func numbersOf(m *identity.Machine, what string) uint64 {
	return m.Seed.Rand("weights/" + what).Uint64()
}

// ownNames are what the people here call the parts of their model: see modelPy and dialect.
func ownNames(m *identity.Machine) (emb, blocks, norm string) {
	return own(m, "emb"), own(m, "blocks"), own(m, "norm")
}

// checkpoint is what train.py saves: the state of the compiled model of configs/8b.yaml, from the GPU.
func checkpoint(m *identity.Machine, step int) *big.Blob {
	const dim, layers, heads, kv, vocab, hidden = 4096, 32, 32, 8, 128256, 14336
	emb, blocks, norm := ownNames(m)
	t := big.Torch{Name: "model", Device: "cuda:0", Seed: numbersOf(m, RunOf(m)), Step: int64(step)}
	module := func(name string) { t.Modules = append(t.Modules, strings.TrimSuffix("_orig_mod."+name, ".")) }
	add := func(name string, dev float64, shape ...int64) {
		module(name)
		x := big.Tensor{Name: "_orig_mod." + name + ".weight", Shape: shape, Dev: dev}
		if len(shape) == 1 { // of a norm, which begins as ones
			x.Mid = 0.7
		}
		t.Tensors = append(t.Tensors, x)
	}
	t.Modules = []string{""}
	module("")
	add(emb, 0.018, vocab, dim)
	module(blocks)
	for i := range layers {
		b := blocks + "." + strconv.Itoa(i)
		module(b)
		out := 0.02 / math.Sqrt(1+float64(i)/8) // later layers write less
		add(b+".wq", 0.017, dim, dim)
		add(b+".wkv", 0.019, 2*kv*dim/heads, dim)
		add(b+".wo", out, dim, dim)
		add(b+".gate", 0.02, 2*hidden, dim)
		add(b+".down", out, dim, hidden)
		add(b+".n1", 0.09, dim)
		add(b+".n2", 0.07, dim)
	}
	add(norm, 0.2, dim)
	add("out", 0.014, vocab, dim)
	return t.Blob(big.NewKey(m.Seed))
}

var checkpointSizes sync.Map // by the names in them, on which alone they depend

func checkpointSize(m *identity.Machine) int64 {
	a, b, c := ownNames(m)
	k := a + "/" + b + "/" + c
	n, ok := checkpointSizes.Load(k)
	if !ok {
		n, _ = checkpointSizes.LoadOrStore(k, checkpoint(m, 0).Size())
	}
	return n.(int64)
}

// Tuning is a small run: an adapter trained for a published model, whose files anybody can take whole.
type Tuning struct {
	ID, Name, Base string
	Dir            string // under the checkpoints
	Begun          time.Time
	Rank, Steps    int
	Rate           float64
	Each           time.Duration // step
	m              *identity.Machine
}

// TuningOf is the one on the first machine, under the name that the model registry has it by.
func TuningOf(m *identity.Machine) Tuning {
	m = m.Front()
	r := m.Seed.Rand("tuning")
	return Tuning{ID: m.Seed.Hex("tuning/id", 32), Name: m.Story.Model(1), Dir: m.Story.Model(1) + m.Pick("tuning/dir", "-lora", "_lora", "-qlora", "-peft", "-adapter", "-ft", ""), Base: "Qwen/Qwen3-8B", Rank: 8 << r.IntN(2), Steps: 100 * (9 + r.IntN(14)),
		Rate: []float64{1e-4, 2e-4, 5e-5, 1.5e-4}[r.IntN(4)], Each: time.Duration(1300+r.IntN(2600)) * time.Millisecond, m: m,
		Begun: m.Installed.Add(time.Duration(80+r.IntN(200))*time.Hour + time.Duration(r.IntN(3600))*time.Second)}
}

// Rated is the learning rate at a step, which falls to nothing.
func (t Tuning) Rated(step int) float64 { return t.Rate * (1 - float64(step)/float64(t.Steps)) }

// Loss is what the run logged at a step: the log, the registry and the state of the trainer have it from here.
func (t Tuning) Loss(step int) float64 {
	a := 1.1 + float64(t.m.Seed.Int("tuning/first", 900))/1000
	b := 0.45 + float64(t.m.Seed.Int("tuning/last", 350))/1000
	v := b + (a-b)*math.Exp(-float64(6*step)/float64(t.Steps)) + float64(t.m.Seed.Int(fmt.Sprint("tuning/loss/", step), 700)-350)/8000
	return math.Round(v*1e4) / 1e4
}

// TuningLog is how often a run logs.
const TuningLog = 10 // steps between two lines of the log

func (t Tuning) params() (l []big.Tensor) {
	r := int64(t.Rank)
	for i := range 36 {
		for _, p := range []struct {
			name    string
			out, in int64
		}{{"q_proj", 4096, 4096}, {"k_proj", 1024, 4096}, {"v_proj", 1024, 4096}, {"o_proj", 4096, 4096}} {
			at := fmt.Sprintf("base_model.model.model.layers.%d.self_attn.%s.lora_", i, p.name)
			l = append(l, big.Tensor{Name: at + "A.weight", Shape: []int64{r, p.in}, Dev: 0.009}, big.Tensor{Name: at + "B.weight", Shape: []int64{p.out, r}, Dev: 0.0011})
		}
	}
	return l
}

func pretty(v any) []byte {
	b, _ := json.MarshalIndent(v, "", "  ")
	return append(b, '\n')
}

// state is trainer_state.json.
func (t Tuning) state(step int) []byte {
	const epochs = 3
	type entry struct {
		Epoch float64 `json:"epoch"`
		Norm  float64 `json:"grad_norm"`
		Rate  float64 `json:"learning_rate"`
		Loss  float64 `json:"loss"`
		Step  int     `json:"step"`
	}
	var log []entry
	epoch := func(s int) float64 { return math.Round(epochs*float64(s)/float64(t.Steps)*1e4) / 1e4 }
	for s := TuningLog; s <= step; s += TuningLog {
		log = append(log, entry{epoch(s), 0.3 + float64(t.m.Seed.Int(fmt.Sprint("tuning/norm/", s), 1<<30))/(1<<31), t.Rated(s - 1), t.Loss(s), s})
	}
	return pretty(struct {
		BestStep   any     `json:"best_global_step"`
		BestMetric any     `json:"best_metric"`
		BestModel  any     `json:"best_model_checkpoint"`
		Epoch      float64 `json:"epoch"`
		EvalSteps  int     `json:"eval_steps"`
		Step       int     `json:"global_step"`
		Search     bool    `json:"is_hyper_param_search"`
		Local      bool    `json:"is_local_process_zero"`
		World      bool    `json:"is_world_process_zero"`
		Log        []entry `json:"log_history"`
		Logging    int     `json:"logging_steps"`
		Max        int     `json:"max_steps"`
		Seen       int     `json:"num_input_tokens_seen"`
		Epochs     int     `json:"num_train_epochs"`
		Save       int     `json:"save_steps"`
		Callbacks  any     `json:"stateful_callbacks"`
		Flos       float64 `json:"total_flos"`
		Batch      int     `json:"train_batch_size"`
		Trial      any     `json:"trial_name"`
		Params     any     `json:"trial_params"`
	}{Epoch: epoch(step), EvalSteps: 500, Step: step, Local: true, World: true, Log: log, Logging: TuningLog, Max: t.Steps, Epochs: epochs, Save: t.save(),
		Callbacks: map[string]any{"TrainerControl": map[string]any{"args": map[string]bool{"should_epoch_stop": false, "should_evaluate": false, "should_log": false, "should_save": true, "should_training_stop": step == t.Steps}, "attributes": struct{}{}}},
		Flos:      math.Round(float64(step) * 3.1e15), Batch: 4})
}

func (t Tuning) save() int { return t.Steps / 2 / 10 * 10 }

// files are what the run left in its directory.
func (t Tuning) files(dir string) (out []blob) {
	m := t.m
	params := t.params()
	var decay []int
	for i := range params {
		decay = append(decay, i)
	}
	groups := func(step int) []big.Group {
		return []big.Group{{LR: t.Rated(step), Decay: 0.01, Params: decay}, {LR: t.Rated(step)}}
	}
	config := pretty(struct {
		Auto      any      `json:"auto_mapping"`
		Base      string   `json:"base_model_name_or_path"`
		Bias      string   `json:"bias"`
		Fan       bool     `json:"fan_in_fan_out"`
		Inference bool     `json:"inference_mode"`
		Init      bool     `json:"init_lora_weights"`
		Alpha     int      `json:"lora_alpha"`
		Dropout   float64  `json:"lora_dropout"`
		Save      any      `json:"modules_to_save"`
		Type      string   `json:"peft_type"`
		Rank      int      `json:"r"`
		Revision  any      `json:"revision"`
		Targets   []string `json:"target_modules"`
		Task      string   `json:"task_type"`
		Dora      bool     `json:"use_dora"`
		RS        bool     `json:"use_rslora"`
	}{Base: t.Base, Bias: "none", Inference: true, Init: true, Alpha: 2 * t.Rank, Dropout: 0.05, Type: "LORA", Rank: t.Rank,
		Targets: slices.Sorted(slices.Values([]string{"q_proj", "k_proj", "v_proj", "o_proj"})), Task: "CAUSAL_LM"})
	key := big.NewKey(m.Seed)
	for _, step := range []int{t.save(), t.Steps} {
		at := t.Begun.Add(time.Duration(step) * t.Each)
		d := dir + "/checkpoint-" + strconv.Itoa(step)
		add := func(name string, b *big.Blob, build func() *big.Blob) {
			out = append(out, blob{path: d + "/" + name, size: b.Size(), uid: 1001, at: at, body: &lazy{build: build}})
		}
		text := func(name string, b []byte) {
			out = append(out, blob{path: d + "/" + name, size: int64(len(b)), uid: 1001, at: at, text: b})
		}
		weights := func() *big.Blob {
			return big.Safe{Tensors: params, Seed: numbersOf(m, t.ID), Step: int64(step)}.Blob(key)
		}
		optimizer := func() *big.Blob {
			return big.AdamW(key, "optimizer", params, groups(step), t.Rate, numbersOf(m, t.ID+"/adam"), step)
		}
		schedule := func() *big.Blob {
			return big.Schedule(key, "scheduler", t.Rate, t.Rated(step), 2, step, numbersOf(m, t.ID+"/rate"))
		}
		text("adapter_config.json", config)
		add("adapter_model.safetensors", weights(), weights)
		add("optimizer.pt", optimizer(), optimizer)
		add("scheduler.pt", schedule(), schedule)
		text("trainer_state.json", t.state(step))
	}
	return out
}

// draft are the files of a small model, made to guess ahead for the big one: a first try, small enough to be taken
// whole in a minute, with a tokenizer of its own.
func draft(m *identity.Machine, dir string) (out []blob) {
	tokenizer, vocab := tokenizerOf(m)
	r := m.Seed.Rand("draft")
	dim, layers := int64(192), int64(3+r.IntN(3)) // less than 8 MB in all, which every program of this machine can hold
	heads, hidden := dim/64, dim*pick(layers < 5, int64(4), 3)
	at := m.Installed.Add(time.Duration(300+r.IntN(300)) * time.Hour)
	bf := func(name string, dev float64, shape ...int64) big.Tensor {
		t := big.Tensor{Name: name + ".weight", Kind: big.BF16, Shape: shape, Dev: dev}
		if len(shape) == 1 {
			t.Mid = 0.8
		}
		return t
	}
	l := []big.Tensor{bf("model.embed_tokens", 0.03, vocab, dim)}
	for i := range layers {
		b := fmt.Sprintf("model.layers.%d.", i)
		l = append(l, bf(b+"self_attn.q_proj", 0.04, dim, dim), bf(b+"self_attn.k_proj", 0.04, dim, dim), bf(b+"self_attn.v_proj", 0.035, dim, dim), bf(b+"self_attn.o_proj", 0.03, dim, dim),
			bf(b+"mlp.gate_proj", 0.03, hidden, dim), bf(b+"mlp.up_proj", 0.03, hidden, dim), bf(b+"mlp.down_proj", 0.028, dim, hidden),
			bf(b+"input_layernorm", 0.1, dim), bf(b+"post_attention_layernorm", 0.1, dim))
	}
	l = append(l, bf("model.norm", 0.2, dim), bf("lm_head", 0.03, vocab, dim))
	text := func(name string, b []byte) {
		out = append(out, blob{path: dir + "/" + name, size: int64(len(b)), uid: 1001, at: at, text: b})
	}
	type config struct {
		Architectures []string `json:"architectures"`
		Bias          bool     `json:"attention_bias"`
		Dropout       float64  `json:"attention_dropout"`
		BOS           int      `json:"bos_token_id"`
		EOS           int      `json:"eos_token_id"`
		Head          int64    `json:"head_dim"`
		Act           string   `json:"hidden_act"`
		Dim           int64    `json:"hidden_size"`
		Range         float64  `json:"initializer_range"`
		Hidden        int64    `json:"intermediate_size"`
		Positions     int      `json:"max_position_embeddings"`
		MLPBias       bool     `json:"mlp_bias"`
		Type          string   `json:"model_type"`
		Heads         int64    `json:"num_attention_heads"`
		Layers        int64    `json:"num_hidden_layers"`
		KV            int64    `json:"num_key_value_heads"`
		TP            int      `json:"pretraining_tp"`
		Eps           float64  `json:"rms_norm_eps"`
		Scaling       any      `json:"rope_scaling"`
		Theta         float64  `json:"rope_theta"`
		Tied          bool     `json:"tie_word_embeddings"`
		DType         string   `json:"torch_dtype"`
		Version       string   `json:"transformers_version"`
		Cache         bool     `json:"use_cache"`
		Vocab         int64    `json:"vocab_size"`
	}
	text("config.json", pretty(config{Architectures: []string{"LlamaForCausalLM"}, BOS: 1, EOS: 2, Head: 64, Act: "silu", Dim: dim, Range: 0.02, Hidden: hidden, Positions: 2048 << r.IntN(3),
		Type: "llama", Heads: heads, Layers: layers, KV: heads, TP: 1, Eps: 1e-5, Theta: 10000, DType: "bfloat16", Version: "4.51.3", Cache: true, Vocab: vocab}))
	text("generation_config.json", pretty(map[string]any{"_from_model_config": true, "bos_token_id": 1, "eos_token_id": 2, "transformers_version": "4.51.3"}))
	build := func() *big.Blob {
		return big.Safe{Tensors: l, Seed: numbersOf(m, "draft")}.Blob(big.NewKey(m.Seed))
	}
	out = append(out, blob{path: dir + "/model.safetensors", size: build().Size(), uid: 1001, at: at, body: &lazy{build: build}})
	text("special_tokens_map.json", pretty(map[string]string{"bos_token": "<s>", "eos_token": "</s>", "unk_token": "<unk>"}))
	text("tokenizer.json", tokenizer)
	text("tokenizer_config.json", pretty(map[string]any{"bos_token": "<s>", "clean_up_tokenization_spaces": false, "eos_token": "</s>", "model_max_length": 2048, "tokenizer_class": "PreTrainedTokenizerFast", "unk_token": "<unk>"}))
	return out
}

// DraftOf is the name of the small model.
func DraftOf(m *identity.Machine) string {
	return m.Story.Codename(1) + m.Pick("draft/sep", "-", "_") + m.Pick("draft/word", "draft", "spec", "tiny", "nano", "mini-draft", "speculator") + m.Pick("draft/tail", "", "-v0", "-test", "-old", "-0", "_wip")
}
