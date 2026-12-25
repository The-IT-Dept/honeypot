package world

import (
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// dialect is how else the people of an install may have written what is in ~/pretrain: by what is written here, the
// alternatives. A file that was the same everywhere would be found by its sum, in the objects of the repository too.
var dialect = map[string][]string{
	"TokenDataset": strings.Fields("TokenDataset Tokens ShardReader PackedDataset BinDataset TokenShards Shards MemmapDataset"),
	"Transformer":  strings.Fields("Transformer GPT LM Decoder CausalLM Model TransformerLM"),
	"ModelArgs":    strings.Fields("ModelArgs Config ModelConfig HParams Args LMConfig"),
	"Block":        strings.Fields("Block Layer DecoderLayer TransformerBlock EncoderBlock"),
	"rotary":       strings.Fields("rotary rope apply_rope rotate apply_rotary"),
	"blocks":       strings.Fields("blocks layers stack h"),
	"emb":          strings.Fields("emb embed tok_emb wte embedding tok"),
	"norm":         strings.Fields("norm ln_f final_norm norm_out"),
	"ap":           strings.Fields("ap parser p cli"),
	"cfg":          strings.Fields("cfg conf c hp"),
	"opt":          strings.Fields("opt optimizer optimiser adamw"),
	"rows":         strings.Fields("rows out seqs chunks"),
	"1337":         strings.Fields("1337 42 1234 3407 2024 17 0 7 100"),
	"seq_len":      strings.Fields("seq_len block_size ctx_len context max_seq_len"),
	"warmup_steps": strings.Fields("warmup_steps warmup warmup_iters"),
	"weight_decay": strings.Fields("weight_decay wd decay"),
	"save_every":   strings.Fields("save_every ckpt_every save_interval checkpoint_every"),
	"batch_size":   strings.Fields("batch_size micro_batch bsz batch"),
	"600000":       strings.Fields("600000 400000 500000 800000 1000000 750000"),

	"Pretraining loop for one node. Launch with torchrun.":                         {"Pretraining loop for one node. Launch with torchrun.", "Train the base model. Run it with torchrun.", "Main training script (DDP).", "Pretraining. See launch.sh.", "DDP training loop, one process per GPU."},
	"Token shards on local disk, one memory map each.":                             {"Token shards on local disk, one memory map each.", "Reads the tokenised shards.", "Memory-mapped token data.", "Random windows from the shards on /raid.", "Data loading: memmaps, no workers."},
	"A plain decoder: RMSNorm, rotary positions, grouped-query attention, SwiGLU.": {"A plain decoder: RMSNorm, rotary positions, grouped-query attention, SwiGLU.", "The model. Llama-like, nothing special.", "Decoder-only transformer (RoPE, GQA, SwiGLU).", "Model definition.", "Llama-style decoder, in one file."},

	"The 8B run.":       {"The 8B run.", "Our 8B model.", "Base model, 8B.", "8B from scratch.", "Code for the 8B."},
	"Checkpoints go to": {"Checkpoints go to", "Checkpoints are written to", "Output goes to", "We save to"},
	"overnight":         {"overnight", "every night", "nightly", "once a day"},
	"__pycache__/\n": {"__pycache__/\n", "__pycache__/\n*.pt\n", "*.pyc\n__pycache__/\n", "__pycache__/\n.venv/\n", "__pycache__/\n.ipynb_checkpoints/\n", "__pycache__/\n*.egg-info/\n", "__pycache__/\n.DS_Store\n", "__pycache__/\n*.swp\n",
		"__pycache__/\nckpt/\n", "__pycache__/\n.vscode/\n", "__pycache__/\n.idea/\n", "__pycache__/\n*.log\n"},
}

var spoken = func() *regexp.Regexp {
	var l []string
	for w := range dialect {
		q := regexp.QuoteMeta(w)
		if !strings.ContainsAny(w, " /") {
			q = `\b` + q + `\b`
		}
		l = append(l, q)
	}
	slices.SortFunc(l, func(a, b string) int { return len(b) - len(a) })
	return regexp.MustCompile(strings.Join(l, "|"))
}()

// either is a place in a text where one of several is written: ‹the vllm container|vllm|the model›.
var either = regexp.MustCompile(`‹[^›]*›`)

// oneOf chooses at each such place, and by the place's own words, so that the rest of the text may change.
func oneOf(m *identity.Machine, text string) string {
	return either.ReplaceAllStringFunc(text, func(w string) string {
		l := strings.Split(strings.Trim(w, "‹›"), "|")
		return m.Pick("dialect/"+l[0]+"|", l...)
	})
}

// habit is what somebody types on a day: the first and the last as given, and of the others, in no fixed order, most.
func habit(m *identity.Machine, who string, lines ...string) string {
	r := m.Seed.Rand("habit/" + who)
	mid := slices.Clone(lines[1 : len(lines)-1])
	r.Shuffle(len(mid), func(i, j int) { mid[i], mid[j] = mid[j], mid[i] })
	mid = mid[:len(mid)-r.IntN(1+len(mid)/2)]
	return oneOf(m, lines[0]+"\n"+strings.Join(mid, "\n")+"\n"+lines[len(lines)-1]+"\n")
}

// own says a text as the people of this install would have written it.
func own(m *identity.Machine, text string) string {
	text = oneOf(m, text)
	return spoken.ReplaceAllStringFunc(text, func(w string) string { return m.Pick("dialect/"+w, dialect[w]...) })
}
