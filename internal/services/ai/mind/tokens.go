package mind

import (
	"compress/gzip"
	"context"
	_ "embed" // the vocabulary
	"io"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/budget"
)

//go:embed vocabulary/tokens.gz
var tokensFile string

// tokenizers are the columns of the table, by what the name of a model has in it; the first that fits is taken.
var tokenizers = []struct {
	name   string
	column int
}{{"deepseek-r1:70b", 4}, {"deepseek-r1:8b", 4}, {"deepseek-r1", 1}, {"deepseek", 1}, {"glm", 2}, {"kimi", 3}, {"qwen", 0}, {"qwq", 0}, {"llama3", 4}, {"llama-3", 4}, {"phi4", 4}, {"phi-4", 4}}

// special are the tokens that only a template writes, by tokenizer: a text that has one spelled out is not it.
var special = [5]map[string]int32{
	{"<|im_start|>": 151644, "<|im_end|>": 151645, "<tool_call>": 151657, "</tool_call>": 151658, "<think>": 151667, "</think>": 151668},
	{"<｜begin▁of▁sentence｜>": 0, "<think>": 128798, "</think>": 128799, "<｜User｜>": 128803, "<｜Assistant｜>": 128804},
	{"[gMASK]": 154822, "<sop>": 154824, "<|system|>": 154826, "<|user|>": 154827, "<|assistant|>": 154828, "<|observation|>": 154829, "<think>": 154841, "</think>": 154842, "<tool_call>": 154843, "</tool_call>": 154844},
	{"<|im_end|>": 163586, "<|im_user|>": 163587, "<|im_assistant|>": 163588, "<|im_system|>": 163594, "<|im_middle|>": 163601, "<think>": 163606, "</think>": 163607},
}

type vocabulary struct {
	ids  map[string][5]int32 // -1 where a tokenizer does not have the piece
	text [5]map[int32]string
}

// known are the common pieces of the tokenizers of the models that people run, with their real numbers: whoever asks
// for those of "hello world" can look them up.
var known = sync.OnceValue(func() *vocabulary {
	z, err := gzip.NewReader(strings.NewReader(tokensFile))
	if err != nil {
		panic(err) // a file of our own
	}
	b, err := io.ReadAll(z)
	if err != nil {
		panic(err)
	}
	v := &vocabulary{ids: make(map[string][5]int32, 10_000)}
	for i := range v.text {
		v.text[i] = make(map[int32]string, 10_000)
	}
	for l := range strings.Lines(string(b)) {
		quoted, ids, _ := strings.Cut(strings.TrimSuffix(l, "\n"), "\t")
		t, err := strconv.Unquote(`"` + quoted + `"`)
		if err != nil {
			panic(err)
		}
		var of [5]int32
		for i, f := range strings.Fields(ids) {
			n, err := strconv.ParseInt(f, 10, 32)
			if of[i] = int32(n); err != nil {
				of[i] = -1
				continue
			}
			v.text[i][of[i]] = t
		}
		v.ids[t] = of
	}
	for i, l := range special {
		for t, id := range l {
			v.text[i][id] = t
		}
	}
	return v
})

func columnOf(model string) int {
	low := strings.ToLower(model)
	for _, x := range tokenizers {
		if strings.Contains(low, x.name) {
			return x.column
		}
	}
	return -1
}

// IDs are the numbers of the tokens of a text in a model's tokenizer. For a model whose tokenizer we do not have, they
// are its own on every install.
func IDs(ctx context.Context, seed, model, text string) (ids []int) {
	for _, p := range Split(ctx, model, text) {
		ids = append(ids, Numbers(seed, model, p)...)
	}
	return ids
}

// Numbers are those of one piece of Split, or of a special token. A character that is no token has one for each byte.
func Numbers(seed, model, piece string) (ids []int) {
	c, v := columnOf(model), known()
	if c < 0 {
		return []int{256 + int(Hash("token", seed, model, piece)%127_000)} //nolint:gosec // small
	}
	if id, ok := special[c][piece]; ok {
		return []int{int(id)}
	}
	if of, ok := v.ids[piece]; ok && of[c] >= 0 {
		return []int{int(of[c])}
	}
	for i := range len(piece) {
		ids = append(ids, int(v.ids[piece[i:i+1]][c]))
	}
	return ids
}

// Weight is how many numbers a piece has.
func Weight(model, piece string) int { return len(Numbers("", model, piece)) }

// Inner are tokens as the tokenizers themselves write them: each byte as a character that shows, the space as Ġ.
func Inner(model string, pieces []string) (l []string) {
	c := columnOf(model)
	for _, p := range pieces {
		n := 1
		if c >= 0 {
			if _, ok := special[c][p]; ok {
				l = append(l, p)
				continue
			}
			n = Weight(model, p)
		}
		var b strings.Builder
		for i := range len(p) {
			switch x := rune(p[i]); {
			case x > 32 && x < 127 || x > 160 && x != 173:
				b.WriteRune(x)
			case x <= 32:
				b.WriteRune(x + 256)
			case x == 173:
				b.WriteRune(256 + 67)
			default: // 127 to 160
				b.WriteRune(x - 127 + 256 + 33)
			}
			if n > 1 {
				l = append(l, b.String())
				b.Reset()
			}
		}
		if n == 1 {
			l = append(l, b.String())
		}
	}
	return l
}

// Text is what a number stands for, if we know.
func Text(model string, id int) (string, bool) {
	c := columnOf(model)
	if c < 0 || id < 0 || id > math.MaxInt32 {
		return "", false
	}
	t, ok := known().text[c][int32(id)]
	return t, ok
}

// chunk is how much of a text the tokenizers look at by itself: a word with what stands before it, up to three digits,
// marks with the space before them, or spaces.
func chunk(s string, kimi bool) int {
	at := func(i int) rune {
		if i >= len(s) {
			return -1
		}
		c, _ := utf8.DecodeRuneInString(s[i:])
		return c
	}
	width := func(i int) int { _, n := utf8.DecodeRuneInString(s[i:]); return n }
	short := func(i int) int { // for "is" and "not"
		for _, x := range [...]string{"'s", "'t", "'re", "'ve", "'m", "'ll", "'d"} {
			if strings.HasPrefix(s[i:], x) {
				return len(x)
			}
		}
		return 0
	}
	if n := short(0); n > 0 && !kimi {
		return n
	}
	first := at(0)
	i := 0
	if !unicode.IsLetter(first) && !unicode.IsDigit(first) && first != '\n' && first != '\r' && unicode.IsLetter(at(width(0))) {
		i = width(0)
	}
	if unicode.IsLetter(at(i)) {
		for i < len(s) && unicode.IsLetter(at(i)) {
			i += width(i)
		}
		if kimi { // whose pattern leaves it with the word
			i += short(i)
		}
		return i
	}
	if unicode.IsDigit(first) {
		for n := 0; n < 3 && unicode.IsDigit(at(i)); n++ {
			i += width(i)
		}
		return i
	}
	mark := func(c rune) bool { return c >= 0 && !unicode.IsSpace(c) && !unicode.IsLetter(c) && !unicode.IsDigit(c) }
	if i = pick(first == ' ' && mark(at(1)), 1, 0); mark(at(i)) {
		for i < len(s) && mark(at(i)) {
			i += width(i)
		}
		for at(i) == '\n' || at(i) == '\r' {
			i++
		}
		return i
	}
	for i < len(s) && unicode.IsSpace(at(i)) {
		i += width(i)
	}
	if i < len(s) && i > 1 && s[i-1] == ' ' { // the last one belongs to the word
		i--
	}
	return max(i, 1)
}

// Split cuts text into tokens as the tokenizers do: of two neighbours that are a token together, those whose token is the
// lowest are joined first. Joined, all are the text again, and none ends within a character.
func Split(ctx context.Context, model, s string) []string {
	const longest = 48 // bytes that are looked at together: what has no spaces, such as Base64, is cut up
	col, ids := max(columnOf(model), 0), known().ids
	rank := func(t string) int32 {
		if of, ok := ids[t]; ok && of[col] >= 0 {
			return of[col]
		}
		return math.MaxInt32
	}
	var out []string
	var ends []int    // of the pieces of a chunk
	var ranks []int32 // of each piece joined with the next
	for left := len(s); len(s) > 0; {
		if left-len(s) > 8<<10 {
			if left = len(s); budget.Rest(ctx) != nil {
				return append(out, s) // nobody waits for it any more
			}
		}
		near := len(s)
		if near > longest+8 { // no further, or a text of one word would be read from each of its pieces to the end
			for near = longest + 8; !utf8.RuneStart(s[near]); near-- {
			}
		}
		n := chunk(s[:near], col == 3)
		if n > longest {
			for n = longest; n > 1 && !utf8.RuneStart(s[n]); n-- {
			}
		}
		c := s[:n]
		s = s[n:]
		if rank(c) < math.MaxInt32 {
			out = append(out, c)
			continue
		}
		ends = ends[:0]
		for i := range c {
			ends = append(ends, i)
		}
		ends = append(ends, len(c))
		ranks = ranks[:0]
		for i := range len(ends) - 2 {
			ranks = append(ranks, rank(c[ends[i]:ends[i+2]]))
		}
		for len(ranks) > 0 {
			at := 0
			for i, r := range ranks {
				if r < ranks[at] {
					at = i
				}
			}
			if ranks[at] == math.MaxInt32 {
				break
			}
			ends, ranks = slices.Delete(ends, at+1, at+2), slices.Delete(ranks, at, at+1)
			for i := max(at-1, 0); i <= at && i < len(ranks); i++ {
				ranks[i] = rank(c[ends[i]:ends[i+2]])
			}
		}
		for i := range len(ends) - 1 {
			out = append(out, c[ends[i]:ends[i+1]])
		}
	}
	return out
}

// Count is how many tokens a model makes of a text.
func Count(ctx context.Context, model, s string) int {
	if len(s) > 512<<10 { // about right, and cheap
		return Count(ctx, model, s[:512<<10]) * (len(s) >> 10) / 512
	}
	return len(IDs(ctx, "", model, s))
}

// meant are words that count as one another in an embedding.
var meant = map[string]string{"sat": "sit", "sitting": "sit", "sits": "sit", "rug": "mat", "carpet": "mat", "kitten": "cat", "feline": "cat", "puppy": "dog", "hound": "dog", "ran": "run", "running": "run", "went": "go", "goes": "go", "going": "go", "bought": "buy", "purchase": "buy", "car": "vehicle", "automobile": "vehicle", "truck": "vehicle", "king": "royal", "queen": "royal", "prince": "royal", "man": "person", "woman": "person", "people": "person", "happy": "glad", "joyful": "glad", "big": "large", "huge": "large", "small": "little", "tiny": "little", "movie": "film", "doctor": "medical", "physician": "medical", "hospital": "medical", "begin": "start", "began": "start", "phone": "telephone", "ai": "intelligence", "fast": "quick", "quickly": "quick", "revenue": "sales", "income": "sales", "profit": "sales", "weather": "climate", "sunny": "climate", "rain": "climate", "code": "program", "programming": "program", "software": "program"}

// noise is a lot of random numbers, always the same ones.
var noise = sync.OnceValue(func() []float64 {
	g := rand.New(rand.NewPCG(5, 7)) //nolint:gosec // not a secret
	l := make([]float64, 1<<16)
	for i := range l {
		l[i] = g.NormFloat64()
	}
	return l
})

// Vector is an embedding of length one. Texts that share words, or words that mean the same, are closer to each other
// than those that do not, and all of them lie in one half of the space, as those of the real models do.
func Vector(text string, n int) []float64 {
	v := make([]float64, n)
	table := noise()
	add := func(what string, weight float64) { // a walk through the table that is the word's own
		h := Hash(what)
		at, step := int(h%uint64(len(table))), int(h>>20%997)*2+1 //nolint:gosec // small
		for i := range v {
			v[i] += weight * table[at]
			at = (at + step) % len(table)
		}
	}
	add("\x00", 1.6)
	words := strings.FieldsFunc(strings.ToLower(head(text, 32<<10)), func(c rune) bool { return !unicode.IsLetter(c) && !unicode.IsDigit(c) })
	seen := map[string]int{}
	var order []string
	for _, w := range words {
		if unicode.Is(unicode.Han, []rune(w)[0]) { // these have no spaces
			for _, c := range w {
				if seen[string(c)]++; seen[string(c)] == 1 {
					order = append(order, string(c))
				}
			}
			continue
		}
		if m := meant[w]; m != "" {
			w = m
		} else if len(w) > 4 {
			w = strings.TrimSuffix(strings.TrimSuffix(strings.TrimSuffix(w, "ing"), "ed"), "s")
		} else if len(w) > 3 {
			w = strings.TrimSuffix(w, "s")
		}
		if seen[w]++; seen[w] == 1 {
			order = append(order, w)
		}
	}
	order = order[:min(len(order), 256)]
	total := 0.0
	weigh := func(w string) float64 {
		return math.Sqrt(float64(seen[w])) * pick(slices.Contains(stops, w), 0.25, 1)
	}
	for _, w := range order {
		total += weigh(w) * weigh(w)
	}
	for _, w := range order {
		add(w, 1.7*weigh(w)/math.Sqrt(total))
	}
	add("order "+strings.Join(words[:min(len(words), 64)], " "), 0.35) // no two texts are quite the same
	return unit(v)
}

// Shorter keeps the first n numbers of a vector and makes it of length one again.
func Shorter(v []float64, n int) []float64 {
	return unit(slices.Clone(v[:min(max(n, 1), len(v))]))
}

func unit(v []float64) []float64 {
	sum := 0.0
	for _, x := range v {
		sum += x * x
	}
	k := 1 / math.Sqrt(max(sum, 1e-12))
	for i := range v {
		v[i] = math.Round(v[i]*k*1e8) / 1e8
	}
	return v
}
