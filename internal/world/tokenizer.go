package world

import (
	"encoding/json"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// common are words from which a tokenizer learns first.
const common = `the of and to in a is that for it as was with be by on not he his but at are this have from or had an they which one you were all her she there would their we him been has when who will no more if out so up said what its about than into them can only other time new some could these two may first then do any like my now over such our man me even most made after also did many off before must well back through years where much your way down should because long each just state those people too mister how little good world make very year still see own work men day get here old both between life being under three never know same last another while us might great go come since against right came take used himself few house use during without again place american around however home small found mrs thought went say part once general high upon school every does got united left number course war until always away something fact water though public put less think almost hand enough far took head yet better set told nothing night end why called didn eyes find going look asked later knew point next program city business give group toward days young let room word given order early number face second present several possible rather face among form often things looked become large case need four within along children church felt government best ever power thing light seemed family development interest want members mind country area others although turned done open god service problem certain kind different thus began door help means sense whole matter perhaps itself york times human law line above name example action company hands local show history five gave whether either today taken across act anything seven age social body university national experience death real past quite question money seen really information period known self free words held having tell research value system data model function return import class print file user error string index list object method type input output layer weight batch token train learning gradient network attention loss step function parameter value default config version result test code python tensor device memory cluster node server request response message content`

// tokenizerOf is the tokenizer of the small model: byte pairs, joined in the order in which they were found, as the
// tokenizers library writes it down. Every install has learnt from other texts.
func tokenizerOf(m *identity.Machine) (file []byte, vocab int64) {
	r := m.Seed.Rand("tokenizer")
	tokens := []string{"<unk>", "<s>", "</s>"}
	var letters [256]string // how the library writes bytes, so that each can be seen
	n := 0
	for b := range 256 {
		c := rune(b)
		if b < '!' || b > '~' && b < 0xa1 || b == 0xad {
			c = rune(256 + n)
			n++
		}
		letters[b] = string(c)
	}
	for b := range 256 {
		if b >= '!' && b <= '~' || b >= 0xa1 && b != 0xad {
			tokens = append(tokens, letters[b])
		}
	}
	for b := range 256 {
		if b < '!' || b > '~' && b < 0xa1 || b == 0xad {
			tokens = append(tokens, letters[b])
		}
	}
	has := map[string]bool{}
	for _, t := range tokens {
		has[t] = true
	}
	var merges [][2]string
	join := func(w string) { // from the left, which is how most frequent beginnings come about
		c, size := utf8.DecodeRuneInString(w)
		a := string(c)
		for _, c := range w[size:] {
			b := string(c)
			if !has[a+b] {
				has[a+b] = true
				tokens = append(tokens, a+b)
				merges = append(merges, [2]string{a, b})
			}
			a += b
		}
	}
	words := strings.Fields(common)
	r.Shuffle(len(words), func(i, j int) { words[i], words[j] = words[j], words[i] })
	words = words[:len(words)-r.IntN(120)]
	for _, w := range words {
		join(letters[' '] + w)
		if r.IntN(3) > 0 {
			join(w)
		}
		if r.IntN(3) == 0 {
			join(letters[' '] + strings.ToUpper(w[:1]) + w[1:])
		}
		if r.IntN(4) == 0 {
			join(w + "ing")
		}
	}
	for len(tokens)%64 != 0 { // digits, of which there is no end
		join(strconv.Itoa(1000 + r.IntN(9000))[:2+r.IntN(2)])
		if r.IntN(50) == 0 {
			join(strconv.Itoa(r.IntN(100000)))
		}
	}
	quote := func(s string) string {
		b := &strings.Builder{}
		e := json.NewEncoder(b)
		e.SetEscapeHTML(false)
		_ = e.Encode(s)
		return strings.TrimSpace(b.String())
	}
	b := &strings.Builder{}
	b.WriteString("{\n  \"version\": \"1.0\",\n  \"truncation\": null,\n  \"padding\": null,\n  \"added_tokens\": [")
	for i, t := range tokens[:3] {
		b.WriteString(pick(i > 0, ",", "") + "\n    {\n      \"id\": " + strconv.Itoa(i) + ",\n      \"content\": " + quote(t) +
			",\n      \"single_word\": false,\n      \"lstrip\": false,\n      \"rstrip\": false,\n      \"normalized\": false,\n      \"special\": true\n    }")
	}
	const level = "{\n    \"type\": \"ByteLevel\",\n    \"add_prefix_space\": false,\n    \"trim_offsets\": true,\n    \"use_regex\": true\n  }"
	b.WriteString("\n  ],\n  \"normalizer\": null,\n  \"pre_tokenizer\": " + level + ",\n  \"post_processor\": " + level + ",\n  \"decoder\": " + level +
		",\n  \"model\": {\n    \"type\": \"BPE\",\n    \"dropout\": null,\n    \"unk_token\": null,\n    \"continuing_subword_prefix\": null,\n    \"end_of_word_suffix\": null,\n    \"fuse_unk\": false,\n    \"byte_fallback\": false,\n    \"ignore_merges\": false,\n    \"vocab\": {")
	for i, t := range tokens {
		b.WriteString(pick(i > 0, ",", "") + "\n      " + quote(t) + ": " + strconv.Itoa(i))
	}
	b.WriteString("\n    },\n    \"merges\": [")
	for i, x := range merges {
		b.WriteString(pick(i > 0, ",", "") + "\n      [\n        " + quote(x[0]) + ",\n        " + quote(x[1]) + "\n      ]")
	}
	b.WriteString("\n    ]\n  }\n}")
	return []byte(b.String()), int64(len(tokens))
}
