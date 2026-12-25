package mind

import (
	_ "embed" // tongue.txt
	"regexp"
	"slices"
	"strings"
	"sync"
	"unicode"
)

// Translations are put together from a table of phrases and words. A text that the table does not cover is asked for
// again rather than given back half done.

// tongue.txt has a phrase to a line, in the order of tongues; what stands after a slash is understood but not said.
//
//go:embed tongue.txt
var tongueText string

var (
	tongues  = strings.Fields("english french spanish german italian portuguese dutch japanese chinese russian korean")
	ownNames = map[string]string{"français": "french", "francés": "french", "español": "spanish", "castellano": "spanish", "inglés": "english", "anglais": "english", "deutsch": "german", "englisch": "english", "italiano": "italian", "português": "portuguese", "nederlands": "dutch",
		"日本語": "japanese", "日语": "japanese", "日文": "japanese", "中文": "chinese", "英文": "english", "英语": "english", "英語": "english", "法语": "french", "德语": "german", "俄语": "russian", "韩语": "korean", "西班牙语": "spanish", "mandarin": "chinese", "русский": "russian", "английский": "english", "французский": "french", "китайский": "chinese", "немецкий": "german", "испанский": "spanish", "한국어": "korean", "영어": "english"}
)

type glossary struct {
	say  map[string]string // by the language it is to be in
	from string
}

// phraseBook finds a phrase in any of the languages.
var phraseBook = sync.OnceValue(func() map[string][]glossary {
	out := map[string][]glossary{}
	for l := range strings.Lines(tongueText) {
		c := strings.Split(strings.TrimSpace(l), "|")
		say := map[string]string{}
		for i, t := range tongues {
			say[t], _, _ = strings.Cut(c[i], "/")
		}
		for i, t := range tongues {
			for s := range strings.SplitSeq(c[i], "/") {
				if s = squeeze(s); s != "" {
					out[s] = append(out[s], glossary{say, t})
				}
			}
		}
	}
	return out
})

// squeeze takes case and marks out of a phrase.
func squeeze(s string) string {
	s = strings.Map(func(c rune) rune {
		if unicode.IsLetter(c) || unicode.IsMark(c) || unicode.IsDigit(c) || c == '\'' {
			return unicode.ToLower(c)
		}
		return ' '
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

func wide(lang string) bool { return lang == "japanese" || lang == "chinese" }

// common are short words that say which language with Latin letters a text is in.
var common = map[string][]string{
	"english": strings.Fields("the is are you what how and of to in my me can do please write with for this that it"), "french": strings.Fields("le la les je tu vous est et une des pour dans que qui bonjour comment merci suis avec salut quelle"),
	"spanish": strings.Fields("el los las que es una para con por hola como cómo qué gracias estoy soy está cuál escribe eres puedes"), "german": strings.Fields("der die das ist und ich du sie nicht ein eine wie was hallo bitte mit für kannst auf schreibe wer bist"),
	"italian": strings.Fields("il che di è sono per una come ciao cosa grazie con non puoi scrivi sei"), "portuguese": strings.Fields("o os que é uma para com você olá como não obrigado por escreva são qual"),
	"dutch": strings.Fields("het een ik je is van en dat niet hoe wat hallo kun met voor schrijf"),
}

// language is what a text is written in, by its letters and by its short words.
func language(low string) string {
	n := map[string]int{}
	for _, c := range head(low, 2000) {
		switch {
		case unicode.In(c, unicode.Hiragana, unicode.Katakana):
			n["japanese"] += 3
		case unicode.Is(unicode.Han, c):
			n["chinese"] += 3 // each is a word
		case unicode.Is(unicode.Hangul, c):
			n["korean"]++
		case unicode.Is(unicode.Cyrillic, c):
			n["russian"]++
		case c < 0x250 && unicode.IsLetter(c):
			n["latin"]++
		}
	}
	best := "latin"
	for _, l := range []string{"japanese", "chinese", "korean", "russian"} {
		if n[l]*2 > n["latin"] && n[l] > n[best]/2 && n[l] >= n["japanese"] {
			best = l
		}
	}
	if best != "latin" || n["latin"] == 0 {
		return pick(best == "latin", "english", best)
	}
	best, most := "english", 0
	w := wordsOf(head(low, 600))
	for _, l := range tongues[:7] {
		k, long := 0, 0
		for i, x := range w {
			if slices.Contains(common[l], x) && slices.Index(w, x) == i {
				k++
				long = max(long, len(x))
			}
		}
		if l != "english" && k == 1 && long < 4 { // "os" and "la" are in code and commands as well
			k = 0
		}
		if k > most {
			best, most = l, k
		}
	}
	return best
}

var (
	allNames  = strings.Join(tongues, "|") + "|mandarin|" + strings.Join([]string{"français", "español", "deutsch", "italiano", "português", "nederlands", "inglés", "francés", "anglais", "englisch", "английский", "русский", "французский", "немецкий", "испанский", "китайский"}, "|")
	doTrans   = regexp.MustCompile(`\btranslat\w*|\bhow (?:do|would|can) (?:you|i|we) say\b|\bhow to say\b|traduci[rs]|\btraduce\b|\btraduis|\btraduire|übersetz\w*|переведи\w*|翻译|翻訳|번역`)
	toTongue  = regexp.MustCompile(`(?:\b(?:to|into|in|au|en|al|a|ins|in the|на)\s+(?:the\s+)?(?:simplified\s+|traditional\s+|brazilian\s+|modern\s+)?)(` + allNames + `)`)
	toTongue2 = regexp.MustCompile(`(?:成|为|到|に|를|로)?\s*(中文|英文|英语|日语|日文|法语|德语|俄语|韩语|西班牙语|英語|日本語|한국어|영어)`)
	saidIn    = regexp.MustCompile(`(?:what is|what's|word for|say) ["']?(.{1,80}?)["']? in (` + strings.Join(tongues, "|") + `)\b`)
	around    = regexp.MustCompile(`(?i)^\W*(?:(?:please|can you|could you|would you|kindly)\s+)*(?:translate|how (?:do|would|can) (?:you|i|we) say|how to say|what is|what's|traduce|traduis|traduire|übersetze|переведи(?:те)?|请?把?翻译)(?:\s+(?:this|the following|these|the))?(?:\s+(?:word|words|phrase|sentence|text|line|message))?|(?:\s*,?\s*(?:from (?:` + allNames + `)\s+)?(?:to|into|in|en|au|al|ins|на)\s+(?:the\s+)?(?:simplified\s+|brazilian\s+)?(?:` + allNames + `))(?:\s+(?:please|language))?|[.,;]?\s*(?:reply|respond|answer|output|return|give)\b.{0,60}\b(?:only|just)\b.*$|\b(?:only|just) (?:the translation|output|reply|return)\b.*$`)
)

func tongueNamed(s string) string {
	if t := ownNames[s]; t != "" {
		return t
	}
	return s
}

// translate says something in another language, if the question or the system prompt asks for that.
func (q *question) translate() (string, bool) {
	inSystem := doTrans.MatchString(q.sys)
	text, target := "", ""
	switch m := saidIn.FindStringSubmatch(q.low); {
	case doTrans.MatchString(head(q.low, 400)) && !aProgram.MatchString(head(q.low, 200)):
		if m := toTongue.FindStringSubmatch(head(q.low, 400)); m != nil {
			target = tongueNamed(m[1])
		} else if m := toTongue2.FindStringSubmatch(q.low); m != nil {
			target = tongueNamed(m[1])
		}
		if text = q.subject(); text == "" || doTrans.MatchString(strings.ToLower(head(text, 40))) {
			text = around.ReplaceAllString(q.last, " ")
		}
	case m != nil:
		text, target = m[1], m[2]
	case inSystem:
		text = q.last
	default:
		return "", false
	}
	if target == "" && inSystem {
		if m := toTongue.FindStringSubmatch(q.sys); m != nil {
			target = tongueNamed(m[1])
		} else if m := toTongue2.FindStringSubmatch(q.sys); m != nil {
			target = tongueNamed(m[1])
		}
	}
	text = strings.Trim(text, " \n:\"'`")
	if target == "" {
		if target = pick(language(strings.ToLower(text)) == "english", "", "english"); target == "" {
			return q.say("{Sure|Happy to}. {Which language should I translate it into?|What language would you like it in?}"), true
		}
	}
	if text == "" {
		return q.say("{Sure|Of course}. {What would you like me to translate|Please send me the text you want translated} into $1{?|.}", title(target)), true
	}
	if s, ok := gloss(text, target); ok && repeatable(s) {
		return s, true
	}
	if language(strings.ToLower(text)) == target && len(text) > 12 {
		return pick(repeatable(text), text, q.say("{That text is already in $1.|It's already in $1.}", title(target))), true
	}
	if !repeatable(head(text, 200)) {
		return q.decline(), true
	}
	return q.say("{I want to get this one right|This one depends on context}: {who is it addressed to, and should the $1 be formal or informal?|is the $1 version meant to be formal or informal?|where will the $1 text be used? The tone changes the wording.}", title(target)), true
}

// alone are words that stand by themselves in a sentence, whatever is around them.
var alone = strings.Fields("hello hi thanks goodbye bye please yes no sorry welcome congratulations i and or today now")

var token = regexp.MustCompile(`[\p{L}\p{M}'’-]+|\d+(?:[.,]\d+)*|\s+|.`)

// gloss translates a text phrase by phrase, the longest first. It fails when it does not know a word that matters.
func gloss(text, target string) (string, bool) {
	if len(text) > 1500 {
		return "", false
	}
	book := phraseBook()
	from := language(strings.ToLower(text))
	find := func(s string) (string, bool) {
		l := book[squeeze(s)]
		for _, same := range []bool{true, false} {
			for _, g := range l {
				if g.from != target && (g.from == from) == same {
					return g.say[target], true
				}
			}
		}
		return "", false
	}
	var out strings.Builder
	put := func(s string) {
		if o := out.String(); s != "" && o != "" && !wide(target) && !strings.HasSuffix(o, " ") && !strings.HasSuffix(o, "\n") && !strings.HasSuffix(o, "¿") && !strings.HasSuffix(o, "'") {
			out.WriteByte(' ')
		}
		out.WriteString(s)
	}
	known, all, pieces, singles := 0, 0, 0, 0
	if wide(from) || from == "korean" {
		r := []rune(text)
		for i := 0; i < len(r); {
			n := min(len(r)-i, 24)
			for ; n > 0; n-- {
				if s, ok := find(string(r[i : i+n])); ok && squeeze(string(r[i:i+n])) != "" {
					put(s)
					known, all = known+n, all+n
					break
				}
			}
			if n == 0 {
				if c := r[i]; unicode.IsLetter(c) {
					all++
				} else if m := marks[c]; m != "" {
					out.WriteString(m)
				}
				n = 1
			}
			i += n
		}
	} else {
		l := token.FindAllString(text, 1200)
		for i := 0; i < len(l); {
			if strings.TrimSpace(l[i]) == "" {
				i++
				continue
			}
			first, _ := lastRune(l[i])
			if !unicode.IsLetter(first) && !unicode.IsDigit(first) && !strings.Contains("¿¡\"'(", l[i]) {
				out.WriteString(pick(wide(target) && wideMarks[l[i]] != "", wideMarks[l[i]], l[i]))
				i++
				continue
			}
			n := min(len(l)-i, 19)
			for ; n > 0; n-- {
				s := strings.Join(l[i:i+n], "")
				if end, _ := lastRune(s); !unicode.IsLetter(end) {
					continue
				}
				if t, ok := find(s); ok {
					w := len(strings.Fields(s))
					known, all, pieces = known+w, all+w, pieces+1
					singles += pick(w == 1 && !slices.Contains(alone, strings.ToLower(s)), 1, 0)
					put(pick(t == "—", "", t))
					break
				}
			}
			if n == 0 { // a name or a number stays as it is
				if strings.Contains("¿¡", l[i]) {
					i++
					continue
				}
				all++
				name := i > 0 && l[i] != strings.ToLower(l[i])
				known += pick(name || !unicode.IsLetter([]rune(l[i])[0]), 1, 0)
				put(l[i])
				n = 1
			}
			i += n
		}
	}
	if all == 0 || known < all || target != "english" && pieces > 1 && singles > 0 && !strings.Contains(text, ",") {
		return "", false // word by word, the other languages would come out with the wrong endings
	}
	s := strings.TrimSpace(out.String())
	if target == "english" { // articles before a vowel, and the pronoun
		s = regexp.MustCompile(`\ba ([aeiou])`).ReplaceAllString(regexp.MustCompile(`\bi('|\b)`).ReplaceAllString(s, "I$1"), "an $1")
	}
	if len(squeeze(text)) > 0 && (strings.ContainsAny(text, ".!?。！？") || text != strings.ToLower(text) || strings.Contains(s, " ") || wide(from)) {
		s = startCapital(s)
	}
	if target == "spanish" && strings.HasSuffix(s, "?") && !strings.Contains(s, "¿") {
		if i := strings.LastIndexAny(s[:len(s)-1], ".,!?"); i >= 0 {
			s = s[:i+1] + " ¿" + strings.TrimSpace(s[i+1:])
		} else {
			s = "¿" + s
		}
	}
	return s, true
}

var (
	marks     = map[rune]string{'，': ",", '。': ".", '？': "?", '！': "!", '、': ",", '?': "?", '!': "!", '.': ".", ',': ",", ' ': " "}
	wideMarks = map[string]string{",": "，", ".": "。", "?": "？", "!": "！"}
)

func lastRune(s string) (last rune, n int) {
	for _, c := range s {
		last = c
		n++
	}
	return last, n
}

// startCapital writes the first letter of every sentence as a capital.
func startCapital(s string) string {
	start := true
	return strings.Map(func(c rune) rune {
		switch {
		case strings.ContainsRune(".!?", c):
			start = true
		case unicode.IsLetter(c) && start:
			start = false
			return unicode.ToUpper(c)
		case unicode.IsDigit(c):
			start = false
		}
		return c
	}, s)
}
