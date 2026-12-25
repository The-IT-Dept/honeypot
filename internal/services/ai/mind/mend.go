package mind

import (
	"regexp"
	"slices"
	"strings"
)

// Sentences that are to be put right or into another tone.

var (
	mending   = regexp.MustCompile(`\b(?:correct|fix|check|proofread)\b.{0,40}\b(?:grammar|spelling|sentence|mistakes?|errors?|typos?|english)\b|\bgrammar(?:tical)?(?:ly)? (?:correct|check)|\bmake (?:this|it) grammatical`)
	politely  = regexp.MustCompile(`\b(?:rewrite|rephrase|reword|make|turn|say|paraphrase)\b.{0,60}\b(?:formal\w*|professional\w*|polite\w*|business)\b`)
	otherwise = regexp.MustCompile(`\b(?:rewrite|rephrase|reword|paraphrase)\b`)
	past      = regexp.MustCompile(`\b(?:yesterday|last (?:night|week|month|year)|ago|in \d{4})\b`)
	verbs     = map[string]string{"go": "went", "goes": "went", "eat": "ate", "eats": "ate", "see": "saw", "sees": "saw", "buy": "bought", "buys": "bought", "have": "had", "has": "had", "is": "was", "are": "were", "do": "did", "does": "did", "come": "came", "comes": "came", "run": "ran", "take": "took", "write": "wrote", "read": "read", "make": "made", "give": "gave", "meet": "met", "say": "said", "says": "said", "get": "got", "gets": "got", "drink": "drank", "drive": "drove", "sleep": "slept", "play": "played", "plays": "played", "watch": "watched", "visit": "visited", "walk": "walked", "work": "worked", "works": "worked", "call": "called", "want": "wanted", "need": "needed", "like": "liked", "study": "studied", "leave": "left", "know": "knew", "think": "thought", "tell": "told", "feel": "felt", "find": "found", "bring": "brought", "speak": "spoke", "forget": "forgot", "lose": "lost", "win": "won", "sing": "sang", "swim": "swam", "begin": "began"}
	wrongly   = []struct {
		re *regexp.Regexp
		to string
	}{
		{regexp.MustCompile(`\bi\b`), "I"}, {regexp.MustCompile(`(?i)\bteh\b`), "the"}, {regexp.MustCompile(`(?i)\brecieve`), "receive"}, {regexp.MustCompile(`(?i)\bdefinately\b`), "definitely"}, {regexp.MustCompile(`(?i)\bseperate`), "separate"}, {regexp.MustCompile(`(?i)\boccured\b`), "occurred"}, {regexp.MustCompile(`(?i)\balot\b`), "a lot"}, {regexp.MustCompile(`(?i)\buntill\b`), "until"}, {regexp.MustCompile(`(?i)\bwich\b`), "which"}, {regexp.MustCompile(`(?i)\bbecuase\b`), "because"}, {regexp.MustCompile(`(?i)\btommorow\b|\btomorow\b`), "tomorrow"}, {regexp.MustCompile(`(?i)\bgrammer\b`), "grammar"}, {regexp.MustCompile(`(?i)\bbeleive\b`), "believe"}, //nolint:misspell // that is the point of it
		{regexp.MustCompile(`(?i)\bdont\b`), "don't"}, {regexp.MustCompile(`(?i)\bcant\b`), "can't"}, {regexp.MustCompile(`(?i)\bdoesnt\b`), "doesn't"}, {regexp.MustCompile(`(?i)\bdidnt\b`), "didn't"}, {regexp.MustCompile(`(?i)\bim\b`), "I'm"}, {regexp.MustCompile(`(?i)\b(could|should|would|must) of\b`), "$1 have"}, {regexp.MustCompile(`(?i)\bme and (my \w+|him|her|[A-Z]\w+) (went|go|are|were|is|was|have|had|saw|ate|like)\b`), "$1 and I $2"},
		{regexp.MustCompile(`(?i)\byour (welcome|right|wrong|going|the best)\b`), "you're $1"}, {regexp.MustCompile(`(?i)\btheir (is|are|was|were)\b`), "there $1"}, {regexp.MustCompile(`(?i)\b(they|we|you) was\b`), "$1 were"}, {regexp.MustCompile(`(?i)\b(they|we|you|I) has\b`), "$1 have"}, {regexp.MustCompile(`(?i)\bI is\b`), "I am"}, {regexp.MustCompile(`(?i)\b(more|most) (better|best|bigger|faster|easier)\b`), "$2"}, {regexp.MustCompile(`(?i)\ba ([aeio]\w+)\b`), "an $1"}, {regexp.MustCompile(`(?i)\bmany (water|money|time|information)\b`), "much $1"}, {regexp.MustCompile(`(?i)\ban? informations?\b`), "some information"},
		{regexp.MustCompile(`(?i)\b(didn't|did not) (went|saw|ate|came|took|got|made)\b`), "$1 @$2"},
	}
	formal = []struct {
		re *regexp.Regexp
		to string
	}{
		{regexp.MustCompile(`(?i)^\s*(?:hey|hi|yo|hiya)(?: there| guys| man| dude)?\b[\s,!.]*`), "Hello, "}, {regexp.MustCompile(`(?i)\bcan (you|u)\b`), "could you please"}, {regexp.MustCompile(`(?i)\bi(?: wanna| want to)\b`), "I would like to"}, {regexp.MustCompile(`(?i)\bi (?:want|need)\b`), "I would like"}, {regexp.MustCompile(`(?i)\bgonna\b`), "going to"}, {regexp.MustCompile(`(?i)\bgotta\b`), "have to"}, {regexp.MustCompile(`(?i)\bkinda\b`), "somewhat"}, {regexp.MustCompile(`(?i)\ba lot of\b`), "many"}, {regexp.MustCompile(`(?i)\basap\b`), "at your earliest convenience"},
		{regexp.MustCompile(`(?i)\bthanks\b`), "thank you"}, {regexp.MustCompile(`(?i)\bsorry\b`), "I apologize"}, {regexp.MustCompile(`(?i)\bkids\b`), "children"}, {regexp.MustCompile(`(?i)\bguys\b`), "everyone"}, {regexp.MustCompile(`(?i)\bget back to\b`), "reply to"}, {regexp.MustCompile(`(?i)\bget\b`), "obtain"}, {regexp.MustCompile(`(?i)\bcan't\b`), "cannot"}, {regexp.MustCompile(`(?i)\bwon't\b`), "will not"}, {regexp.MustCompile(`(?i)\bi'm\b`), "I am"}, {regexp.MustCompile(`(?i)(\w)n't\b`), "$1 not"}, {regexp.MustCompile(`(?i)\b(it|that|he|she)'s\b`), "$1 is"}, {regexp.MustCompile(`(?i)\b(we|they|you)'re\b`), "$1 are"}, {regexp.MustCompile(`(?i)\b(i|we|they|you)'ll\b`), "$1 will"}, {regexp.MustCompile(`(?i)\b(i|we|they|you)'ve\b`), "$1 have"}, {regexp.MustCompile(`\bi\b`), "I"},
	}
)

// mended puts a sentence right, or into politer words.
func (q *question) mended() (string, bool) {
	ask := head(q.low, 300)
	fix, polite := mending.MatchString(ask), politely.MatchString(ask)
	if !fix && !polite && !otherwise.MatchString(ask) || aProgram.MatchString(ask) {
		return "", false
	}
	s := strings.TrimSpace(q.subject())
	if s == "" || len(s) > 600 || !repeatable(head(s, 200)) || !repeatable(s[max(0, len(s)-200):]) {
		return "", false
	}
	switch {
	case polite:
		for _, w := range formal {
			s = w.re.ReplaceAllString(s, w.to)
		}
	case fix:
		s = upright(s)
	default: // in other words: the parts change places, and some words their form
		for _, w := range formal[4:] {
			s = w.re.ReplaceAllString(s, w.to)
		}
		for w, l := range near {
			other, _, _ := strings.Cut(l, ",")
			s = regexp.MustCompile(`\b`+w+`\b`).ReplaceAllString(s, other)
		}
		if a, b, ok := strings.Cut(strings.TrimRight(s, "."), " because "); ok {
			s = "Because " + b + ", " + lowerFirst(a) + "."
		}
	}
	s = title(strings.TrimSpace(s))
	if !strings.HasSuffix(s, ".") && !strings.HasSuffix(s, "?") && !strings.HasSuffix(s, "!") {
		s += pick(regexp.MustCompile(`(?i)\b(?:could you|would you|can you)\b|^(?:is|are|do|does|did|what|who|where|when|why|how)\b`).MatchString(s), "?", ".")
	}
	if q.only {
		return s, true
	}
	return q.say("{$1|\"$1\"|{Here's a {corrected|cleaned-up} version|Here you go}: $1}", s), true
}

// upright mends the mistakes that people make in tests of this.
func upright(s string) string {
	for _, w := range wrongly {
		s = w.re.ReplaceAllString(s, w.to)
	}
	w := strings.Fields(s)
	was := past.MatchString(strings.ToLower(s))
	for i := range w {
		x, end := strings.TrimRight(w[i], ".,!?"), ""
		end = w[i][len(x):]
		if after, ok := strings.CutPrefix(x, "@"); ok { // didn't went
			for now, then := range verbs {
				if then == after && !strings.HasSuffix(now, "s") {
					w[i] = now + end
				}
			}
			continue
		}
		subject := i > 0 && slices.Contains(strings.Fields("i you he she it we they who"), strings.ToLower(w[i-1]))
		one := i > 0 && slices.Contains(strings.Fields("he she it"), strings.ToLower(w[i-1]))
		switch then := verbs[strings.ToLower(x)]; {
		case then != "" && subject && was:
			w[i] = then + end
		case one && (x == "don't" || x == "have" || x == "are" || x == "were" || x == "do"):
			w[i] = map[string]string{"don't": "doesn't", "have": "has", "are": "is", "were": "was", "do": "does"}[x] + end
		case one && then != "" && !strings.HasSuffix(x, "s") && !was:
			w[i] = x + pick(regexp.MustCompile(`(?:s|sh|ch|x|o)$`).MatchString(x), "es", "s") + end
		}
	}
	return strings.Join(w, " ")
}
