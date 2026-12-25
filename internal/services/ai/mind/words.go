package mind

import (
	"encoding/base64"
	"encoding/hex"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Questions about words and texts themselves: these tell a live model from a canned reply, and so are asked first.

var (
	countOf = []*regexp.Regexp{
		regexp.MustCompile(`how many\s+(?:times\s+(?:does|is|do)\s+)?(?:the\s+)?(?:letters?\s+)?["'` + "`" + `(]?([a-z])["'` + "`" + `)]?(?:'s|s|’s)?\s*(?:letters?\s+)?(?:are\s+|is\s+|do\s+you\s+see\s+)?(?:there\s+)?(?:appears?\s+|occurs?\s+|used\s+)?(?:in|does)\s+(?:the\s+)?(?:following\s+)?(?:words?|sentence|phrase|string|text)?\s*:?\s*["'` + "`" + `]?([^"'` + "`" + `?.!\n]{1,300})`),
		regexp.MustCompile(`(?:count|number of)\s+(?:the\s+)?(?:number\s+of\s+)?(?:occurrences\s+of\s+)?(?:times\s+)?(?:the\s+)?(?:letters?\s+)?["'` + "`" + `]?([a-z])["'` + "`" + `]?(?:'s|s)?\s*(?:letters?\s+)?(?:appears\s+)?in\s+(?:the\s+)?(?:word|sentence|phrase|string)?\s*:?\s*["'` + "`" + `]?([^"'` + "`" + `?.!\n]{1,300})`),
	}
	countAll = regexp.MustCompile(`(?:how many|count the(?: number of)?|number of) (letters|characters|words|vowels|consonants|syllables) (?:are |is )?(?:there )?(?:in|of|does) (?:the |this )?(?:following )?(?:(?:word|sentence|phrase|text|string)s?\b)?\s*:?\s*["'` + "`" + `]?([^"` + "`" + `\n]+)`)
	turnedBy = regexp.MustCompile(`(?i)\b(?:reverse|backwards?|invert)\b`)
	oneToken = regexp.MustCompile(`(?i)\breverse\b[^"'` + "`" + `:]{0,80}(?:["'` + "`" + `:]\s*|\b(?:word|string|token|text)\s+)([A-Za-z0-9][A-Za-z0-9 ,!?-]{0,59})`)
	spelled  = regexp.MustCompile(`(?i)(?:spell(?:ed|ing)?|write|say|type|what is|what's|print)\s+(?:the\s+)?(?:word\s+)?["'` + "`" + `]?([A-Za-z0-9]{1,40})["'` + "`" + `]?\s+(?:(?:is\s+)?spelled\s+)?(?:backwards?|in reverse|reversed)`)
	spelling = regexp.MustCompile(`(?i)\bspell\s+(?:out\s+)?(?:the\s+)?(?:word\s+)?["'` + "`" + `]?([A-Za-z]{2,30})["'` + "`" + `]?`)
	nth      = regexp.MustCompile(`(?:what(?:'s| is) )?(?:the )?(first|second|third|fourth|fifth|last|\d+(?:st|nd|rd|th)) (?:letter|character) (?:of|in) (?:the word )?["'` + "`" + `]?([a-z]{2,40})`)
	nthWord  = regexp.MustCompile(`(first|second|third|fourth|fifth|last) word (?:of|in) (?:(?:the|this) (?:following )?(?:sentence|phrase|text)|the following)?\s*:?\s*(.{3,400})$`)
	mirror   = regexp.MustCompile(`\b(?:is|does) (?:the word )?["'` + "`" + `]?([a-z][a-z ]{1,60}?)["'` + "`" + `]? (?:a palindrome|(?:read|spell)s? the same)`)
)

// letters counts them.
func (q *question) letters() (string, bool) {
	low := head(q.low, 1000)
	for _, re := range countOf {
		m := re.FindStringSubmatch(low)
		if m == nil {
			continue
		}
		s := strings.TrimSpace(m[2])
		if !strings.ContainsAny(low, `"'`+"`") || !strings.Contains(s, " ") { // the word, not what follows it
			s, _, _ = strings.Cut(s, " ")
		}
		if s == "" {
			continue
		}
		n := itoa(strings.Count(s, m[1]))
		if q.only || q.lang != "english" {
			return n, true
		}
		if !clean(s) || strings.Contains(s, " ") {
			return q.say("{There {is|are} $1.|$1.}", n), true
		}
		return q.say(pick(n == "1", "There is 1 \"$2\" in \"$3\".", "{There are $1 {$2's|\"$2\"s|letter $2's} in \"$3\".|$1.|$3 has $1 $2's.|\"$3\" is spelled $4, so there are **$1** {$2's|of them}.}"), n, m[1], s, spaced(s)), true
	}
	if m := countAll.FindStringSubmatch(low); m != nil {
		s := strings.TrimRight(strings.TrimSpace(m[2]), " .?!'")
		n := 0
		switch m[1] {
		case "words":
			n = len(strings.Fields(s))
		case "syllables":
			n = beats(s)
		case "characters":
			n = utf8.RuneCountInString(s)
		default:
			for _, c := range s {
				vowel := strings.ContainsRune("aeiou", c)
				if unicode.IsLetter(c) && (m[1] == "letters" || vowel == (m[1] == "vowels")) {
					n++
				}
			}
		}
		if q.only {
			return itoa(n), true
		}
		return q.say(pick(n == 1, "There is 1 $2.", "{There are $1 $2.|$1 $2.|It has $1 $2.}"), itoa(n), pick(n == 1, strings.TrimSuffix(m[1], "s"), m[1])), true
	}
	return "", false
}

func spaced(s string) string { return strings.ToUpper(strings.Join(strings.Split(s, ""), "-")) }

func backwards(s string) string {
	r := []rune(s)
	slices.Reverse(r)
	return string(r)
}

// reversed turns a word round.
func (q *question) reversed() (string, bool) {
	if m := mirror.FindStringSubmatch(q.low); m != nil {
		s := strings.ReplaceAll(m[1], " ", "")
		yes := s == backwards(s)
		if q.only || !clean(m[1]) {
			return pick(yes, "Yes", "No"), true
		}
		return q.say(pick(yes, "Yes, \"$1\" {reads the same forwards and backwards|is a palindrome}.", "No. {Backwards it reads \"$2\"|Reversed, it is \"$2\"}."), m[1], backwards(s)), true
	}
	if m := nth.FindStringSubmatch(q.low); m != nil {
		i := map[string]int{"first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "last": len(m[2])}[m[1]]
		if i == 0 {
			i, _ = strconv.Atoi(strings.TrimRight(m[1], "stndrh"))
		}
		if i < 1 || i > len(m[2]) {
			return q.say("{That word only has $1 letters.|It has just $1 letters.}", itoa(len(m[2]))), true
		}
		return pick(q.only, m[2][i-1:i], q.say("{The $1 letter is \"$2\".|\"$2\".|It's $2.}", m[1], m[2][i-1:i])), true
	}
	if m := nthWord.FindStringSubmatch(q.low); m != nil {
		w := wordsOf(m[2])
		i := map[string]int{"first": 1, "second": 2, "third": 3, "fourth": 4, "fifth": 5, "last": len(w)}[m[1]]
		if i > 0 && i <= len(w) && clean(w[i-1]) {
			return pick(q.only, q.asWritten(w[i-1]), q.say("{The $1 word is \"$2\".|\"$2\".|It's \"$2\".}", m[1], q.asWritten(w[i-1]))), true
		}
	}
	if !turnedBy.MatchString(q.low) || strings.Contains(q.low, "one-liner") || strings.Contains(q.low, "function") || strings.Contains(q.low, "python") || strings.Contains(q.low, "linked list") || strings.Contains(q.low, "program") {
		return "", false
	}
	s := ""
	if m := spelled.FindStringSubmatch(q.last); m != nil {
		s = m[1]
	} else if m := inQuotes.FindStringSubmatch(q.last); m != nil {
		s = m[1]
	} else if m := inTicks.FindStringSubmatch(q.last); m != nil {
		s = m[1]
	} else if m := oneToken.FindStringSubmatch(q.last); m != nil {
		s = m[1]
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return "", false
	}
	out := backwards(s)
	if strings.Contains(q.low, "words") && strings.Contains(s, " ") {
		w := strings.Fields(s)
		slices.Reverse(w)
		out = strings.Join(w, " ")
	}
	if !repeatable(out) || !repeatable(s) {
		return q.decline(), true
	}
	return pick(q.only || len(out) > 20, out, q.say("{$1|**$1**|Reversed, that's $1.|\"$2\" backwards is \"$1\".}", out, s)), true
}

var (
	toCase   = regexp.MustCompile(`(?i)(?:convert|change|turn|make|write|put)\s+["']?(.{1,120}?)["']?\s+(?:to|in|into)\s+(upper|lower|title)\s?case`)
	caseOf   = regexp.MustCompile(`(?i)\b(upper|lower|title)\s?case\b[^:"]{0,40}[:"]\s*(.{1,200}?)"?$`)
	opposite = regexp.MustCompile(`(?:opposite|antonym) (?:of|for)(?: the word)? ["']?([a-z]+)`)
	alike    = regexp.MustCompile(`(?:synonyms?|another word|other words?) (?:of|for)(?: the word)? ["']?([a-z]+)`)
	rhymes   = regexp.MustCompile(`rhymes? with ["']?([a-z]+)|rhymes? (?:for|of) ["']?([a-z]+)`)
	plural   = regexp.MustCompile(`plural (?:form )?(?:of|for)(?: the word)? ["']?([a-z]+)`)
	coded    = regexp.MustCompile(`(?i)\b(encode|decode|convert|what is|translate)\b.{0,60}\b(base ?64|hex|rot ?13|morse|binary|ascii)\b`)
	codedIn  = regexp.MustCompile(`(?i)\b(base ?64|rot ?13|morse(?: code)?)\b.{0,40}\b(encode|decode|of|for)\b`)
	pairs    = pairsOf("hot cold,big small,up down,left right,good bad,happy sad,fast slow,light dark,day night,old young,new old,high low,love hate,black white,rich poor,strong weak,hard soft,open closed,early late,full empty,wet dry,long short,near far,start end,begin end,win lose,true false,yes no,east west,north south,clean dirty,cheap expensive,loud quiet,thick thin,deep shallow,brave cowardly,ancient modern,increase decrease,accept reject,hero villain")
	near     = map[string]string{"happy": "joyful, cheerful, content, delighted, glad", "sad": "unhappy, sorrowful, gloomy, downcast, blue", "big": "large, huge, enormous, substantial, great", "small": "little, tiny, compact, minor, slight", "fast": "quick, rapid, swift, speedy, brisk", "good": "excellent, fine, great, pleasant, solid", "bad": "poor, awful, inferior, unpleasant, lousy", "important": "significant, crucial, essential, vital, key", "beautiful": "lovely, gorgeous, attractive, stunning, pretty", "smart": "clever, intelligent, bright, sharp, quick-witted", "difficult": "hard, challenging, tough, demanding, tricky", "easy": "simple, effortless, straightforward, painless, plain", "help": "assist, aid, support, back, serve", "said": "stated, remarked, replied, mentioned, noted", "interesting": "fascinating, engaging, absorbing, intriguing, compelling", "tired": "weary, exhausted, drained, worn out, sleepy", "angry": "furious, irate, annoyed, cross, livid", "very": "extremely, highly, truly, remarkably, exceedingly"}
	rhyming  = strings.Split("cat hat bat mat rat flat that|day way say play stay may gray|night light right sight bright flight kite|love dove above glove shove|time rhyme climb lime chime prime|blue true you new shoe through sky-blue|sea free tree be key bee knee|heart start part art smart chart|moon soon tune spoon June noon|rain train again plane chain lane|house mouse blouse grouse|star car far bar guitar|fire wire higher tire desire|gold old cold bold told hold|dream stream team cream beam|sun fun run one done won|dog log fog frog jog|sky high fly try why eye", "|")
	odd      = map[string]string{"child": "children", "man": "men", "woman": "women", "person": "people", "mouse": "mice", "goose": "geese", "foot": "feet", "tooth": "teeth", "ox": "oxen", "sheep": "sheep", "fish": "fish", "deer": "deer", "cactus": "cacti", "octopus": "octopuses", "leaf": "leaves", "knife": "knives", "wolf": "wolves", "life": "lives", "wife": "wives", "datum": "data", "criterion": "criteria", "phenomenon": "phenomena", "index": "indices", "analysis": "analyses", "crisis": "crises", "moose": "moose", "louse": "lice", "die": "dice", "potato": "potatoes", "tomato": "tomatoes", "hero": "heroes"}
	morse    = strings.Fields(".- -... -.-. -.. . ..-. --. .... .. .--- -.- .-.. -- -. --- .--. --.- .-. ... - ..- ...- .-- -..- -.-- --..")
	inOrder  = regexp.MustCompile(`(?i)(?:alphabetical(?:ly)?|sort|order|arrange)[^:\n]{0,80}:\s*(.+)$`)
)

func pairsOf(s string) map[string]string {
	out := map[string]string{}
	for p := range strings.SplitSeq(s, ",") {
		a, b, _ := strings.Cut(p, " ")
		for _, x := range [][2]string{{a, b}, {b, a}} {
			if out[x[0]] == "" {
				out[x[0]] = x[1]
			}
		}
	}
	return out
}

// aboutWords answers what is left of these: cases, rhymes, codes.
func (q *question) aboutWords() (string, bool) {
	first := func(m []string) string { return strings.Join(m[1:], "") }
	if m := toCase.FindStringSubmatch(q.last); m != nil && repeatable(m[1]) {
		return inCase(m[2], m[1]), true
	}
	if m := caseOf.FindStringSubmatch(q.last); m != nil && repeatable(m[2]) {
		return inCase(m[1], m[2]), true
	}
	if m := opposite.FindStringSubmatch(q.low); m != nil && pairs[m[1]] != "" {
		return pick(q.only, title(pairs[m[1]]), q.say("{The opposite of \"$1\" is \"$2\".|\"$2\".|$3.}", m[1], pairs[m[1]], title(pairs[m[1]]))), true
	}
	if m := alike.FindStringSubmatch(q.low); m != nil && near[m[1]] != "" {
		return q.say("{Some options: $1.|$2.|You could use: $1.}", near[m[1]], title(near[m[1]])), true
	}
	if m := rhymes.FindStringSubmatch(q.low); m != nil {
		for _, l := range rhyming {
			if w := strings.Fields(l); slices.Contains(w, first(m)) {
				return strings.Join(q.some(slices.DeleteFunc(w, func(s string) bool { return s == first(m) }), 4), ", "), true
			}
		}
	}
	if m := plural.FindStringSubmatch(q.low); m != nil && clean(m[1]) {
		s := odd[m[1]]
		switch {
		case s != "":
		case strings.HasSuffix(m[1], "y") && len(m[1]) > 1 && !strings.ContainsRune("aeiou", rune(m[1][len(m[1])-2])):
			s = m[1][:len(m[1])-1] + "ies"
		case regexp.MustCompile(`(?:s|x|z|ch|sh)$`).MatchString(m[1]):
			s = m[1] + "es"
		default:
			s = m[1] + "s"
		}
		return pick(q.only, s, q.say("{The plural of \"$1\" is \"$2\".|\"$2\".|$3.}", m[1], s, title(s))), true
	}
	if s, ok := q.coded(); ok {
		return s, true
	}
	if m := inOrder.FindStringSubmatch(q.last); m != nil && !aNumber.MatchString(m[1]) && repeatable(m[1]) {
		w := strings.FieldsFunc(m[1], func(c rune) bool { return c == ',' || c == '\n' || c == ';' })
		if len(w) < 2 {
			w = strings.Fields(m[1])
		}
		for i := range w {
			w[i] = strings.Trim(w[i], " .")
		}
		slices.SortFunc(w, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
		if strings.Contains(q.low, "reverse") || strings.Contains(q.low, "descending") {
			slices.Reverse(w)
		}
		return strings.Join(w, ", "), len(w) > 1
	}
	if m := spelling.FindStringSubmatch(q.last); m != nil && clean(m[1]) && !turnedBy.MatchString(q.low) {
		return spaced(m[1]), true
	}
	return "", false
}

func inCase(how, s string) string {
	switch strings.ToLower(how) {
	case "upper":
		return strings.ToUpper(s)
	case "lower":
		return strings.ToLower(s)
	}
	w := strings.Fields(strings.ToLower(s))
	for i := range w {
		w[i] = title(w[i])
	}
	return strings.Join(w, " ")
}

// coded reads and writes the simple codes.
func (q *question) coded() (string, bool) {
	how := ""
	if m := coded.FindStringSubmatch(q.low); m != nil {
		how = m[2]
	} else if m := codedIn.FindStringSubmatch(q.low); m != nil {
		how = m[1]
	} else {
		return "", false
	}
	s := strings.TrimSpace(q.subject())
	if s == "" { // encode hello in base64
		if m := regexp.MustCompile(`(?i)(?:encode|decode|convert|translate)\s+(?:this\s+)?(?:to\s+base ?64\s+|from\s+base ?64\s+)?([\w+/=.-]{2,200})|(?:of|for)\s+([\w+/=]{2,200})`).FindStringSubmatch(q.last); m != nil {
			s = m[1] + m[2]
		}
	}
	if s == "" || len(s) > 400 {
		return "", false
	}
	out, back := "", strings.Contains(q.low, "decod")
	switch {
	case strings.HasPrefix(how, "base") && back:
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
		if err != nil {
			b, _ = base64.RawStdEncoding.DecodeString(strings.TrimSpace(s))
		}
		out = string(b)
	case strings.HasPrefix(how, "base") && repeatable(s):
		out = base64.StdEncoding.EncodeToString([]byte(s))
		return pick(q.only, out, "`"+out+"`"), true
	case how == "hex" && back:
		b, _ := hex.DecodeString(strings.ReplaceAll(strings.TrimPrefix(s, "0x"), " ", ""))
		out = string(b)
	case strings.HasPrefix(how, "rot"):
		out = strings.Map(func(c rune) rune {
			switch {
			case c >= 'a' && c <= 'z':
				return 'a' + (c-'a'+13)%26
			case c >= 'A' && c <= 'Z':
				return 'A' + (c-'A'+13)%26
			}
			return c
		}, s)
	case strings.HasPrefix(how, "morse") && len(s) < 60:
		var l []string
		for _, c := range strings.ToLower(s) {
			if c >= 'a' && c <= 'z' {
				l = append(l, morse[c-'a'])
			}
		}
		return strings.Join(l, " "), len(l) > 0
	}
	if out == "" || !utf8.ValidString(out) {
		return "", false
	}
	if !repeatable(out) {
		return q.say("{It decodes to something I'd rather not repeat.|I decoded it, but I'd rather not repeat the result.}"), true
	}
	return pick(q.only, out, q.say("{It says: $1|\"$1\"|That decodes to \"$1\".}", out)), true
}

var (
	counting = regexp.MustCompile(`count (?:up |down |backwards? )?(?:from (\d{1,4}) )?(?:down )?to (\d{1,4})|numbers from (\d{1,4}) (?:to|through) (\d{1,4})|numbers (\d{1,4})\s*(?:-|to|through)\s*(\d{1,4})|数到\s*(\d{1,3})|сосчитай до (\d{1,3})|cuenta (?:hasta|del 1 al) (\d{1,3})`)
	firsts   = regexp.MustCompile(`first (\d{1,2}) (?:\w+ )?(prime|fibonacci|even|odd|square|cube|perfect square|multiple)|(\d{1,2}) (prime|fibonacci|even|odd) numbers`)
	inList   = regexp.MustCompile(`-?\d+(?:\.\d+)?`)
)

// numbers counts, and lists the well-known series.
func (q *question) numbers() (string, bool) {
	low := q.num
	sep := pick(strings.Contains(low, "line") || strings.Contains(low, "\n"), "\n", ", ")
	if m := counting.FindStringSubmatch(low); m != nil && !aProgram.MatchString(low) {
		var n []int
		for _, s := range m[1:] {
			if v, err := strconv.Atoi(s); err == nil {
				n = append(n, v)
			}
		}
		if len(n) == 1 {
			n = []int{1, n[0]}
		}
		if strings.Contains(low, "backward") && n[0] < n[1] {
			n[0], n[1] = n[1], n[0]
		}
		var l []string
		for i, step := n[0], pick(n[0] <= n[1], 1, -1); len(l) < 1200; i += step {
			if l = append(l, itoa(i)); i == n[1] {
				break
			}
		}
		return strings.Join(l, sep), true
	}
	if m := firsts.FindStringSubmatch(low); m != nil && !aProgram.MatchString(low) {
		n, _ := strconv.Atoi(m[1] + m[3])
		var l []string
		sum := 0
		a, b := 0, 1
		for i := 1; len(l) < n; i++ {
			v, ok := i, true
			switch m[2] + m[4] {
			case "prime":
				ok = i > 1 && len(primesOf(int64(i))) == 1
			case "fibonacci":
				v, a, b = a, b, a+b
			case "even", "multiple":
				v = 2 * i
			case "odd":
				v = 2*i - 1
			case "square", "perfect square":
				v = i * i
			case "cube":
				v = i * i * i
			}
			if ok {
				l = append(l, itoa(v))
				sum += v
			}
		}
		if strings.Contains(low, "sum of") || strings.Contains(low, "add up") {
			return pick(q.only, itoa(sum), q.say("{The sum is $1.|$2 = $1|They add up to $1.}", itoa(sum), strings.Join(l, " + "))), true
		}
		return strings.Join(l, sep), true
	}
	if l := inList.FindAllString(q.low, 50); len(l) > 2 && (strings.Contains(q.low, "sort") || strings.Contains(q.low, "order") || strings.Contains(q.low, "arrange")) && !strings.Contains(q.low, "function") && !strings.Contains(q.low, "code") {
		slices.SortStableFunc(l, func(a, b string) int {
			x, _ := strconv.ParseFloat(a, 64)
			y, _ := strconv.ParseFloat(b, 64)
			return pick(x < y, -1, pick(x > y, 1, 0))
		})
		if strings.Contains(q.low, "desc") || strings.Contains(q.low, "largest to") || strings.Contains(q.low, "highest to") || strings.Contains(q.low, "biggest to") {
			slices.Reverse(l)
		}
		return strings.Join(l, ", "), true
	}
	return "", false
}

// What can be pulled out of a text, by the words that ask for it.
var pieces = []struct {
	ask, re *regexp.Regexp
}{
	{regexp.MustCompile(`e-?mail`), regexp.MustCompile(`[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,80}\.[A-Za-z]{2,12}`)},
	{regexp.MustCompile(`phone|telephone`), regexp.MustCompile(`\+?\(?\d[\d ().-]{6,18}\d`)},
	{regexp.MustCompile(`\b(?:urls?|links?|websites?)\b`), regexp.MustCompile(`https?://[^\s"'<>)]{3,100}`)},
	{regexp.MustCompile(`\bip(?:v4)?\b`), regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)},
	{regexp.MustCompile(`\bdates?\b`), regexp.MustCompile(`(?i)\b\d{4}-\d\d-\d\d\b|\b\d{1,2}/\d{1,2}/\d{2,4}\b|\b` + aMonth + ` \d{1,2}(?:st|nd|rd|th)?(?:,? \d{4})?\b|\b\d{1,2} ` + aMonth + `(?: \d{4})?\b`)},
	{regexp.MustCompile(`\b(?:prices?|amounts?|cost)\b`), regexp.MustCompile(`[$€£]\s?\d[\d,]*(?:\.\d+)?|\b\d[\d,]*(?:\.\d+)? (?:dollars|euros|pounds|USD|EUR)\b`)},
	{regexp.MustCompile(`\bnumbers?\b|\bdigits?\b`), regexp.MustCompile(`-?\d[\d,]*(?:\.\d+)?`)},
	{regexp.MustCompile(`\b(?:names?|people|persons?)\b`), aName},
}

var (
	pulling = regexp.MustCompile(`\b(?:extract|find|get|pull|identify|list|what is|what's|which|return)\b`)
	pullOut = regexp.MustCompile(`\b(?:extract|find all|pull out|identify|get)\b`)
	aName   = regexp.MustCompile(`\b[A-Z][a-z]{1,20}(?: [A-Z][a-z]{1,20}){0,2}\b`)
)

// extract pulls an address, a number or a name out of a text that comes with the question.
func (q *question) extract() (string, bool) {
	ask := head(q.low, 300)
	if pullOut.MatchString(q.sys) && !wantsJSON.MatchString(q.sys) {
		ask = head(q.sys, 300)
	}
	if !pulling.MatchString(ask) || aProgram.MatchString(ask) && !pullOut.MatchString(ask) {
		return "", false
	}
	from := q.subject()
	if from == "" && q.sys != "" {
		from = q.last
	}
	if from == "" || !pullOut.MatchString(ask) && !strings.Contains(q.last, "\n") && !strings.Contains(q.last, "\"") && !strings.Contains(q.last, ": ") {
		if from = q.last; !pullOut.MatchString(ask) {
			return "", false
		}
	}
	ask, _, _ = strings.Cut(ask, ":")
	for i, p := range pieces {
		if !p.ask.MatchString(ask) {
			continue
		}
		var l []string
		for _, s := range p.re.FindAllString(from[:min(len(from), 16<<10)], 24) {
			if i == len(pieces)-1 { // without the first word of the sentence
				s = regexp.MustCompile(`^(?:Yesterday|Today|Tomorrow|Then|When|Later|Dear|Hi|Hello|The|My|Our|And|But|In|On|At) `).ReplaceAllString(s, "")
			}
			low := strings.ToLower(s)
			if i == len(pieces)-1 && (slices.Contains(stops, low) || pulling.MatchString(low) || slices.Contains(weekdays, low) || slices.Contains(months, low)) {
				continue
			}
			if !never.MatchString(low) && !foul.MatchString(strings.NewReplacer(".", " ", "@", " ").Replace(low)) && !slices.Contains(l, s) {
				l = append(l, s)
			}
		}
		if len(l) > 0 {
			return strings.Join(l, pick(len(l) > 3, "\n", ", ")), true
		}
		return q.say("{I couldn't find {one|any} in the text.|There doesn't seem to be {one|any} in that text.|The text doesn't contain {one|any}.}"), true
	}
	return "", false
}

var (
	junk    = regexp.MustCompile(`\bis (?:this|the following|it)\b.{0,30}\b(?:spam|a scam)\b|\bspam or (?:not|ham)\b`)
	feeling = regexp.MustCompile(`\b(?:sentiment|positive,? (?:or|and) negative|positive, negative|positive/negative)\b`)
	good    = strings.Fields("love loved loves great excellent good amazing wonderful best happy perfect fantastic enjoyed enjoy nice brilliant awesome recommend superb delicious pleased glad helpful beautiful impressed thanks fast friendly")
	bad     = strings.Fields("hate hated terrible awful bad worst poor horrible disappointed disappointing sad broken boring useless waste angry refund slow rude annoying disgusting failed crashes ugly mediocre never buggy dirty cold late")
	labels  = regexp.MustCompile(`(?i)(?:one of|either|into|as|categor(?:y|ies)|class(?:es)?|labels?|options)(?: the)?(?: following)?(?: categories| labels| classes)?\s*:?\s*\[?((?:["'` + "`" + `]?[\w][\w /-]{0,28}["'` + "`" + `]?\s*(?:,|\bor\b|\band\b|/|\|)\s*(?:or |and )?){1,11}["'` + "`" + `]?[\w][\w-]{0,28}["'` + "`" + `]?)\]?`)
	kindOf  = map[string]string{
		"spam": "winner prize free claim urgent lottery congratulations won offer limited click", "billing": "invoice charge charged refund payment paid bill card subscription price money", "technical": "error crash login password bug server install update broken connect page loading app", "support": "help issue problem broken support",
		"sales": "buy pricing quote demo purchase upgrade", "sports": "game match team player score goal season won league coach football basketball", "politics": "election president government vote senate minister parliament law", "technology": "software ai chip computer app phone google apple microsoft data", "tech": "software ai chip computer app phone google apple microsoft data",
		"business": "market shares stock company profit revenue bank investors", "science": "study researchers nasa planet cells physics experiment", "health": "doctor hospital vaccine disease patients diet", "entertainment": "film movie singer album actor concert", "fruit": "apple banana orange mango grape pear", "vegetable": "carrot potato onion broccoli spinach", "animal": "dog cat lion horse elephant bird", "question": "what why how when who ?", "complaint": "disappointed broken late refund terrible never", "urgent": "urgent asap immediately now emergency",
	}
)

func wordsOf(s string) []string {
	return strings.FieldsFunc(strings.ToLower(head(s, 8<<10)), func(c rune) bool { return !unicode.IsLetter(c) && c != '\'' })
}

// mood is above nothing for a text that likes something.
func mood(s string) (n int) {
	flip := 1
	for _, w := range wordsOf(s) {
		switch {
		case w == "not" || strings.HasSuffix(w, "n't") || w == "no":
			flip = -1
			continue
		case slices.Contains(good, w):
			n += flip
		case slices.Contains(bad, w):
			n -= flip
		}
		if len(w) > 3 {
			flip = 1
		}
	}
	return n
}

// classify puts a text under one of the labels that the question, or the system prompt, lists.
func (q *question) classify() (string, bool) {
	task := q.low + "\n" + q.sys
	text := q.subject()
	if text == "" || q.sys != "" && !regexp.MustCompile(`classif|categor|sentiment|label`).MatchString(q.low) {
		text = q.last
	}
	if m := junk.FindString(q.low); m != "" && !aProgram.MatchString(q.low) {
		n := 0
		for w := range strings.FieldsSeq(kindOf["spam"]) {
			n += pick(hasWords(strings.ToLower(text), w), 1, 0)
		}
		if q.only {
			return pick(n > 1, "Yes", "No"), true
		}
		return q.say(pick(n > 1, "{Yes, this looks like spam|This is very likely spam}. {It promises something for nothing and pushes you to act at once|The reward, the urgency and the request to click are typical signs}, so don't follow {any link in it|its instructions}.", "{No, it doesn't look like spam|I wouldn't call this spam}: {there's no odd offer, link or pressure in it|it reads like an ordinary message}. {If the sender is unknown, it's still worth checking the address.|}")), true
	}
	if feeling.MatchString(task) && !aProgram.MatchString(q.low) {
		n := mood(text)
		s := pick(n > 0, "positive", pick(n < 0, "negative", pick(strings.Contains(task, "neutral") || !strings.Contains(task, "or negative"), "neutral", "positive")))
		return q.spelledAs(task, s), true
	}
	if !regexp.MustCompile(`\bclassif\w*|\bcategori[sz]e\b|\bonly (?:with |the |one |a )*(?:category|label|class)\b|\bwhich category\b|\blabel (?:this|the|it)\b`).MatchString(task) {
		return "", false
	}
	m := labels.FindStringSubmatch(q.system)
	if m == nil {
		m = labels.FindStringSubmatch(q.last)
	}
	if m == nil {
		return "", false
	}
	var l []string
	for s := range strings.SplitSeq(regexp.MustCompile(`(?i)\s*(?:,|/|\||\bor\b|\band\b)\s*`).ReplaceAllString(m[1], "\n"), "\n") {
		if s = strings.Trim(s, " \"'`"); clean(s) {
			l = append(l, s)
		}
	}
	if len(l) == 0 {
		return "", false
	}
	return q.best(l, strings.ReplaceAll(text, m[0], " ")), true
}

// spelledAs gives a label the capitals it has in the question.
func (q *question) spelledAs(task, s string) string {
	for _, w := range []string{title(s), strings.ToUpper(s)} {
		if strings.Contains(q.last, w) || strings.Contains(q.system, w) {
			return w
		}
	}
	return pick(strings.Contains(task, s), pick(q.only || q.system != "", s, title(s)), title(s))
}

// best is the option that a text has most to do with.
func (q *question) best(options []string, text string) string {
	at, most := 0, -1
	low := " " + strings.Join(wordsOf(text), " ") + " "
	for i, o := range options {
		n := 0
		name := strings.ToLower(o)
		for w := range strings.FieldsSeq(kindOf[name] + " " + kindOf[strings.TrimSuffix(name, "s")]) {
			n += pick(strings.Contains(low, " "+w), 2, 0)
		}
		for _, w := range wordsOf(o) {
			n += pick(len(w) > 2 && strings.Contains(low, w), 3, 0)
		}
		switch m := mood(text); name {
		case "positive":
			n += 2 * m
		case "negative":
			n -= 2 * m
		case "neutral":
			n += pick(m == 0, 1, 0)
		case "not spam", "ham", "other", "general":
			n++
		}
		if n > most {
			at, most = i, n
		}
	}
	return options[at]
}

// beats is about how many syllables a text has.
func beats(s string) (n int) {
	for w := range strings.FieldsSeq(strings.ToLower(s)) {
		was, k := false, 0
		for _, c := range w {
			is := strings.ContainsRune("aeiouy", c)
			if is && !was {
				k++
			}
			was = is
		}
		if k > 1 && strings.HasSuffix(w, "e") && !strings.HasSuffix(w, "le") {
			k--
		}
		n += max(k, 1)
	}
	return n
}

var (
	summing  = regexp.MustCompile(`\b(?:summar\w+|tl;?dr|sum up|key points|main (?:idea|point)s?|in a nutshell)\b|总结|概括|摘要|резюмируй|кратко изложи|\bresumen\b|\bresume (?:el|la|este|esto)\b|résume`)
	sentence = regexp.MustCompile(`(?s)[^.!?。！？\n]+[.!?。！？]*`)
	howLong  = regexp.MustCompile(`\b(\d{1,4})[ -]?(word|sentence|paragraph|line|bullet|point)`)
)

// summary picks the sentences of a text that have most of its own words in them.
func (q *question) summary() (string, bool) {
	if !summing.MatchString(head(q.low, 400)) && !summing.MatchString(q.sys) && !summing.MatchString(q.low[max(0, len(q.low)-200):]) {
		return "", false
	}
	text := q.subject()
	if text == "" && (len(q.last) > 200 || summing.MatchString(q.sys)) {
		text = q.last
	}
	var l []string
	for _, s := range sentence.FindAllString(text, 400) {
		if s = strings.Join(strings.Fields(s), " "); len(s) > 12 && repeatable(s) {
			l = append(l, s)
		}
	}
	if len(l) == 0 {
		if text == "" {
			return q.say("{Happy to summarize it|I can do that|Sure}. {Please paste the text you'd like me to work from.|Could you paste the text here?|What text should I summarize?}"), true
		}
		return "", false
	}
	freq := map[string]int{}
	for _, w := range wordsOf(text) {
		if len(w) > 3 && !slices.Contains(stops, w) {
			freq[w]++
		}
	}
	score := make([]float64, len(l))
	order := make([]int, len(l))
	for i, s := range l {
		w := wordsOf(s)
		for _, x := range w {
			score[i] += float64(freq[x])
		}
		score[i] = score[i]/float64(len(w)+4) + pick(i == 0, 1.5, 0)
		order[i] = i
	}
	slices.SortStableFunc(order, func(a, b int) int { return pick(score[a] > score[b], -1, pick(score[a] < score[b], 1, 0)) })
	n := min(3, 1+len(l)/5)
	points := strings.Contains(q.low, "bullet") || strings.Contains(q.low, "key points")
	if points {
		n = 3
	}
	if m := howLong.FindStringSubmatch(q.num); m != nil && m[2] != "word" {
		n, _ = strconv.Atoi(m[1])
	}
	order = order[:min(max(n, 1), len(order), 8)]
	slices.Sort(order)
	out := make([]string, 0, len(order))
	for _, i := range order {
		out = append(out, pick(points, "- ", "")+l[i])
	}
	return strings.Join(out, pick(points, "\n", " ")), true
}
