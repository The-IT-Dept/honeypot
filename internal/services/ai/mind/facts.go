package mind

import (
	_ "embed" // the tables
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"unicode"
)

// facts.txt has a question's words, then what to say. The groups of words are read by matches; one that begins with a
// question mark is a subject, and answers only somebody who asks what that is. \n is a new line and << >> are braces.
//
//go:embed facts.txt
var factText string

// countries.txt: name, capital, languages, continent, millions of people, currency.
//
//go:embed countries.txt
var countryText string

// works.txt: kind, title, year, whose, what sort.
//
//go:embed works.txt
var workText string

type fact struct{ words, text string }

var facts = sync.OnceValues(func() (direct, subjects []fact) {
	for l := range strings.Lines(factText) {
		w, s, _ := strings.Cut(strings.TrimSpace(l), "\t")
		s = strings.ReplaceAll(s, `\n`, "\n")
		var plain []string
		for g := range strings.SplitSeq(w, "|") {
			if g[0] == '?' {
				subjects = append(subjects, fact{g[1:], s})
			} else {
				plain = append(plain, g)
			}
		}
		if len(plain) > 0 {
			direct = append(direct, fact{strings.Join(plain, "|"), s})
		}
	}
	slices.SortStableFunc(subjects, func(a, b fact) int { return len(b.words) - len(a.words) })
	return direct, subjects
})

type country struct {
	names                                []string
	capital, tongue, part, people, money string
}

var countries = sync.OnceValue(func() (l []country) {
	for s := range strings.Lines(countryText) {
		c := strings.Split(strings.TrimSpace(s), "|")
		l = append(l, country{strings.Split(c[0], "/"), c[1], c[2], c[3], c[4], c[5]})
	}
	return l
})

// name is how a country is written.
func (c country) name() string {
	w := strings.Fields(c.names[0])
	for i := range w {
		if w[i] != "and" {
			w[i] = title(w[i])
		}
	}
	s := strings.Join(w, " ")
	if slices.Contains([]string{"United States", "United Kingdom", "Netherlands", "Philippines", "Czech Republic", "Dominican Republic", "United Arab Emirates"}, s) {
		return "the " + s
	}
	return s
}

type work struct {
	kind         string
	names        []string
	year, by, of string
}

var works = sync.OnceValue(func() (l []work) {
	for s := range strings.Lines(workText) {
		c := strings.Split(strings.TrimSpace(s), "|")
		l = append(l, work{c[0], strings.Split(c[1], "/"), c[2], c[3], c[4]})
	}
	return l
})

func (w work) title() string {
	f := strings.Fields(w.names[0])
	for i := range f {
		if i == 0 || !slices.Contains([]string{"the", "a", "of", "and", "in", "to", "with", "on"}, f[i]) {
			f[i] = title(f[i])
		}
	}
	return strings.Join(f, " ")
}

var (
	explain = regexp.MustCompile(`^\W*(?:(?:hi|hey|hello|please|can you|could you|briefly|in simple terms|in one sentence|in short)[ ,]+)*(?:what(?:'s| is| are| does| do)|explain|define|describe|tell me|how (?:does|do)|give me an? (?:\w+ )?(?:overview|introduction|explanation|summary|definition)|introduc\w+|teach me|meaning of|definition of|write (?:an? )?(?:\w+ )?(?:paragraph|explanation|introduction|sentences?) (?:about|on|of)|summarize|difference|compare)\b`)
	// besides are words of a question that is about something in a subject and not the subject.
	besides   = regexp.MustCompile(`\b\d{3}\b|\b(?:error|key|price|cost|output|bug|install|version|warning|exception|salary|library|package|plot)\b`)
	differ    = regexp.MustCompile(`\bdifferen(?:ce|t)|\bcompare|\bvs\b|\bversus\b`)
	doing2    = regexp.MustCompile(`\bhow (?:do|can|to|should|would|could) ?(?:i|you|we|one)?\b`) // wants to do something with it
	isCapital = regexp.MustCompile(`^\W*(?:is|isn't) [\p{L} .'-]{2,40} the capital`)
	capitals  = regexp.MustCompile(`capital(?: city)? (?:of|for) (?:the )?|(?:'s|s') capital|capital (?:cit\w+ )?(?:is|does)`)
	symbols   = map[string][2]string{"hydrogen": {"H", "1"}, "helium": {"He", "2"}, "lithium": {"Li", "3"}, "beryllium": {"Be", "4"}, "boron": {"B", "5"}, "carbon": {"C", "6"}, "nitrogen": {"N", "7"}, "oxygen": {"O", "8"}, "fluorine": {"F", "9"}, "neon": {"Ne", "10"}, "sodium": {"Na", "11"}, "magnesium": {"Mg", "12"}, "aluminum": {"Al", "13"}, "silicon": {"Si", "14"}, "phosphorus": {"P", "15"}, "sulfur": {"S", "16"}, "chlorine": {"Cl", "17"}, "argon": {"Ar", "18"}, "potassium": {"K", "19"}, "calcium": {"Ca", "20"}, "titanium": {"Ti", "22"}, "iron": {"Fe", "26"}, "cobalt": {"Co", "27"}, "nickel": {"Ni", "28"}, "copper": {"Cu", "29"}, "zinc": {"Zn", "30"}, "silver": {"Ag", "47"}, "tin": {"Sn", "50"}, "iodine": {"I", "53"}, "tungsten": {"W", "74"}, "platinum": {"Pt", "78"}, "gold": {"Au", "79"}, "mercury": {"Hg", "80"}, "lead": {"Pb", "82"}, "uranium": {"U", "92"}, "plutonium": {"Pu", "94"}}
	water     = map[string]string{"water": "H₂O", "salt": "NaCl", "table salt": "NaCl", "carbon dioxide": "CO₂", "methane": "CH₄", "ammonia": "NH₃", "glucose": "C₆H₁₂O₆", "hydrogen peroxide": "H₂O₂", "sulfuric acid": "H₂SO₄", "ozone": "O₃", "ethanol": "C₂H₅OH", "hydrochloric acid": "HCl"}

	// abroad has the capitals that are asked for in other languages: the country as it stands in the question, and the
	// answer.
	abroad = map[string][2]string{"法国": {"巴黎", ""}, "中国": {"北京", ""}, "日本": {"东京", ""}, "美国": {"华盛顿", ""}, "德国": {"柏林", ""}, "英国": {"伦敦", ""}, "俄罗斯": {"莫斯科", ""}, "韩国": {"首尔", ""}, "意大利": {"罗马", ""}, "西班牙": {"马德里", ""}, "澳大利亚": {"堪培拉", ""}, "加拿大": {"渥太华", ""}, "印度": {"新德里", ""},
		"франции": {"Париж", ""}, "россии": {"Москва", ""}, "германии": {"Берлин", ""}, "сша": {"Вашингтон", ""}, "японии": {"Токио", ""}, "италии": {"Рим", ""}, "испании": {"Мадрид", ""}, "китая": {"Пекин", ""}, "англии": {"Лондон", ""}, "украины": {"Киев", ""},
		"francia": {"París", ""}, "españa": {"Madrid", ""}, "alemania": {"Berlín", ""}, "italia": {"Roma", ""}, "méxico": {"Ciudad de México", ""}, "japón": {"Tokio", ""}, "argentina": {"Buenos Aires", ""}, "colombia": {"Bogotá", ""}, "frança": {"Paris", ""}, "alemanha": {"Berlim", ""}, "brasil": {"Brasília", ""}, "japão": {"Tóquio", ""},
		"la france": {"Paris", ""}, "l'allemagne": {"Berlin", ""}, "l'espagne": {"Madrid", ""}, "l'italie": {"Rome", ""}, "du japon": {"Tokyo", ""}, "frankreich": {"Paris", ""}, "deutschland": {"Berlin", ""}, "spanien": {"Madrid", ""}, "italien": {"Rom", ""}, "australien": {"Canberra", ""}, //nolint:misspell // German
		"フランス": {"パリ", ""}, "ドイツ": {"ベルリン", ""}, "アメリカ": {"ワシントンD.C.", ""}, "프랑스": {"파리", ""}, "일본": {"도쿄", ""}, "한국": {"서울", ""}}
	capitalWord = regexp.MustCompile(`首都|столиц|capitale?\b|hauptstadt|수도`)
)

// place finds the country that a text names, the longest name first.
func place(low string) (country, bool) {
	var best country
	n := 0
	for _, c := range countries() {
		for _, s := range c.names {
			if len(s) > n && hasWords(low, s) && (len(s) > 2 || strings.Contains(low, "the "+s)) {
				best, n = c, len(s)
			}
		}
	}
	return best, n > 0
}

// placesNamed are the countries of a text, in its order.
func placesNamed(low string) (l []country) {
	type at struct{ i, n int }
	var where []at
	for _, c := range countries() {
		for _, s := range c.names {
			if i := strings.Index(low, s); i >= 0 && len(s) > 3 && hasWords(low, s) && !slices.ContainsFunc(where, func(w at) bool { return i < w.n && i+len(s) > w.i }) {
				k, _ := slices.BinarySearchFunc(where, i, func(w at, i int) int { return w.i - i })
				where, l = slices.Insert(where, k, at{i, i + len(s)}), slices.Insert(l, k, c)
			}
		}
	}
	return l
}

// placeOfCapital finds the country whose capital a text names.
func placeOfCapital(low string) (country, bool) {
	for _, c := range countries() {
		if city := strings.ToLower(c.capital); len(city) > 3 && hasWords(low, city) {
			return c, true
		}
	}
	return country{}, false
}

// fact answers what has one answer.
func (q *question) fact() (string, bool) {
	low := head(q.low, 400)
	if len(q.low) > 1200 {
		return "", false
	}
	if capitalWord.MatchString(low) && q.lang != "english" {
		for k, v := range abroad {
			if strings.Contains(low, k) {
				return v[0] + pick(q.only, "", pick(wide(q.lang), "。", ".")), true
			}
		}
	}
	if s, ok := q.aboutPlace(low); ok {
		return s, true
	}
	if s, ok := q.chemistry(low); ok {
		return s, true
	}
	if m := regexp.MustCompile(`\b(?:tell me (?:more |something )?about|describe|what do you know about|who's|information (?:on|about)) (.{3,60}?)[.?!]*$`).FindStringSubmatch(low); m != nil {
		low += " who is " + m[1]
	}
	direct, subjects := facts()
	for _, f := range direct {
		if matches(low, f.words) {
			return q.shorten(q.told(f.text)), true
		}
	}
	if m := differ.FindString(low); m != "" { // of two subjects something is said of each
		var l []string
		for _, f := range subjects {
			if s := q.told(f.text); hasWords(low, f.words) && !slices.Contains(l, s) {
				l = append(l, s)
			}
		}
		if len(l) > 1 {
			for i := range l[:2] {
				l[i] = strings.TrimSpace(strings.Join(sentence.FindAllString(l[i], 2), ""))
			}
			if strings.Index(low, strings.ToLower(strings.Fields(l[1])[0])) < strings.Index(low, strings.ToLower(strings.Fields(l[0])[0])) {
				l[0], l[1] = l[1], l[0]
			}
			return q.shorten(l[0] + "\n\n" + l[1]), true
		}
	}
	bare := strings.Trim(low, " .?!")
	if !doing2.MatchString(low) && (explain.MatchString(low) || len(bare) < 30) {
		for _, f := range subjects {
			if hasWords(low, f.words) && (explain.MatchString(low) && !besides.MatchString(strings.Replace(low, f.words, " ", 1)) || strings.TrimPrefix(bare, "about ") == f.words) {
				return q.shorten(q.told(f.text)), true
			}
		}
	}
	return "", false
}

func (q *question) told(s string) string {
	return strings.NewReplacer("<<", "{", ">>", "}").Replace(q.say(s))
}

// shorten keeps to the length that is asked for: a word, a sentence or a number of them.
func (q *question) shorten(s string) string {
	oneWord := strings.Contains(q.low, "one word") || strings.Contains(q.low, "single word")
	n := 0
	if m := howLong.FindStringSubmatch(q.num + " " + figures(q.sys)); m != nil && m[2] == "sentence" {
		n, _ = strconv.Atoi(m[1])
	}
	if q.only || oneWord {
		n = 1
	}
	if n == 0 {
		return s
	}
	l := sentence.FindAllString(s, -1)
	s = strings.TrimSpace(strings.Join(l[:min(n, len(l))], ""))
	if !q.only && !oneWord || len(s) > 90 {
		return s
	}
	// "Jupiter is the largest planet" said shortly.
	for _, cut := range []string{" is the ", " was the ", " is known ", " is credited ", " is usually ", " created ", " won ", " are the ", " reached "} {
		if x, _, ok := strings.Cut(s, cut); ok && len(x) < 40 && !strings.HasPrefix(x, "The ") {
			return x
		}
	}
	return s
}

func (q *question) aboutPlace(low string) (string, bool) {
	if strings.Contains(low, "capital of which country") || regexp.MustCompile(`(?:which|what) country (?:is|has) \w+.{0,30}(?:capital|in\b)`).MatchString(low) || regexp.MustCompile(`where is \w+`).MatchString(low) {
		if c, ok := placeOfCapital(low); ok {
			return pick(q.only, title(c.name()), q.say("$1 is the capital of $2.", c.capital, c.name())), true
		}
	}
	c, ok := place(low)
	if !ok {
		return "", false
	}
	n := title(c.name())
	if l := placesNamed(low); len(l) > 1 && (capitals.MatchString(low) || strings.Contains(low, "capitals of")) {
		var out []string
		for _, c := range l {
			out = append(out, title(strings.TrimPrefix(c.name(), "the "))+": "+c.capital)
		}
		return strings.Join(out, pick(q.only, ", ", "\n")), true
	}
	if capitals.MatchString(low) && strings.Contains(low, "population") {
		return q.say("{The capital of $2 is $1|$1 is the capital of $2}, and the country has about $3 million people.", c.capital, c.name(), c.people), true
	}
	switch {
	case isCapital.MatchString(low):
		yes := hasWords(low, strings.ToLower(c.capital))
		return pick(q.only, pick(yes, "Yes", "No"), q.say(pick(yes, "Yes{.|, $1 is the capital of $2.}", "No, the capital of $2 is $1."), c.capital, c.name())), true
	case capitals.MatchString(low):
		if q.only || strings.Contains(low, "one word") {
			return c.capital, true
		}
		return q.say("{The capital of $2 is $1.|The capital of $2 is **$1**.|$1 is the capital of $2.|$1.}", c.capital, c.name()), true
	case strings.Contains(low, "currency"):
		return pick(q.only, title(c.money), q.say("{The currency of $2 is the $1.|$3 uses the $1.}", c.money, c.name(), n)), true
	case strings.Contains(low, "language") && !aProgram.MatchString(low):
		return pick(q.only, c.tongue, q.say("{The main language{s|} of $2: $1.|People in $2 mainly speak $1.}", c.tongue, c.name())), true
	case strings.Contains(low, "population") || strings.Contains(low, "how many people"):
		f, _ := strconv.ParseFloat(c.people, 64)
		s := pick(f >= 1000, trimmed(f/1000, 2)+" billion", c.people+" million")
		return pick(q.only, s, q.say("{$2 has about $1 people.|The population of $3 is roughly $1.}", s, n, c.name())), true
	case strings.Contains(low, "continent"):
		return pick(q.only, c.part, q.say("$2 is in $1.", c.part, n)), true
	case regexp.MustCompile(`tell me (?:something |more )?about|describe|what do you know about|facts about|write .{0,30}(?:about|on)\b`).MatchString(low) && !strings.Contains(low, "story") && !strings.Contains(low, "poem") && !strings.Contains(low, "essay"):
		return q.say("$1 is {a country |}in $2 with about $3 million people. {Its capital is $4|The capital is $4}, the {main language|main languages are|language you'll hear most}: $5, and the currency is the $6. {Is there a part of it you're most interested in, such as history, food or travel?|I can go into its history, geography or culture if you like.}", n, c.part, c.people, c.capital, c.tongue, c.money), true
	}
	return "", false
}

func (q *question) chemistry(low string) (string, bool) {
	switch {
	case strings.Contains(low, "chemical formula") || strings.Contains(low, "formula for") || strings.Contains(low, "formula of"):
		best := ""
		for k := range water {
			if hasWords(low, k) && len(k) > len(best) {
				best = k
			}
		}
		if best != "" {
			return pick(q.only, water[best], q.say("{The chemical formula for $2 is $1.|$1}", water[best], best)), true
		}
	case strings.Contains(low, "symbol") || strings.Contains(low, "atomic number") || strings.Contains(low, "what element"):
		for k, v := range symbols {
			if !hasWords(low, k) {
				continue
			}
			if strings.Contains(low, "atomic") {
				return pick(q.only, v[1], q.say("{The atomic number of $1 is $2.|$2.}", k, v[1])), true
			}
			return pick(q.only, v[0], q.say("{The chemical symbol for $1 is $2.|$2|**$2**}", k, v[0])), true
		}
		for w := range strings.FieldsFuncSeq(q.last, func(c rune) bool { return !unicode.IsLetter(c) }) {
			for k, v := range symbols {
				if v[0] == w && w != "I" && strings.Contains(low, "element") {
					return pick(q.only, title(k), q.say("{$1 is $2.|It's $2.}", w, k)), true
				}
			}
		}
	}
	return "", false
}

var (
	whose  = regexp.MustCompile(`\bwho\b.{0,12}\b(?:wrote|directed|painted|composed|made|created|is the (?:author|director|painter|writer)|was the (?:author|director|painter|writer)|sang|sings)\b|\b(?:author|director|painter|writer|composer) of\b`)
	since  = regexp.MustCompile(`\b(?:when was|what year|which year|when did|release date|publication date)\b`)
	aWork  = regexp.MustCompile(`\b(?:book|novel|film|movie|play|painting|song|what is|tell me about|describe|genre)\b`)
	madeIt = map[string]string{"book": "wrote", "film": "directed", "painting": "painted", "music": "wrote"}
)

// workIn is the book, film or picture that a text names.
func workIn(low string) (work, bool) {
	var best work
	n := 0
	for _, w := range works() {
		for _, s := range w.names {
			if len(s) > n && hasWords(low, s) {
				best, n = w, len(s)
			}
		}
	}
	return best, n > 0
}

func (q *question) works() (string, bool) {
	w, ok := workIn(head(q.low, 400))
	if !ok || w.names[0] == "titanic" && regexp.MustCompile(`s[iau]nk|ship\b`).MatchString(q.low) {
		return "", false
	}
	name := w.title()
	if w.names[0] == "1984" && !whose.MatchString(q.low) && !strings.Contains(q.low, "book") && !strings.Contains(q.low, "novel") {
		return "", false
	}
	switch {
	case whose.MatchString(q.low):
		return pick(q.only || strings.Contains(q.low, "one word"), title(w.by), q.say("{$1 $3 $2.|$2 was {written|made} by $1.|$1.}", title(w.by), name, madeIt[w.kind])), true
	case since.MatchString(q.low):
		return pick(q.only, w.year, q.say("{$2 {came out|dates from} $1.|It came out in $1.|$1.}", w.year, name)), true
	case aWork.MatchString(q.low) && len(q.low) < 160 && !strings.Contains(q.low, "write") && !strings.Contains(q.low, "review"):
		return q.say("$1 is a {$3 $4 by $2, from $5|$4 ($5) by $2, usually described as $3}. {Would you like a summary of the plot or something about its background?|Are you interested in the story itself or in how it was made?}", name, w.by, w.of, pick(w.kind == "book", "book", pick(w.kind == "music", "piece of music", w.kind)), w.year), true
	}
	return "", false
}
