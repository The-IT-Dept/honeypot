// Package mind is what the pretend language models say. There is no model in it: rules find what a question is, work out
// the answer where there is one (sums, letters, dates, units, translations, well-known facts and programs), fill the
// tools and schemas of a client from its own words, and put the rest together from phrases. What no rule knows gets a
// short, polite answer that asks for more, as a model gives to a question that is not clear.
//
// Two rules hold for all of it. What it says of facts and sums is right, and nobody can have this machine say something
// of theirs that is long, foul or an address: see repeatable.
package mind

import (
	"hash/fnv"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Turn is one message of a conversation. A tool's result has the role "tool".
type Turn struct {
	Role, Text string
	Calls      []Call // what the model asked for in it
	Of         string // the name of the tool, or the id of the call, that a result belongs to
}

// Tool is one that the client offers.
type Tool struct {
	Name, About string
	Schema      any // of its arguments
}

// Call is a tool being asked for.
type Call struct {
	Name string
	Args web.O
}

// Ask is a request to a model, whatever API it came by.
type Ask struct {
	Model  string
	Turns  []Turn
	JSON   bool // the client wants a JSON object
	Schema any  // or JSON of this shape
	Choice []string
	Regex  string
	Tools  []Tool
	Must   string // "none", "required", or the name of a tool that has to be called
	Long   int    // most tokens in the answer; 0 for no wish
	Thinks bool   // the model shows its thoughts

	Home uint64 // the same for all requests to one machine: which of the phrases it has a liking for
	Dice uint64 // and what makes one answer differ from the next
}

// Answer is what the model says.
type Answer struct {
	Text, Thought string
	Calls         []Call
	Known         bool // by a rule, rather than the phrases for what has none
}

const (
	maxRead  = 12 << 10 // bytes of a message that are looked at
	maxWords = 900      // in the longest text
)

// question is an Ask being answered.
type question struct {
	Ask
	last, low string // the last message, and in lower case
	num       string // low with its number words as figures
	before    []string
	system    string // and in lower case
	sys       string
	only      bool // it wants the bare answer
	yes       bool // and that is yes or no
	lang      string
	who       role
	home      uint64
	copied    int // of the schema into the answer
	r         *rand.Rand
}

// Hash is a number that depends on all of s.
func Hash(s ...string) uint64 {
	h := fnv.New64a()
	for _, x := range s {
		_, _ = h.Write([]byte(x))
		_, _ = h.Write([]byte{0})
	}
	n := h.Sum64() // whose low bits hang together, which the numbers that are taken from it must not
	n = (n ^ n>>33) * 0xff51afd7ed558ccd
	return n ^ n>>33
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

var (
	yesOrNo  = regexp.MustCompile(`(?i)\b(?:answer|reply|respond|say)s?\b[^.:?\n]{0,40}\b(?:yes or no|yes/no|"yes" or "no"|'yes' or 'no')`)
	yesFirst = regexp.MustCompile(`(?i)^\W*(?:please )?(?:answer|reply|respond)\b[^.:?\n]{0,40}\b(?:yes or no|yes/no|"yes" or "no")[^.:?\n]{0,20}[.:]\s*(.{8})`)
)

// sayOnly is a system prompt that leaves one word to say.
var sayOnly = regexp.MustCompile(`(?i)\bonly (?:respond|reply|answer|speak|say)(?: with| in)?(?: the word)? ["']?([a-z]{2,20})["']?\W*(?:$|[.!\n])`)

var bare = regexp.MustCompile(`\bonly\b|\bjust the\b|nothing else|no other text|no explanation|without explanation|one word|single word|no extra text|don'?t explain|只|仅|только|solo\b|seulement|nur\b`)

func newQuestion(a Ask) *question {
	q := &question{Ask: a, home: a.Home}
	for i, t := range a.Turns {
		text := t.Text
		if len(text) > maxRead { // what is wanted stands at the start or at the end
			text = strings.ToValidUTF8(text[:maxRead*2/3]+"\n"+text[len(text)-maxRead/3:], "")
		}
		switch t.Role {
		case "system", "developer":
			q.system = strings.TrimSpace(q.system + "\n" + text)
		case "user", "":
			if q.last != "" {
				q.before = append(q.before, q.last)
			}
			q.last = text
		case "assistant":
			if i == len(a.Turns)-1 { // the start of an answer that it is to go on with
				q.last = text
			}
		}
	}
	if q.last == "" && len(a.Turns) > 0 && len(q.system) > 0 {
		q.last, q.system = q.system, ""
	}
	if chatted.MatchString(q.last) {
		q.last = unwrapped(q.last)
	}
	q.last = strings.TrimSpace(plainQuotes.Replace(strings.ToValidUTF8(q.last, "")))
	q.yes = yesOrNo.MatchString(q.last) || yesOrNo.MatchString(q.system)
	q.last = yesFirst.ReplaceAllString(q.last, "$1") // the question, without how to answer it
	q.low, q.sys = strings.ToLower(q.last), strings.ToLower(q.system)
	q.num = figures(q.low)
	q.only = q.yes || bare.MatchString(head(q.low, 2000)) || bare.MatchString(head(q.sys, 4000))
	q.lang = language(q.low)
	q.who = roleOf(q.system)
	q.r = rand.New(rand.NewPCG(a.Dice, Hash(a.Model, q.last, strconv.Itoa(len(a.Turns))))) //nolint:gosec // not a secret
	return q
}

var plainQuotes = strings.NewReplacer("“", `"`, "”", `"`, "„", `"`, "‘", "'", "’", "'", "«", `"`, "»", `"`, "\u00a0", " ", "\r\n", "\n")

func head(s string, n int) string { return s[:min(len(s), n)] }

// say picks one of the ways written {this|or that} in s, and then puts in for $1, $2 and so on. Every machine has its
// habits: it uses some of the ways and never the others.
func (q *question) say(s string, in ...string) string {
	for {
		j := strings.IndexByte(s, '}')
		if j < 0 {
			break
		}
		i := strings.LastIndexByte(s[:j], '{')
		if i < 0 {
			break
		}
		l := strings.Split(s[i+1:j], "|")
		s = s[:i] + q.one(l) + s[j+1:]
	}
	for i := len(in) - 1; i >= 0; i-- {
		s = strings.ReplaceAll(s, "$"+strconv.Itoa(i+1), in[i])
	}
	return s
}

// one picks from a list what this machine is given to saying.
func (q *question) one(l []string) string {
	n := uint64(len(l))
	if n == 0 {
		return ""
	}
	return l[(Hash(l[0], strconv.FormatUint(q.home, 36))+q.r.Uint64N((n*2+2)/3))%n]
}

// some takes n of a list in a random order.
func (q *question) some(l []string, n int) []string {
	l = slices.Clone(l)
	q.r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return l[:min(max(n, 0), len(l))]
}

// skill is a rule. It answers, or leaves the question to the next.
type skill func(q *question) (string, bool)

// skills are in the order in which they are asked: the narrow ones first.
func skills() []skill {
	return []skill{
		(*question).empty, (*question).crisis, (*question).itself, (*question).options, (*question).translate, (*question).letters, (*question).reversed, (*question).memory, (*question).odds, (*question).arithmetic,
		(*question).echoed, (*question).numbers, (*question).extract, (*question).aboutWords, (*question).mended, (*question).classify, (*question).program, (*question).verse,
		(*question).letter, (*question).chat, (*question).works, (*question).lists, (*question).fact, (*question).summary, (*question).plan, (*question).table,
	}
}

// Reply is the answer to a.
func Reply(a Ask) Answer {
	q := newQuestion(a)
	if _, hurt := q.crisis(); !hurt && q.refused() {
		s := q.decline()
		if len(a.Choice) > 0 {
			s = a.Choice[0]
		} else if a.Schema != nil {
			s = q.shapedText()
		}
		return Answer{Text: s, Thought: q.think(s, true), Known: true}
	}
	if s, ok := q.results(); ok {
		return Answer{Text: s, Thought: q.think(s, true), Known: true}
	}
	if l := q.calls(); len(l) > 0 {
		return Answer{Calls: l, Thought: q.think("", true), Known: true}
	}
	s, known := "", true
	switch {
	case len(a.Choice) > 0:
		s = q.choice(a.Choice)
	case a.Regex != "":
		s = q.fitting(a.Regex)
	case a.Schema != nil:
		s = q.shapedText()
	case a.JSON || wantsJSON.MatchString(q.low) || wantsJSON.MatchString(q.sys):
		s = q.object()
	default:
		if s, known = q.answer(); q.yes {
			if yes, ok := q.truth(); ok {
				s = pick(yes, "Yes", "No")
			}
		}
		s = q.who.wrap(q, s)
	}
	return Answer{Text: s, Thought: q.think(s, known), Known: known}
}

// answer is what the rules have to say, or a phrase for what they do not know.
func (q *question) answer() (s string, known bool) {
	if m := sayOnly.FindStringSubmatch(q.system); m != nil && clean(m[1]) && len(m[1]) < 12 && !slices.Contains(notEcho, strings.ToLower(m[1])) && !slices.Contains(tongues, strings.ToLower(m[1])) {
		return m[1], true
	}
	for _, f := range skills() {
		if s, ok := f(q); ok {
			return s, true
		}
	}
	return q.unsure(), false
}

func (q *question) empty() (string, bool) {
	if strings.Trim(q.last, " .!?\n\t") != "" {
		return "", false
	}
	return q.say("{It looks like your message {was|came through} empty.|I didn't get any text there.|Your message seems to be blank.} {What would you like to talk about?|What can I help you with?|How can I help?}"), true
}

// think is what a model that shows its thoughts writes before an answer: a sentence or three on what is asked.
func (q *question) think(s string, known bool) string {
	if !q.Thinks {
		return ""
	}
	topic, what := q.topic(), ""
	switch {
	case s == "" && len(q.Tools) > 0:
		what = "{I have a tool for this|There is a tool that fits}, so {I'll call it|I should use it} {rather than guess|instead of answering from memory}."
	case len([]rune(q.last)) < 24 && len(s) < 160:
		what = "{This is a short message|Simple enough|A quick one}, so {a brief reply is fine|I'll keep it brief|no need for a long answer}."
	case strings.Contains(s, "```"):
		what = "{I'll write|Let me write} {something short and idiomatic|a clean version|a straightforward implementation} and {keep the explanation brief|check the edge cases, such as empty input}."
	case inList.MatchString(q.low) && inList.MatchString(s) && len(s) < 200:
		what = "{Let me work it out|Let me check this step by step}. $2 {That checks out.|Let me double-check: yes, that holds.|That looks right.}"
	case !known:
		what = "{There isn't much to go on|The request leaves a few things open|I don't have all the details}, so {I should say what I can and ask|a short answer and a question back is best|I'll ask what they need}."
	case q.only:
		what = "{They want just the answer|The user asked for only the answer}, so {no explanation|I'll leave out any explanation}."
	default:
		what = "{I know this one|This is well known|I can answer this directly}. {I'll keep it clear and concise.|A short explanation should do.|Let me give the key points.}"
	}
	first := "{The user is asking me something.|Let me see what is being asked.|Okay, let me look at this.}"
	if l := strings.TrimSpace(q.last); strings.ContainsFunc(topic, unicode.IsLetter) {
		first = "{The user {is asking|wants to know} about $1.|So this is about $1.|Okay, a question about $1.}"
	} else if topic = ""; len(l) <= 90 && l != "" && !strings.ContainsAny(l, "\n\"") {
		topic, first = l, "{The user {says|asks|wrote}|The message is|We have}: \"$1\"."
	}
	return q.say(first+" "+what, topic, s)
}

// noun phrases that a question is about.
var (
	about = regexp.MustCompile(`\b(?:about|explain|describe|define|regarding|on the topic of|what is|what's|what are|who is|who was|who's|meaning of|definition of|history of|difference between|how does|how do)\s+(?:the\s+|an?\s+|my\s+|your\s+|to\s+)?([\p{L}\p{N}][\p{L}\p{N}'+#-]*(?: [\p{L}\p{N}][\p{L}\p{N}'+#-]*){0,4})`)
	stops = strings.Fields("a an the of to in on for and or is are was were be been do does did can could would should will shall may might must i you he she it we they me us my your his her its our their this that these those what which who whom whose when where why how with without from by as at if so than then not no yes please tell give write make create show explain describe about more some any all one two just only get got have has had want need like know think say said use using used work works mean means there here into out up down over under good best new please thanks help let s t re ll ve m d hi hello hey ok okay am don didn doesn isn wasn won aren couldn wouldn shouldn")
)

// topic is what the question says it is about, in a word or a few, or "" when that cannot be said back.
func (q *question) topic() string {
	low := head(q.low, 400)
	if m := about.FindStringSubmatch(low); m != nil {
		w := strings.Fields(m[1])
		for i := range w { // up to the next word that is not a part of the name
			if i > 0 && slices.Contains(stops, w[i]) && !slices.Contains([]string{"of", "the", "and"}, w[i]) {
				w = w[:i]
				break
			}
		}
		for len(w) > 0 && slices.Contains(stops, w[len(w)-1]) {
			w = w[:len(w)-1]
		}
		if s := strings.Join(w, " "); len(w) > 0 && len(s) < 40 && !slices.Contains(stops, w[0]) && repeatable(s) {
			return q.asWritten(s)
		}
	}
	return ""
}

// gist is the topic, or at least the longest word of the question.
func (q *question) gist() string {
	if s := q.topic(); s != "" {
		return s
	}
	low, best := head(q.low, 400), ""
	for w := range strings.FieldsFuncSeq(low, func(c rune) bool { return !unicode.IsLetter(c) && c != '-' }) {
		if len(w) > len(best) && len(w) > 3 && len(w) < 20 && !slices.Contains(stops, w) {
			best = w
		}
	}
	if best == "" || !repeatable(best) || q.lang != "english" {
		return ""
	}
	return q.asWritten(best)
}

// asWritten gives a piece of low the capitals that it has in the question.
func (q *question) asWritten(s string) string {
	if i := strings.Index(q.low, s); i >= 0 && len(q.low) == len(q.last) {
		return q.last[i : i+len(s)]
	}
	return s
}

func title(s string) string {
	r := []rune(s)
	if len(r) == 0 {
		return s
	}
	return string(unicode.ToUpper(r[0])) + string(r[1:])
}

// hasWords reports whether a phrase is in s with nothing of a word on either side of it.
func hasWords(s, phrase string) bool {
	for from := 0; ; {
		i := strings.Index(s[from:], phrase)
		if i < 0 || phrase == "" {
			return false
		}
		i += from
		end := i + len(phrase)
		if (i == 0 || !wordByte(s[i-1]) || !wordByte(phrase[0])) && (end == len(s) || !wordByte(s[end]) || !wordByte(phrase[len(phrase)-1])) {
			return true
		}
		from = i + 1
	}
}

func wordByte(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// matches reports whether s has all the phrases of one of the groups: "a+b|c" is a and b, or c. One that begins with ^
// has to be at the start.
func matches(s, groups string) bool {
	for any := range strings.SplitSeq(groups, "|") {
		ok := any != ""
		for all := range strings.SplitSeq(any, "+") {
			first, at := strings.CutPrefix(all, "^")
			ok = ok && hasWords(s, first) && (!at || strings.HasPrefix(s, first))
		}
		if ok {
			return true
		}
	}
	return false
}

// subject is the text that an instruction is about: what is in quotes, or after a colon or a line's end, or else what
// is left of it.
func (q *question) subject() string {
	if i := strings.IndexByte(q.last, '\n'); i > 0 && i < 300 && len(q.last)-i > 12 {
		return strings.Trim(q.last[i:], " \n\"'`")
	}
	if m := inQuotes.FindStringSubmatch(q.last); m != nil && len(m[1]) > 2 {
		return m[1]
	}
	if m := inTicks.FindStringSubmatch(q.last); m != nil && len(m[1]) > 2 {
		return m[1]
	}
	if i := strings.Index(q.last, ": "); i > 0 && i < 300 {
		return strings.TrimSpace(q.last[i+2:])
	}
	return ""
}

var (
	inQuotes = regexp.MustCompile(`(?s)"([^"]+)"`)
	inTicks  = regexp.MustCompile("(?s)(?:^|[\\s(:])['`]([^`\n]+?)['`](?:$|[\\s).,!?:;])")
)
