package mind

import (
	"regexp"
	"strings"
)

// Completions: the older call goes on with a text where it stops, rather than answering it.

// starts are texts that everybody has completed, and how they go on.
var starts = [][2]string{
	{`(?:the )?capital of france is`, " Paris{.| and the country's largest city.} {It is located in the north of the country, on the river Seine, and has been the capital since the Middle Ages.|The city lies on the Seine and is home to about two million people.}"},
	{`once upon a time,?(?: there (?:was|lived))?`, "@tale"},
	{`hello,? my name is`, " {Anna|Daniel|Sarah|Michael|Emily}{ and I'm a {student|teacher|software engineer} from {Canada|Germany|California}.|, and I am {25|31|28} years old.} {I like to read, travel and {cook|take photographs}.|I started learning to program last year and I'm looking for people to practice with.}"},
	{`the president of the united states is`, " the head of state and head of government of the United States{.| and commander-in-chief of the armed forces.} The president is elected to a four-year term through the Electoral College."},
	{`the future of (?:ai|artificial intelligence) is`, " {bright, but it depends on the choices we make today|likely to be shaped by how well we use it alongside people}. {As models become cheaper to run, they will move into everyday tools|Systems will get better at reasoning and at using tools}, and {the question will be less what they can do than who decides how they are used|the hardest questions will be about trust and responsibility}."},
	{`san francisco is an?`, " city in {Northern California|the U.S. state of California}{,| that is} known for {its hills, fog and cable cars|the Golden Gate Bridge and its steep streets}. {It is a center of technology and finance|Many technology companies have their offices there}, and about 800,000 people live in the city itself."},
	{`the meaning of life is`, " {not something that can be handed over in a sentence|a question people have asked for as long as there have been people}. {For some it is found in others, for some in work or faith|It may be less an answer than a habit of paying attention}, and {most of us change our minds about it more than once|perhaps that is the point}."},
	{`roses are red,?`, "{ violets|\nViolets} are blue,\n{Sugar is sweet,\nAnd so are you.|The kettle is on,\nAnd there's tea for two.}"},
	{`to be,? or not to be,?`, " that is the question:\nWhether 'tis nobler in the mind to suffer\nThe slings and arrows of outrageous fortune,\nOr to take arms against a sea of troubles\nAnd by opposing end them."},
	{`the quick brown fox`, " jumps over the lazy dog."},
	{`i think,? therefore`, " I am."},
	{`it was the best of times,?`, " it was the worst of times, it was the age of wisdom, it was the age of foolishness, it was the epoch of belief, it was the epoch of incredulity"},
	{`in a hole in the ground(?: there lived)?`, " there lived a hobbit."},
	{`the (?:sky|color of the sky) is`, " blue{.| during the day, because air scatters short wavelengths of light more than long ones.}"},
	{`today is a`, " {beautiful day|good day to start something new}. {The sun is out, the windows are open, and there is nowhere I have to be.|I woke up early, made coffee and wrote down three things I want to finish.}"},
}

var (
	bodies   = regexp.MustCompile(`(?m)^(?:\s*)(?:def|func|fn|function|class|static \w+|public \w+)\s+(\w+)?[^\n]*$`)
	anAnswer = regexp.MustCompile(`(?i)(?:^|\n)\s*(?:a|answer|assistant|ai|response|bot|output|english|french|###\s*(?:response|answer|assistant))\s*:?\s*$`)
	aTurn    = regexp.MustCompile(`(?is)(?:^|\n)\s*(?:q|question|user|human|input|instruction|###\s*(?:instruction|question|user|input))\s*:\s*(.+?)\s*(?:\n|$)`)
	numbers3 = regexp.MustCompile(`(-?\d+(?:\.\d+)?)\s*,\s*(-?\d+(?:\.\d+)?)\s*,\s*(?:-?\d+(?:\.\d+)?\s*,\s*)*(-?\d+(?:\.\d+)?)\s*,?\s*(?:\.\.\.)?$`)
	told     = regexp.MustCompile(`^\W*(?:please |can you |could you )*(?:say|tell|list|give|name|translate|count|repeat|reply|answer|explain|describe|define|write|create|generate|compose|draft|make|summari[sz]e|classify|extract|convert|calculate|solve|suggest|recommend|what|who|how|why|when|where|which)\b`)
	unended  = regexp.MustCompile(`(?i)\b(?:is|are|was|were|the|a|an|of|to|in|and|because|that|with|for|by|be|has|have|can|will|would|called|named)$`)
)

// chatted are the marks between the turns of a prompt that somebody has put together by hand.
var chatted = regexp.MustCompile(`<\|im_start\|>|<\|im_end\|>|\[INST\]|\[/INST\]|<\|user\|>|<\|assistant\|>|<\|start_header_id\|>|<\|end_header_id\|>|<\|eot_id\|>|<｜User｜>|<｜Assistant｜>|<\|im_user\|>|<\|im_assistant\|>|<\|im_middle\|>|</?s>|<\|begin_of_text\|>|<start_of_turn>|<end_of_turn>`)

// unwrapped is the last message of such a prompt.
func unwrapped(text string) string {
	parts := chatted.Split(text, 200)
	for i := len(parts) - 1; i >= 0; i-- {
		s := strings.TrimSpace(regexp.MustCompile(`^\s*(?:user|system|assistant|model)\s*\n`).ReplaceAllString(parts[i], ""))
		if s != "" && !regexp.MustCompile(`^(?:user|assistant|model|system|<think>)$`).MatchString(s) {
			return s
		}
	}
	return ""
}

// Continue goes on with the text of a. known is false when it is only a likely sentence.
func Continue(a Ask, text, suffix string) (string, bool) {
	a.Turns = []Turn{{Role: "user", Text: text}}
	if chatted.MatchString(text) { // it holds a whole conversation
		r := Reply(a)
		return r.Text, r.Known
	}
	q := newQuestion(a)
	if q.refused() {
		return "\n\n" + q.decline(), true
	}
	low := strings.ToLower(strings.TrimRight(q.last, " "))
	if suffix != "" {
		return q.between(text, suffix)
	}
	for _, s := range starts {
		if regexp.MustCompile(`(?:^|[.!?\n]\s*)` + s[0] + `$`).MatchString(low) {
			if s[1] == "@tale" {
				q.last, q.low = "write a story", "write a story"
				t := q.tale()
				return strings.TrimPrefix(pick(strings.HasSuffix(low, "time") || strings.HasSuffix(low, "time,"), pick(strings.HasSuffix(low, ","), " ", ", ")+lowerFirst(t), " "+t), ""), true
			}
			return trimAgain(text, q.told(s[1])), true
		}
	}
	if m := numbers3.FindStringSubmatch(low); m != nil {
		if s, ok := q.goesOn(low); ok {
			return s, true
		}
	}
	if anAnswer.MatchString(low) {
		if m := aTurn.FindAllStringSubmatch(q.last, 20); len(m) > 0 {
			a.Turns[0].Text = m[len(m)-1][1]
			r := Reply(a)
			return trimAgain(text, " "+r.Text), r.Known
		}
	}
	if bodies.MatchString(q.last) && !strings.Contains(low, "?") {
		if s, ok := q.body(); ok {
			return s, true
		}
	}
	if told.MatchString(low) && !unended.MatchString(low) {
		r := Reply(a)
		return "\n\n" + r.Text, r.Known
	}
	if unended.MatchString(low) || !strings.ContainsAny(low[max(0, len(low)-1):], ".?!:;\n") {
		if s, ok := q.ending(low); ok {
			return trimAgain(text, s), true
		}
	}
	switch end := low[max(0, len(low)-1):]; {
	case end == "?" || end == ":" || end == "!" || told.MatchString(low):
		r := Reply(a)
		return "\n\n" + r.Text, r.Known
	case end == "." || end == "":
		return q.say(" {It was not the first time, and it would not be the last.|That much was clear from the beginning.|The rest took longer to understand.} {There are several reasons for this, and most of them are practical.|What follows from it depends on who you ask.} {The simplest explanation is usually the right one.|Small details made more difference than anybody expected.}"), false
	}
	return trimAgain(text, q.say(" {the first of several things that have to be considered|one of the most important parts of the whole|where most of the work goes in the end|only half of the matter|what people tend to ask about first|better understood today than ten years ago}. {It is easy to overlook, but it has an effect on everything that follows.|In practice it is handled differently from place to place.|Not everybody agrees on how much it matters.|For a long time nobody paid much attention to it.|Whoever has tried it knows that the details take longest.} {The best way to see this is to look at an example.|That is why it helps to begin with the basics.}")), false
}

func lowerFirst(s string) string {
	if len(s) > 1 && s[1] >= 'a' && s[1] <= 'z' || strings.HasPrefix(s, "A ") {
		return strings.ToLower(s[:1]) + s[1:]
	}
	return s
}

// trimAgain leaves out the space that the prompt already ends with.
func trimAgain(text, s string) string {
	if strings.HasSuffix(text, " ") || strings.HasSuffix(text, "\n") {
		return strings.TrimPrefix(s, " ")
	}
	return s
}

// ending finishes a sentence such as "The capital of Japan is" from what is known.
func (q *question) ending(low string) (string, bool) {
	at := strings.LastIndexAny(low, ".!?\n") + 1
	last := strings.TrimSpace(low[at:])
	last = regexp.MustCompile(` (?:is|are|was|=)$`).ReplaceAllString(last, "")
	if last == "" {
		return "", false
	}
	ask := newQuestion(Ask{Model: q.Model, Turns: []Turn{{Role: "user", Text: "what is " + last + "? only the answer"}}, Home: q.Home, Dice: q.Dice})
	for _, f := range []skill{(*question).arithmetic, (*question).works, (*question).fact} {
		if s, ok := f(ask); ok {
			if i := strings.Index(strings.ToLower(s), " is "); i > 0 && strings.HasSuffix(low, " is") && len(s) > 60 {
				s = s[i+4:]
			}
			return " " + s + pick(strings.HasSuffix(s, "."), "", "."), true
		}
	}
	return "", false
}

func (q *question) goesOn(low string) (string, bool) {
	var l []float64
	for _, s := range inList.FindAllString(low, 40) {
		v, _ := number64(s)
		l = append(l, v)
	}
	var out []string
	for range 10 {
		v, ok := next(l)
		if !ok {
			return "", false
		}
		l = append(l, v)
		out = append(out, trimmed(v, 4))
	}
	return pick(strings.HasSuffix(strings.TrimRight(low, " "), ","), " ", ", ") + strings.Join(out, ", "), true
}

// body writes what follows the head of a function.
func (q *question) body() (string, bool) {
	m := bodies.FindAllStringSubmatch(q.last, -1)
	if m == nil {
		return "", false
	}
	name := strings.ToLower(strings.ReplaceAll(splitCamel(m[len(m)-1][1]), "_", " "))
	lang := pick(strings.Contains(q.last, "def "), "python", pick(strings.Contains(q.last, "func "), "go", "javascript"))
	alias := map[string]string{"fib": "fibonacci", "is prime": "prime", "fact": "factorial", "reverse string": "reverse string", "hello": "hello world", "add": "add two numbers", "sum": "sum list", "two sum": "two sum", "max": "largest", "sort": "quicksort"}
	if a := alias[name]; a != "" {
		name = a
	}
	for _, x := range snippets() {
		code := x.code[lang]
		if code == "" || !x.fits(name) {
			continue
		}
		if i := strings.IndexByte(code, '\n'); i > 0 && (strings.HasPrefix(code, "def ") || strings.HasPrefix(code, "func ")) {
			param := regexp.MustCompile(`\(\s*(\w+)`)
			had, has := param.FindStringSubmatch(code[:i]), param.FindStringSubmatch(m[len(m)-1][0])
			rest := code[i:]
			if had != nil && has != nil && had[1] != has[1] { // it has their names in it
				rest = regexp.MustCompile(`\b`+had[1]+`\b`).ReplaceAllString(rest, has[1])
			}
			if f := regexp.MustCompile(`(?:def|func) (\w+)`).FindStringSubmatch(code); f != nil && m[len(m)-1][1] != "" {
				rest = regexp.MustCompile(`\b`+f[1]+`\b`).ReplaceAllString(rest, m[len(m)-1][1])
			}
			return strings.TrimRight(rest, "\n"), true
		}
	}
	if lang == "python" {
		return q.say("\n    {result = []\n    for item in items:\n        if item is not None:\n            result.append(item)\n    return result|\"\"\"Return the processed value.\"\"\"\n    if not args:\n        return None\n    return args[0]|pass}"), false
	}
	return "\n    return null;\n}", false
}

// between fills the gap in a program that an editor asks about.
func (q *question) between(before, after string) (string, bool) {
	if s, ok := q.body(); bodies.MatchString(before) && ok {
		if ret := regexp.MustCompile(`(?m)^\s*return\b.*$`).FindString(after); ret != "" { // the end is there already
			if i := strings.LastIndex(s, "\n"); i > 0 && strings.Contains(s[i:], "return") {
				s = s[:i]
			}
		}
		return strings.TrimPrefix(s, pick(strings.HasSuffix(before, "\n"), "\n", "")), true
	}
	if m := regexp.MustCompile(`return\s+(\w+)`).FindStringSubmatch(after); m != nil {
		return m[1] + " = None", false
	}
	return q.say(" {and so|which means that} "), false
}
