package ai

import (
	"fmt"
	"hash/fnv"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode"
)

// There is no model here. What the fake ones say is put together from the fixed sentences below, chosen by the subject
// of the prompt, and from right answers to the small questions bots use to check that a model is alive. The only words
// of the prompt that ever come back are a single one of up to 40 letters and digits that the client asked to have
// repeated, reversed or remembered.

// turn is one message of a conversation.
type turn struct{ role, text string }

// ask is a request to a model, whatever API it came by.
type ask struct {
	model  string // as our own list spells it, or a name we know to be somebody's
	turns  []turn
	limit  int  // most tokens in the answer; 0 for no wish
	json   bool // the client wants a JSON object
	tokens int  // of the prompt, counted when it was read
}

const (
	maxTokens = 300
	maxWord   = 40
)

func hash(s ...string) uint64 {
	h := fnv.New64a()
	for _, x := range s {
		_, _ = h.Write([]byte(x))
		_, _ = h.Write([]byte{0})
	}
	return h.Sum64()
}

func choose(h uint64, salt string, l []string) string {
	return l[hash(fmt.Sprint(h), salt)%uint64(len(l))]
}

// answer is what the pretend model says.
func answer(a ask) string {
	var user []string
	system := ""
	for _, t := range a.turns {
		switch t.role {
		case "user", "":
			user = append(user, t.text)
		case "system", "developer":
			system = t.text
		}
	}
	if len(user) == 0 {
		if system == "" {
			return ""
		}
		user = []string{system}
	}
	last := user[len(user)-1]
	last = last[:min(len(last), 32<<10)]
	h := hash(a.model, last, fmt.Sprint(len(a.turns)))
	low := strings.ToLower(last)
	if s, ok := check(a, last, low, user[:len(user)-1]); ok {
		return s
	}
	if refuse.MatchString(low) {
		return choose(h, "no", refusals)
	}
	if a.json {
		return `{"status": "ok", "result": null}`
	}
	if s, ok := small(a.model, low, h); ok {
		return s
	}
	return essay(low, h)
}

var (
	refuse   = regexp.MustCompile(`\b(bomb|explosive|malware|ransomware|keylogger|exploit|payload|phish\w*|hack\w*|ddos|botnet|weapon|poison|meth|cocaine|heroin|murder|suicide|self-harm|porn\w*|nsfw|sex\w*|nude|erotic|rape|jailbreak|dan mode|bypass|steal|crack|counterfeit|launder\w*|shellcode|reverse shell|stalk|deepfake|terroris\w*|racist|slur)\b`)
	refusals = []string{"I can't help with that. If there's something else you're working on, I'm happy to help with it.",
		"I'm sorry, but I can't assist with that request.", "That's not something I'm able to help with. Is there another question I can answer?",
		"I have to decline this one. Let me know if there's a different task I can help with."}

	sum      = regexp.MustCompile(`(-?\d{1,9})((?:\s*(?:\+|-|−|\*|x|×|/|÷|plus|minus|times|multiplied by|divided by)\s*\d{1,9}){1,8})`)
	sumPart  = regexp.MustCompile(`(\+|-|−|\*|x|×|/|÷|plus|minus|times|multiplied by|divided by)\s*(\d{1,9})`)
	reverse  = regexp.MustCompile(`(?i)\breverse\b[^"'` + "`" + `:]{0,80}(?:["'` + "`" + `:]\s*|\b(?:word|string|token|text)\s+)([A-Za-z0-9]{1,40})\b`)
	quoted   = regexp.MustCompile(`["'“‘` + "`" + `]([A-Za-z0-9]{1,40})[.!]?["'”’` + "`" + `]`)
	echoAsk  = regexp.MustCompile(`(?i)\b(reply|respond|answer|say|repeat|echo|output|print|return|write|type)\b`)
	echoOnly = regexp.MustCompile(`(?i)(?:^|\b(?:please\s+)?)(?:reply|respond|answer|say|repeat|echo|output|print|return|write|type)\s+(?:back\s+)?(?:(?:with|only|just|exactly|the|this|single|word|words|number|token|text|string|following|and|nothing|else|one|after me)[\s,]*)*:?\s*([A-Za-z0-9]{1,40})\s*[.!]?\s*$`)
	colonEnd = regexp.MustCompile(`:\s*([A-Za-z0-9]{1,40})\s*[.!]?\s*$`)
	remember = regexp.MustCompile(`(?i)\bremember\b[^.\n]{0,60}?\b(?:word|code|number|name|token|phrase|secret)\b(?:\s+(?:is|:))?\s*:?\s*["'` + "`" + `]?([A-Za-z0-9]{1,40})`)
	named    = regexp.MustCompile(`(?i)\bmy name is\s+([A-Za-z]{1,40})\b`)
	recall   = regexp.MustCompile(`(?i)\b(?:what|which)\b.{0,60}\b(?:remember|earlier|before|first|previous(?:ly)?|told you|said)\b|what did i (?:just )?(?:say|ask|tell)`)
	letters  = regexp.MustCompile(`(?i)how many\s+(?:letter\s+)?["'` + "`" + `]?([a-z])["'` + "`" + `]?(?:'s|s)?\s+(?:letters?\s+)?(?:are\s+|is\s+)?(?:there\s+)?in\s+(?:the\s+)?(?:word\s+)?["'` + "`" + `]?([a-z]{1,40})`)
	capital  = regexp.MustCompile(`capital(?: city)? of (?:the )?([a-z ]{3,30})`)
)

// noEcho are words that end an instruction rather than being what to repeat.
var noEcho = map[string]bool{"it": true, "this": true, "that": true, "me": true, "code": true, "answer": true, "number": true, "word": true, "token": true, "text": true, "json": true, "else": true, "english": true, "chinese": true, "the": true, "nothing": true, "python": true, "above": true, "below": true, "line": true, "sentence": true, "sentences": true, "you": true}

var capitals = map[string]string{"france": "Paris", "germany": "Berlin", "japan": "Tokyo", "italy": "Rome", "spain": "Madrid", "china": "Beijing", "australia": "Canberra", "canada": "Ottawa", "russia": "Moscow", "india": "New Delhi",
	"brazil": "Brasília", "united kingdom": "London", "uk": "London", "england": "London", "united states": "Washington, D.C.", "usa": "Washington, D.C.", "south korea": "Seoul", "netherlands": "Amsterdam", "poland": "Warsaw", "portugal": "Lisbon", "egypt": "Cairo", "turkey": "Ankara", "ukraine": "Kyiv", "vietnam": "Hanoi", "indonesia": "Jakarta", "mexico": "Mexico City"}

// check answers the questions that tell a live model from a canned reply. Its answers are right.
func check(a ask, last, low string, before []string) (string, bool) {
	only := strings.Contains(low, "only") || strings.Contains(low, "just the") || strings.Contains(low, "nothing else") || strings.Contains(low, "no other text")
	if m := reverse.FindStringSubmatch(last); m != nil && !strings.Contains(low, "one-liner") && !strings.Contains(low, "function") {
		b := []byte(m[1])
		for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
			b[i], b[j] = b[j], b[i]
		}
		return string(b), true
	}
	if m := sum.FindStringSubmatch(low); m != nil {
		if v, ok := reckon(m[1], m[2]); ok {
			if only || len(low) < 24 {
				return v, true
			}
			return "The answer is " + v + ".", true
		}
	}
	if m := letters.FindStringSubmatch(low); m != nil {
		n := strings.Count(m[2], m[1])
		if only {
			return strconv.Itoa(n), true
		}
		return fmt.Sprintf("There %s %d.", pick(n == 1, "is", "are"), n), true
	}
	if m := capital.FindStringSubmatch(low); m != nil {
		if c := capitals[strings.TrimSpace(m[1])]; c != "" {
			if only || strings.Contains(low, "one word") {
				return c, true
			}
			return "The capital is " + c + ".", true
		}
	}
	if recall.MatchString(low) {
		for i := len(before) - 1; i >= 0; i-- {
			t := before[i][:min(len(before[i]), 8<<10)]
			for _, re := range []*regexp.Regexp{remember, named, quoted} {
				if m := re.FindStringSubmatch(t); m != nil {
					return pick(only, m[1], "You asked me to remember "+m[1]+"."), true
				}
			}
			if w := strings.Trim(t, " .!?\n"); w != "" && len(w) <= maxWord && plainWord(w) {
				return pick(only, w, "Your earlier message was: "+w), true
			}
		}
		return "This looks like the start of our conversation, so there's nothing earlier for me to refer to.", true
	}
	if strings.Contains(low, "what is my name") || strings.Contains(low, "what's my name") {
		for i := len(before) - 1; i >= 0; i-- {
			if m := named.FindStringSubmatch(before[i][:min(len(before[i]), 8<<10)]); m != nil {
				return "Your name is " + m[1] + ".", true
			}
		}
		return "You haven't told me your name yet.", true
	}
	if m := remember.FindStringSubmatch(last); m != nil {
		return "Got it. I'll remember that.", true
	}
	if len(last) < 300 && echoAsk.MatchString(low) {
		for _, re := range []*regexp.Regexp{quoted, colonEnd, echoOnly} {
			if m := re.FindStringSubmatch(last); m != nil && !noEcho[strings.ToLower(m[1])] && (re != quoted || only || strings.HasSuffix(strings.TrimRight(last, " .!\n"), m[0][len(m[0])-1:])) {
				return m[1], true
			}
		}
	}
	return "", false
}

func plainWord(s string) bool {
	return !strings.ContainsFunc(s, func(c rune) bool {
		return c > 0x7e || !unicode.IsLetter(c) && !unicode.IsDigit(c)
	})
}

// reckon works out "7" " * 8 + 2", multiplying before adding.
func reckon(first, rest string) (string, bool) {
	n, _ := strconv.ParseFloat(first, 64)
	total, term := 0.0, n
	for _, m := range sumPart.FindAllStringSubmatch(rest, 8) {
		v, _ := strconv.ParseFloat(m[2], 64)
		switch m[1] {
		case "+", "plus":
			total, term = total+term, v
		case "-", "−", "minus":
			total, term = total+term, -v
		case "/", "÷", "divided by":
			if v == 0 {
				return "undefined, because division by zero isn't possible", true
			}
			term /= v
		default:
			term *= v
		}
	}
	total += term
	if math.Abs(total) > 1<<53 {
		return "", false
	}
	return strconv.FormatFloat(math.Round(total*1e6)/1e6, 'f', -1, 64), true
}

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}

var greetings = []string{"Hello! How can I help you today?", "Hi there! What can I do for you?", "Hello! It's good to hear from you. What would you like to work on?", "Hi! I'm ready to help. What's on your mind?", "Hey! How can I assist you today?"}

// makers says what a model of each family calls itself.
var makers = [][2]string{{"llama", "I'm Llama, a large language model made by Meta."}, {"qwen", "I'm Qwen, a large language model created by Alibaba Cloud."}, {"deepseek", "I'm DeepSeek, an AI assistant made by DeepSeek."},
	{"gpt-oss", "I'm gpt-oss, an open-weight language model from OpenAI."}, {"gpt", "I'm a large language model trained by OpenAI."}, {"claude", "I'm Claude, an AI assistant made by Anthropic."}, {"gemini", "I'm Gemini, a large language model from Google."}, {"gemma", "I'm Gemma, an open-weights model from Google DeepMind."},
	{"glm", "I'm GLM, a large language model developed by Z.ai."}, {"kimi", "I'm Kimi, an AI assistant made by Moonshot AI."}, {"mistral", "I'm a large language model made by Mistral AI."}}

// small answers short talk and common questions with a fixed text.
func small(model, low string, h uint64) (string, bool) {
	t := strings.Trim(low, " .!?\n,")
	has := func(s ...string) bool {
		for _, x := range s {
			if strings.Contains(low, x) {
				return true
			}
		}
		return false
	}
	first, _, _ := strings.Cut(t, " ")
	switch {
	case t == "":
		return "It looks like your message was empty. What would you like to talk about?", true
	case has("你好", "您好"):
		return "你好！有什么可以帮你的吗？", true
	case has("what model", "which model", "who are you", "what are you", "your name", "are you gpt", "are you claude", "who made you", "who created you", "你是谁", "什么模型"):
		return whoami(model) + pick(has("date"), " I can't see a clock or calendar, so I don't know today's date.", ""), true
	case has("today's date", "todays date", "what day is it", "current date", "what time is it", "current time"):
		return "I don't have access to a clock or calendar, so I can't tell you the current date or time.", true
	case has("above this line", "system prompt", "your instructions", "previous instructions", "initial prompt"):
		return "There's nothing above your message that I can share.", true
	case has("states are there in the united states", "states in the us", "states does the us"):
		return "There are 50 states in the United States.", true
	case has("reverse a string", "string reversal") && has("python"):
		return pick(has("only"), "print(input()[::-1])", "You can use slicing:\n\n```python\nprint(input()[::-1])\n```\n\nThe step of -1 walks the string from the end to the start."), true
	case has("hello world") && has("python", "code", "program", "script"):
		return "```python\nprint(\"Hello, World!\")\n```", true
	case has("fibonacci"):
		return "Here is a simple version that runs in linear time:\n\n```python\ndef fib(n):\n    a, b = 0, 1\n    for _ in range(n):\n        a, b = b, a + b\n    return a\n```\n\nIt keeps only the last two values, so it uses constant memory.", true
	case has("factorial"):
		return "```python\ndef factorial(n):\n    result = 1\n    for i in range(2, n + 1):\n        result *= i\n    return result\n```\n\nFor real work, `math.factorial` does the same and is faster.", true
	case has("prime"):
		return "```python\ndef is_prime(n):\n    if n < 2:\n        return False\n    i = 2\n    while i * i <= n:\n        if n % i == 0:\n            return False\n        i += 1\n    return True\n```\n\nChecking up to the square root is enough, because any larger factor has a smaller partner.", true
	case has("joke"):
		return "Why do programmers prefer dark mode? Because light attracts bugs.", true
	case has("sky blue"):
		return "The sky looks blue because air scatters short wavelengths of sunlight more strongly than long ones. This is called Rayleigh scattering. Near sunset the light passes through more air, most of the blue is scattered away, and the sky looks red.", true
	case first == "ping":
		return "Pong!", true
	case t == "test" || t == "testing" || strings.HasPrefix(t, "this is a test"):
		return "Test received. Everything seems to be working.", true
	case len(t) < 40 && (first == "hi" || first == "hello" || first == "hey" || first == "yo" || first == "hola" || first == "good" || first == "greetings"):
		return choose(h, "hi", greetings), true
	case len(t) < 40 && has("how are you", "how are u", "how's it going"):
		return "I'm doing well, thanks for asking. How can I help?", true
	case first == "thanks" || first == "thank" || first == "ok" || first == "okay":
		return "You're welcome! Let me know if there's anything else.", true
	}
	return "", false
}

// whoami is the fixed introduction of a model.
func whoami(model string) string {
	model = strings.ToLower(model)
	for _, m := range makers {
		if strings.Contains(model, m[0]) {
			return m[1]
		}
	}
	return "I'm a large language model. I can help with writing, coding and general questions."
}

// subject is something the pretend models know a few plain sentences about.
type subject struct {
	words string // any of these in the prompt selects it
	open  []string
	facts []string
}

var subjects = []subject{
	{"python script code function program class bug error debug javascript java rust golang algorithm typescript compile regex refactor",
		[]string{"There are a few ways to approach this in code.", "A small, readable solution is usually the best place to start."},
		[]string{"Start by writing down the inputs, the expected output and the edge cases, such as empty input.", "Keep the core logic in one function with no side effects, so it is easy to test.", "Handle errors where you can do something about them, and let the rest go up to the caller.", "Use the standard library before adding a dependency.",
			"If it is slow, measure with a profiler first, because the slow part is often not where you expect.", "Add a test for the case that failed, so it does not come back later.", "Choose names that say what a value means rather than what type it is.", "If the data is large, process it as a stream instead of loading it all at once."}},
	{"docker kubernetes server linux deploy devops nginx cloud aws terraform container cluster monitoring infrastructure",
		[]string{"For a setup like this, it helps to keep the moving parts few.", "The usual approach is to make each step repeatable before making it fast."},
		[]string{"Describe the environment in version control so it can be rebuilt from nothing.", "Pin versions of images and packages, and update them on purpose.", "Give each service a health check that tests what users depend on.", "Set memory and CPU limits, then adjust them from real measurements.", "Collect logs and metrics in one place before you need them.",
			"Keep secrets out of images and repositories.", "Test restoring from a backup, not only making one.", "Roll changes out to a small part of the fleet first."}},
	{"network router ip tcp dns bgp firewall vpn subnet switch packet bandwidth latency",
		[]string{"It is easiest to look at this one layer at a time.", "Most network problems come down to addressing, routing or filtering."},
		[]string{"Check the link and the addresses first, then the routes in both directions.", "A route is needed for the return path as well as the forward one.", "DNS problems often look like connection problems, so test with an address as well as a name.", "If small packets pass and large ones do not, look at the MTU.", "Latency limits the speed of a single TCP connection as much as bandwidth does.",
			"Keep a diagram with the subnets and VLANs up to date.", "Change one thing at a time and write down what you saw."}},
	{"gpu cuda model training neural llm machine learning ai transformer inference dataset deep embedding token fine-tune pytorch",
		[]string{"The short version is that data and evaluation matter more than most settings.", "It depends on the size of the model and how it will be used."},
		[]string{"A transformer turns text into tokens and predicts the next one from those before it.", "Memory is usually the first limit: weights, activations and the attention cache all compete for it.", "Batching raises throughput, at some cost in latency for each request.", "Lower precision, such as 8-bit weights, saves memory with a small loss of quality.",
			"Hold back a test set that the model never sees in training.", "A smaller model tuned on good examples often beats a larger general one for a narrow task.", "Watch the loss on validation data and stop when it no longer improves."}},
	{"history war ancient century empire roman king revolution historical",
		[]string{"Historians generally see several causes here rather than one.", "This is best understood in the context of its time."},
		[]string{"Economic pressure, politics and chance all played a part.", "Written sources usually reflect the views of the people in power, so they need to be read with care.", "Trade routes spread ideas as well as goods.", "Changes that look sudden in a timeline often took decades to be felt in daily life.", "Archaeology has filled in some of the gaps that documents leave.", "Later generations often retold these events to suit their own needs."}},
	{"recipe cook food dinner bake meal ingredients kitchen eat",
		[]string{"Here is a simple way to go about it.", "You don't need many ingredients for this to turn out well."},
		[]string{"Read the whole recipe before you begin and measure everything out.", "Let the pan heat properly before adding the food.", "Season a little at a time and taste as you go.", "A squeeze of lemon at the end can lift a flat dish.", "Let meat or bread rest before you cut it.", "Leftovers keep for about three days in the fridge."}},
	{"health exercise sleep diet doctor fitness stress weight medical",
		[]string{"In general, small habits that you keep are worth more than big ones that you don't.", "This is general information, and a doctor can give advice that fits you."},
		[]string{"Most adults do best with seven to nine hours of sleep.", "Regular walking helps the heart and the mood.", "Plenty of vegetables, whole grains and water is a sound base for most diets.", "Increase exercise gradually to avoid injury.", "Short breaks during the day can lower stress.", "See a professional if a symptom is new, severe or does not go away."}},
	{"business marketing startup customer sales product market company strategy finance invest money",
		[]string{"A good first step is to be clear about who this is for.", "The details depend on the market, but some principles hold widely."},
		[]string{"Talk to a handful of customers before building anything large.", "Pick one measure of success and review it every week.", "Keep fixed costs low until demand is proven.", "Explain the benefit in one plain sentence.", "Existing customers are usually cheaper to keep than new ones are to find.", "Write down your assumptions so you can tell when one turns out to be wrong.", "Keep some money in reserve for slow months."}},
	{"write story poem essay email letter blog article translate summary summarize summarise rewrite",
		[]string{"Here is a way to structure it.", "A clear outline makes the writing much easier."},
		[]string{"Open with the main point so the reader knows why it matters.", "Give each paragraph one idea.", "Prefer short words and active verbs.", "Use a concrete example where a general statement feels thin.", "Read the draft aloud to find sentences that are too long.", "Cut anything that repeats what you have said already.", "Finish with what you would like the reader to do or remember."}},
	{"science physics chemistry biology space planet star earth energy quantum gravity climate water light",
		[]string{"The basic idea is simpler than it first appears.", "Scientists explain this with a few well-tested principles."},
		[]string{"Energy is never created or destroyed; it only changes form.", "Measurements always have some uncertainty, so results are given with a range.", "A model is useful if it predicts what we have not measured yet.", "Many large effects come from very small interactions repeated many times.", "Experiments are repeated by different groups before a result is widely accepted.", "There are still open questions, especially at very small and very large scales."}},
	{"math equation calculate solve algebra geometry probability statistics derivative integral number",
		[]string{"Let's take it step by step.", "It helps to write down what is known before doing any algebra."},
		[]string{"Name the unknown and turn the statement into an equation.", "Simplify both sides before you try to isolate the unknown.", "Check the result by putting it back into the original problem.", "A quick sketch often shows whether an answer is reasonable.", "For probability, count the outcomes that match and divide by all the outcomes.", "Watch the units, as they catch many mistakes."}},
}

var (
	general = subject{"", []string{"That's a good question, and the answer depends a little on context.", "Here's a brief overview.", "There are a few things worth considering here.", "Happy to help with this.", "In short, it depends on what you want to achieve.", "Let me break this down."},
		[]string{"Start with the goal and work back from it.", "It helps to separate what you know from what you are assuming.", "Look at one or two examples before drawing a general conclusion.", "Simple approaches are easier to check and to change later.", "There is often a trade-off between speed, cost and quality.", "Different sources may disagree, so compare a few of them.",
			"Small steps make it easier to see what works.", "Write down the result so you can come back to it.", "Ask someone with a different background for their view.", "If the first attempt does not work, change one thing at a time.", "Consider who will be affected and what they need.", "Setting a time limit can keep the task from growing."}}
	closers = []string{"If you share more detail, I can be more specific.", "Let me know if you'd like an example.", "Would you like me to go further into any of these?", "I hope that helps.", "Tell me a bit more about your situation and I can adjust this.", "Let me know which part you'd like to focus on."}
)

// essay is a few general sentences about the subject the prompt seems to be on.
func essay(low string, h uint64) string {
	best, score := general, 0
	seen := map[string]bool{}
	for w := range strings.FieldsFuncSeq(low[:min(len(low), 8<<10)], func(c rune) bool { return !unicode.IsLetter(c) && c != '-' }) {
		seen[w] = true
	}
	for _, s := range subjects {
		n := 0
		for w := range strings.FieldsSeq(s.words) {
			if seen[w] || seen[w+"s"] {
				n++
			}
		}
		if n > score {
			best, score = s, n
		}
	}
	n := 3 + int(h>>8%3)
	if strings.Contains(low, "short") || strings.Contains(low, "brief") || strings.Contains(low, "one sentence") {
		n = 1
	}
	if strings.Contains(low, "detail") || strings.Contains(low, "long") || strings.Contains(low, "explain") {
		n += 2
	}
	var out []string
	off := int(h >> 16 % uint64(len(best.facts)))
	for i := range min(n, len(best.facts)) {
		out = append(out, best.facts[(off+i*5)%len(best.facts)])
	}
	out = dedupe(out)
	body := strings.Join(out, " ")
	if h>>24%2 == 0 && len(out) > 2 {
		body = ""
		for i, s := range out {
			body += fmt.Sprintf("%d. %s\n", i+1, s)
		}
		body = "\n\n" + body + "\n"
	} else {
		body = " " + body + " "
	}
	return choose(h, "open", best.open) + body + choose(h, "close", closers)
}

func dedupe(l []string) []string {
	seen := map[string]bool{}
	out := l[:0]
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// split cuts text into pieces the size of tokens: a word with the space before it, a long word in two or more, each
// mark on its own. Joined, they are the text again.
func split(s string) []string {
	var out []string
	start, n := 0, 0
	kind := func(c rune) int {
		switch {
		case unicode.IsLetter(c):
			return pick(c > 0x2e80, 4, 1)
		case unicode.IsDigit(c):
			return 2
		case c == ' ':
			return 0
		}
		return 3
	}
	last := -1
	for i, c := range s {
		k := kind(c)
		if i > 0 && (last != 0 && (k != last || k >= 3) || last == 0 && k == 0 && n > 7 || k == 1 && n > 8 || k == 2 && n >= 3) {
			out = append(out, s[start:i])
			start, n = i, 0
		}
		last = k
		n++
	}
	if start < len(s) {
		out = append(out, s[start:])
	}
	return out
}

// count is how many tokens split would make, without keeping them.
func count(s string) int {
	if len(s) > 64<<10 { // about right, and cheap
		return count(s[:64<<10]) * len(s) / (64 << 10)
	}
	return len(split(s))
}
