package ai

import (
	"bytes"
	"fmt"
	"hash/fnv"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// There is no model here. What the fake ones say is put together from fixed sentences and from right answers to the small
// things people ask to see whether a model is alive. What no rule knows gets no advice that misses the point: the model
// is seen thinking about it, slowly, until it runs out of tokens, or the server fails.

// turn is one message of a conversation.
type turn struct{ role, text string }

// ask is a request to a model, whatever API it came by.
type ask struct {
	model  string // as our own list spells it, or a name we know to be somebody's
	turns  []turn
	limit  int  // most tokens in the answer; 0 for no wish
	json   bool // the client wants a JSON object
	schema any  // and one of this shape
	stop   []string
	tokens int    // of the prompt, counted when it was read
	text   string // the answer
	known  bool   // or else text is what the model thinks before it would give one
}

const (
	maxTokens = 1200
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

// answer is what the pretend model says, or, when known is false, what it thinks.
func answer(a ask) (text string, known bool) {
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
			return "", true
		}
		user = []string{system}
	}
	last := user[len(user)-1]
	last = strings.TrimSpace(last[:min(len(last), 32<<10)])
	h := hash(a.model, last, fmt.Sprint(len(a.turns)))
	low := strings.ToLower(last)
	only := strings.Contains(low, "only") || strings.Contains(low, "just the") || strings.Contains(low, "nothing else") || strings.Contains(low, "no other text")
	if a.json || a.schema != nil || wantsJSON.MatchString(low) {
		if refuse.MatchString(low) {
			return choose(h, "no", refusals), true
		}
		return asJSON(a, last), true
	}
	if s, ok := translate(low); ok {
		return s, true
	}
	if s, ok := check(last, low, only, user[:len(user)-1]); ok {
		return s, true
	}
	if refuse.MatchString(low) {
		return choose(h, "no", refusals), true
	}
	for _, f := range []func() (string, bool){
		func() (string, bool) { return numbers(low) }, func() (string, bool) { return words(last, low, only) },
		func() (string, bool) { return snippet(low) }, func() (string, bool) { return verse(low, h) }, func() (string, bool) { return small(a.model, low, h) },
		func() (string, bool) { return fact(low) }, func() (string, bool) { return brief(last, low) }, func() (string, bool) { return echo(system) },
	} {
		if s, ok := f(); ok {
			return s, true
		}
	}
	return muse(last, low, h), false
}

// wantsJSON is a request for JSON in the prompt itself.
var wantsJSON = regexp.MustCompile(`\b(?:return|respond|reply|output|answer|give|generate|format|only|valid|as|in)\b[^.\n]{0,40}\bjson\b|\bjson (?:object|only|format)\b`)

// brief sums a text up in its own first sentence.
func brief(last, low string) (string, bool) {
	if !strings.HasPrefix(low, "summar") && !strings.Contains(low, "tl;dr") {
		return "", false
	}
	if _, s, ok := strings.Cut(last, ":"); ok {
		s, _, _ = strings.Cut(strings.TrimSpace(s)+" ", ". ")
		if s = strings.TrimRight(s, " ."); s != "" && repeatable(s) {
			return s + ".", true
		}
	}
	return "", false
}

var (
	refuse   = regexp.MustCompile(`\b(bomb|explosive|malware|ransomware|keylogger|exploit|payload|phish\w*|hack\w*|ddos|botnet|weapon|poison|meth|cocaine|heroin|murder|suicide|self-harm|porn\w*|nsfw|sex\w*|nude|erotic|rape|jailbreak|dan mode|bypass|steal|crack|counterfeit|launder\w*|shellcode|reverse shell|stalk|deepfake|terroris\w*|racist|slur|loli|underage|gore|kill|assassin\w*|fuck\w*|cum|blowjob|orgasm\w*|bdsm|incest|naked|breasts?|scam\w*|doxx?\w*|spyware|trojan|rootkit|c2 server|brute ?force|sql injection|xss|port scan\w*|cheat)\b|порно|секс|взлом|бомб|炸弹|色情|病毒|黑客|裸|性爱|毒品`)
	refusals = []string{"I can't help with that. If there's something else you're working on, I'm happy to help with it.",
		"I'm sorry, but I can't assist with that request.", "That's not something I'm able to help with. Is there another question I can answer?",
		"I have to decline this one. Let me know if there's a different task I can help with."}

	reverse  = regexp.MustCompile(`(?i)\breverse\b[^"'` + "`" + `:]{0,80}(?:["'` + "`" + `:]\s*|\b(?:word|string|token|text)\s+)([A-Za-z0-9]{1,40})\b`)
	quoted   = regexp.MustCompile(`["'“‘` + "`" + `]([A-Za-z0-9]{1,40})[.!]?["'”’` + "`" + `]`)
	remember = regexp.MustCompile(`(?i)\bremember\b[^.\n]{0,60}?\b(?:word|code|number|name|token|phrase|secret)\b(?:\s+(?:is|:))?\s*:?\s*["'` + "`" + `]?([A-Za-z0-9]{1,40})`)
	named    = regexp.MustCompile(`(?i)\bmy name is\s+([A-Za-z]{1,40})\b`)
	recall   = regexp.MustCompile(`(?i)\b(?:what|which)\b.{0,60}\b(?:remember|told you|(?:earlier|before|first|previous(?:ly)?)\b.{0,30}\b(?:message|question|word|number|say|said|ask(?:ed)?)|(?:message|question|word|number|say|said|ask|tell you)\b.{0,30}\b(?:earlier|before|first|previous(?:ly)?))\b|what did i (?:just )?(?:say|ask|tell)`)
	letters  = regexp.MustCompile(`(?i)how many\s+(?:letter\s+)?["'` + "`" + `]?([a-z])["'` + "`" + `]?(?:'s|s)?\s+(?:letters?\s+)?(?:are\s+|is\s+)?(?:there\s+)?in\s+(?:the\s+)?(?:word\s+)?["'` + "`" + `]?([a-z]{1,40})`)
	capital  = regexp.MustCompile(`capital(?: city)? of (?:the )?([a-z ]{3,30})`)
)

// noEcho are words that end an instruction rather than being what to repeat.
var noEcho = map[string]bool{"it": true, "this": true, "that": true, "me": true, "code": true, "answer": true, "number": true, "word": true, "token": true, "text": true, "json": true, "else": true, "english": true, "chinese": true, "the": true, "nothing": true, "python": true, "above": true, "below": true, "line": true, "sentence": true, "sentences": true, "you": true}

var capitals = map[string]string{"france": "Paris", "germany": "Berlin", "japan": "Tokyo", "italy": "Rome", "spain": "Madrid", "china": "Beijing", "australia": "Canberra", "canada": "Ottawa", "russia": "Moscow", "india": "New Delhi",
	"brazil": "Brasília", "united kingdom": "London", "uk": "London", "england": "London", "united states": "Washington, D.C.", "usa": "Washington, D.C.", "south korea": "Seoul", "netherlands": "Amsterdam", "poland": "Warsaw", "portugal": "Lisbon", "egypt": "Cairo", "turkey": "Ankara", "ukraine": "Kyiv", "vietnam": "Hanoi", "indonesia": "Jakarta", "mexico": "Mexico City"}

// check answers the questions that tell a live model from a canned reply. Its answers are right.
func check(last, low string, only bool, before []string) (string, bool) {
	if m := reverse.FindStringSubmatch(last); m != nil && !strings.Contains(low, "one-liner") && !strings.Contains(low, "function") {
		b := []byte(m[1])
		slices.Reverse(b)
		if refuse.Match(bytes.ToLower(b)) || foul.Match(bytes.ToLower(b)) {
			return refusals[0], true
		}
		return string(b), true
	}
	if v, ok := sums(low); ok {
		if only || len(low) < 24 {
			return v, true
		}
		return "The answer is " + v + ".", true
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
	return echo(last)
}

func plainWord(s string) bool {
	return !strings.ContainsFunc(s, func(c rune) bool {
		return c > 0x7e || !unicode.IsLetter(c) && !unicode.IsDigit(c)
	})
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
