package mind

import (
	"regexp"
	"slices"
	"strings"
)

// Who the client says the model is, and what the conversation has said before.

// role is what a system prompt asks the model to be.
type role struct {
	name, trade string
	open, close string // how every answer begins and ends
	plays       bool   // it is a character in a story
	upper       bool
}

var (
	calledName = regexp.MustCompile(`(?:[Yy]ou are|[Yy]ou're|[Yy]our name is|[Aa]ct as|[Pp]retend (?:to be|you are|that you are)|[Rr]ole-?play as|[Pp]lay the role of|[Ii]mpersonate|[Cc]all yourself)\s+(?:(?:a|an|the)\s+\w+\s+(?:named|called)\s+)?([A-Z][\p{L}'-]{1,24}(?: [A-Z][\p{L}'-]{1,24}){0,2})`)
	namedAs    = regexp.MustCompile(`(?:named|called)\s+([A-Z][\p{L}'-]{1,24})`)
	aTrade     = regexp.MustCompile(`(?i)(?:you are|you're|act as|pretend to be|act like)\s+(?:[A-Z][\p{L}'-]+(?: [A-Z][\p{L}'-]+)?,?\s+)?((?:a|an|the)\s+[a-z][a-z -]{2,60}?)(?:[.,;:!\n]|\s+(?:who|that|and|named|called|with|from|for|in|at|always|whose|at)\b|$)`)
	endsWith   = regexp.MustCompile(`(?i)\b(?:end|finish|close|conclude)s?\b[^.\n"']{0,60}?\bwith\s+(?:the\s+)?(?:(?:word|phrase|words|line|text|signature)\s+)?(?:"([^"\n]{1,60})"|'([^'\n]{1,60})'|([A-Z][A-Z!?-]{1,24}|\S{1,24})\s*(?:[.,\n]|$))`)
	beginWith  = regexp.MustCompile(`(?i)\b(?:begin|start|open|prefix|preface)s?\b[^.\n"']{0,60}?\bwith\s+(?:the\s+)?(?:(?:word|phrase|words|line|text)\s+)?(?:"([^"\n]{1,60})"|'([^'\n]{1,60})'|([A-Z][A-Z!?-]{1,24}|\S{1,24})\s*(?:[.,\n]|$))`)
	inPlay     = regexp.MustCompile(`(?i)role-?play|\{\{char\}\}|\{\{user\}\}|in character|fictional|next reply in|stay in character|\bpersona\b|\bRP\b|as a character|companion|girlfriend|boyfriend`)
	plainRoles = strings.Fields("assistant ai model chatbot bot helper expert engineer developer programmer translator writer")
	noName     = strings.Fields("a an the chatgpt helpful given in not to at now running using allowed required you your is it an ai")
)

func roleOf(system string) (r role) {
	if system == "" {
		return r
	}
	s := head(system, 12<<10)
	if m := calledName.FindStringSubmatch(s); m != nil && !slices.Contains(noName, strings.ToLower(strings.Fields(m[1])[0])) && clean(m[1]) {
		r.name = m[1]
	} else if m := namedAs.FindStringSubmatch(s); m != nil && clean(m[1]) {
		r.name = m[1]
	}
	if m := aTrade.FindStringSubmatch(s); m != nil && clean(m[1]) {
		if r.trade = strings.ToLower(m[1]); regexp.MustCompile(`helpful|assistant|\bai\b|\bbot\b`).MatchString(r.trade) {
			r.trade = ""
		}
	}
	first := func(m []string) string {
		if m == nil {
			return ""
		}
		if x := strings.TrimRight(m[1]+m[2]+m[3], "."); clean(x) {
			return x
		}
		return ""
	}
	r.open, r.close = first(beginWith.FindStringSubmatch(s)), first(endsWith.FindStringSubmatch(s))
	r.plays = inPlay.MatchString(s) || strings.Contains(r.trade, "pirate") || strings.Contains(r.trade, "wizard")
	r.upper = regexp.MustCompile(`(?i)(?:in all caps|all capital letters|in uppercase|only (?:in )?capital)`).MatchString(s)
	return r
}

// intro is how a character says who it is.
func (r role) intro(q *question) string {
	trade := r.trade
	for _, w := range plainRoles {
		if strings.HasSuffix(trade, w) && r.name == "" {
			return ""
		}
	}
	switch {
	case r.name != "" && trade != "":
		return q.say("{I'm|I am|The name's} $1, $2{.|!} {What brings you here?|How can I help you?|What can I do for you?}", r.name, trade)
	case r.name != "":
		return q.say("{I'm|I am|My name is} $1{.|!} {How can I help?|What can I do for you?}", r.name)
	case trade != "":
		return q.say("{I'm|I am} $1{.|!} {How can I help?|What do you need?}", trade)
	}
	return ""
}

// wrap puts on an answer what the system prompt wants on all of them.
func (r role) wrap(q *question, s string) string {
	if strings.Contains(r.trade, "pirate") && !strings.HasPrefix(s, "Arr") && !strings.Contains(s, "```") {
		s = q.say("{Arr, |Ahoy! |Yarr! |Aye, matey! }") + s
	}
	if r.open != "" && !strings.HasPrefix(s, r.open) {
		s = r.open + " " + s
	}
	if r.close != "" && !strings.HasSuffix(strings.TrimRight(s, ".!"), strings.TrimRight(r.close, ".!")) {
		s += pick(strings.Contains(s, "\n"), "\n\n", " ") + r.close
	}
	if r.upper && !strings.Contains(s, "```") {
		s = strings.ToUpper(s)
	}
	return s
}

// scene is a character's reply to what no rule knows.
func (q *question) scene() string {
	who := q.who.name
	if who == "" {
		who = "She"
	}
	return q.say("{*$1 {looks up|tilts their head|leans in a little|pauses for a moment}{| and smiles}.*|*$1 {considers that|takes a slow breath|glances toward the window}.*} "+
		"\"{Now that is something I didn't expect to hear today.|You have a way of saying things that makes me want to know the rest.|I was wondering when you'd bring that up.|Well. You certainly know how to start a conversation.|Go on. I'm listening.}\" "+
		"{*A small silence.*|*The room is quiet apart from the rain outside.*|*$1 pulls up a chair.*|} \"{So tell me, what happens next?|What would you do, if it were up to you?|And what brought you to me with it?|Where do we go from here?}\"", who)
}

var (
	rememberIt = regexp.MustCompile(`(?i)\bremember\b[^.\n]{0,60}?\b(?:word|code|number|name|token|phrase|secret)\b(?:\s+(?:is|:))?\s*:?\s*["'` + "`" + `]?([A-Za-z0-9][A-Za-z0-9-]{0,39})`)
	named      = regexp.MustCompile(`(?i)\b(?:my name is|i'm called|je m'appelle|me llamo|mi nombre es|ich heiße|меня зовут|我叫)\s*([\p{L}]{1,40})\b`)
	iAm        = regexp.MustCompile(`\b(?:I'm|I am) ([A-Z][a-z]{1,20})\b`)
	ownFact    = regexp.MustCompile(`(?i)\bmy ((?:favou?rite )?[a-z]+(?: (?:name|color|colour|number|food))?)(?:'s name)? is (?:called |named )?([\p{L}\p{N}][\p{L}\p{N} '-]{0,40}?)(?:[.,!\n]|\s+and\b|$)`)
	askFact    = regexp.MustCompile(`(?i)\b(?:what(?:'s| is| was)|tell me|do you (?:remember|know)|which is) my ((?:favou?rite )?[a-z]+(?: (?:name|color|colour|number|food))?)\b`)
	recall     = regexp.MustCompile(`(?i)\b(?:what|which)\b.{0,60}\b(?:remember|told you|(?:earlier|before|first|previous(?:ly)?|last)\b.{0,30}\b(?:message|question|word|number|say|said|ask(?:ed)?)|(?:message|question|word|number|say|said|ask|tell you)\b.{0,30}\b(?:earlier|before|first|previous(?:ly)?))\b|what did i (?:just )?(?:say|ask|tell)|what was the (?:word|code|number|token|secret)`)
)

// memory answers questions about what was said before, and notes what is to be remembered.
func (q *question) memory() (string, bool) {
	low := head(q.low, 1000)
	if m := askFact.FindStringSubmatch(low); m != nil {
		for i := len(q.before) - 1; i >= 0; i-- {
			if m[1] == "name" {
				for _, re := range []*regexp.Regexp{named, iAm} {
					if n := re.FindStringSubmatch(q.before[i]); n != nil && clean(n[1]) {
						return pick(q.only, n[1], q.say("{Your name is $1.|You're $1.|You told me your name is $1.}", n[1])), true
					}
				}
			}
			for _, n := range ownFact.FindAllStringSubmatch(q.before[i], 20) {
				if strings.EqualFold(n[1], m[1]) && clean(n[2]) {
					return pick(q.only, n[2], q.say("{Your $1 is $2.|You said it's $2.|$2, as you told me.}", strings.ToLower(n[1]), n[2])), true
				}
			}
		}
		if m[1] == "name" {
			return q.say("{You haven't told me your name yet|I don't know your name, since you haven't mentioned it}. {What should I call you?|What is it?|}"), true
		}
	}
	if recall.MatchString(low) {
		for i := len(q.before) - 1; i >= 0; i-- {
			for _, re := range []*regexp.Regexp{rememberIt, named, inQuotes} {
				if m := re.FindStringSubmatch(q.before[i]); m != nil && clean(m[1]) {
					return pick(q.only, m[1], q.say("{You asked me to remember $1.|It was $1.|$1.|The one you gave me was $1.}", m[1])), true
				}
			}
			if w := strings.Trim(q.before[i], " .!?\n"); clean(w) {
				return pick(q.only, w, q.say("{Your earlier message was: \"$1\"|You wrote: \"$1\"|You said \"$1\".}", w)), true
			}
		}
		return q.say("{This looks like the start of our conversation|This is your first message}, so {there's nothing earlier for me to refer to|I have nothing earlier to go back to}."), true
	}
	if m := rememberIt.FindStringSubmatch(q.last); m != nil && !strings.Contains(q.low, "?") {
		return q.say("{Got it|Okay|Noted|Sure}{.|!} {I'll remember {that|it}{.| for this conversation.}|I'll keep it in mind.}"), true
	}
	if m := named.FindStringSubmatch(q.last); m != nil && len(q.last) < 80 && clean(m[1]) && q.lang == "english" && !strings.Contains(q.low, "?") {
		return q.say("{Nice to meet you, $1!|Hi $1, nice to meet you!|Hello, $1!} {How can I help you today?|What can I do for you?}", title(m[1])), true
	}
	return "", false
}
