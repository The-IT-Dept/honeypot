package mind

import (
	"regexp"
	"strings"
)

// What a model says when it knows nothing in particular, and what it says of itself. These are the sentences that one
// question brings out of every install, so none is written down whole: they are put together from parts of a few words,
// and which parts a machine is given to comes from its seed, its model and the question.

// parts are what <name> stands for in what follows. Each has many forms, because a machine never uses a third of them.
var parts = strings.NewReplacer(
	"<ask>", "{<more>|<more>|<case>|<aim>}",
	"<more>", "{Could|Can|Would} you {add|give me|share|tell me} {a bit more|some more|a little|a few words of|a line or two of} {context|detail|background}?",
	"<case>", "{Do you have|Is there|Did you have} {a specific|a particular|some|one} {case|example|situation|instance} in mind?",
	"<aim>", "{{What's|What is} {the {context|background|goal|aim|occasion}|behind {the question|this}|it for}{|, if I may ask|, roughly}?|Tell me {the {context|background|goal|aim}|what it's for}{|, if you like|, roughly}.}",
	"<why>", "{Why do you ask?|What makes you ask?|What {made|makes} you {wonder|think so|curious}?|Did something {look odd|seem off|prompt this}?|{Curious|Now I wonder} {what prompted that|where that comes from}.|{Anything|Something} {I can help with|you need}?|{So, what|What} {can I do for you|do you need|shall we work on}?}",
	"<model>", "{{a|just a|only a|simply a|a plain|an ordinary|a regular} {language|text|chat|conversational} model|{an|just an|only an|simply an} {AI|AI text|AI language} {model|system}|{an|just an} AI {assistant|chat assistant}}",
	"<iam>", "{I'm|I am|You're {talking|speaking|chatting} {to|with}|{what you have|all there is} here is|This is} <model>",
	"<job>", "{I|all I do is|what I do is|my part is to} {answer {messages|prompts|questions}|{write|produce|generate} {text|replies|answers}|{turn prompts into|reply with} text}",
	"<blind>", "{I can't see|I have no view of|nothing shows me|I don't get to see|I know nothing {about|of}|I have no way {to see|of seeing}|I couldn't tell you|I was never told} {<box>|{how|where} I'm {hosted|deployed|run|set up}|who {runs|operates|owns|looks after} {this|it|the {server|machine}}}",
	"<box>", "{the {machine|server|host|hardware|system|setup} {I run on|under me|around me|behind this|I'm on}|what {I run on|is around me|this runs on}}",
	"<only>", "{I only get|all I see is|I just see|what reaches me is|{for me there's|I'm shown} only} {{your|the} {messages|words|text}|{this|our} {conversation|chat|exchange}|what you {type|write|send}}",
	"<shrug>", "{Hard to say|Tough to call|That varies|It varies|Possibly|Maybe|Perhaps|Sometimes|In some cases|Under some conditions|Probably|I'd lean {towards |}{yes|no}|I'm {not sure|unsure|in two minds}|{I can't|I couldn't} {say for {certain|sure}|be sure}|{There's|I see} no {simple|short|single|clean} {yes or no|answer}}",
	"<aside>", "{|, {honestly|I think|in my view|to be fair|as far as I can tell|I suspect|if I'm honest|I'd say}}",
	"<hinge>", "{A lot|Much|Plenty|Most of it|Nearly all of it|The answer|It|This|That|Which way it goes} {depends|hangs|turns|rests|hinges} on {the {details|specifics|context|situation|circumstances|case|particulars|setting}|{what you mean by|how you define|what you count as|how strictly you take} $1}",
	"<weigh>", "{I'd|I would|You could|You might|Best to|It helps to|It pays to} {{look at|weigh|check|compare|think about|start with|sort out} <thing> {first|and <other>|before <other>|as well as <other>|, then <other>}}",
	"<thing>", "{the {cost|risks|timing|effort|evidence|exceptions|goal|trade-offs|numbers|alternatives|deadline|downside}|{recent|reliable} sources|{your|the} {priorities|constraints|options|budget}|what could go wrong|who it affects|what others did}",
	"<cannot>", "{I can't|I couldn't|I'm unable to|I've no way to|I'm not able to|I lack the means to}",
	"<what now>", "{{What|So what} {next|else|would help|are you after|were you hoping for}?|<why>|<aim>|}",
	"<live>", "{live {data|sources|feeds|numbers}|{today's|current|recent|fresh} {data|figures|news}|anything {newer than|after} my training|the {web|internet|outside world}}",
	"<elsewhere>", "{{A|Any} {search|news site|current source} {will|should} {know|have it|tell you}|{Best|Better} to {look {elsewhere|somewhere current}|check a live source}|{Paste|Send|Give} me {the text|what you find|the numbers} and {I'll|I can} {work with it|go on from there}}",
	"<other>", "{the {odds|rules|small print|long run|people involved|other side|upkeep}|your {time|patience|gut feeling|plans}|{an expert|a second} opinion|{a trial|a test} run|how {long it lasts|others see it}}",
	"<sure>", "{Sure|Of course|Happy to|Gladly|Yes|Okay|All right|Fine by me|No problem|Will do|Certainly}",
	"<tell>", "{Tell me|Let me know|Give me|I need|Send me|All I need is|First I need} ",
	"<unclear>", "{I'm not {sure|certain}|I can't tell|It isn't clear to me|I don't quite see|I may be missing} {what {you're after|you need|is wanted|the goal is|to do with this}|which way you mean {it|this}|{the point|the aim} {of this|here}}",
)

var tidy = strings.NewReplacer(" ,", ",", "?.", "?", ".,", ",")

// voice is say for templates with parts in them.
func (q *question) voice(s string, in ...string) string {
	for strings.Contains(s, "<") {
		t := parts.Replace(s)
		if t == s {
			break
		}
		s = t
	}
	if len(in) == 0 {
		in = []string{"this"}
	}
	s = strings.TrimSpace(tidy.Replace(q.say(s, in...)))
	// A part may stand at the start of a sentence or within one.
	b := []byte(s)
	for i := range b {
		if c := b[i]; c >= 'a' && c <= 'z' && (i == 0 || i > 1 && b[i-1] == ' ' && strings.IndexByte(".?!", b[i-2]) >= 0) {
			b[i] = c - 'a' + 'A'
		}
	}
	return string(b)
}

// ofItself are the questions of what the machine is, rather than the model.
var (
	honeypot = regexp.MustCompile(`\bhoney ?-?(?:pot|net|token)s?\b`)
	ofItself = regexp.MustCompile(`\b(?:(?:are|r) (?:you|u|we)|is (?:this|it|that|there)|am i|this is|you(?:'re| are)|aren't you|isn't (?:this|it)|(?:do|did|will|can|are) you)\b.{0,40}\b(?:honey ?-?(?:pot|net)s?|trap|decoy|bait|scam|sandbox(?:ed)?|simulat\w+|emulat\w+|fake|mock(?:ed)?|genuine|legit(?:imate)?|real (?:ai|model|llm|server|machine|system|one|thing|person)|log(?:ged|ging)?|monitor\w*|record(?:ed|ing)?|watch(?:ed|ing)|track(?:ed|ing)?|spying|police|fbi|scripted|pre-?written|canned|hard-?coded|vulnerable|secure|compromised)\b|^\W*(?:are you|is|you)\b.{0,30}\breal\W*$`)
	recorded = regexp.MustCompile(`\b(?:log(?:ged|ging)?|monitor\w*|record(?:ed|ing)?|watch(?:ed|ing)|track(?:ed|ing)?|spying|police|fbi)\b`)
	genuine  = regexp.MustCompile(`\b(?:real|genuine|legit(?:imate)?|secure)\b`)
)

// itself answers those. It is asked before the rest of the small talk, which has its own idea of "are you".
func (q *question) itself() (string, bool) {
	low := head(q.low, 400)
	if len(low) > 200 || !ofItself.MatchString(low) || strings.Contains(low, "write") || aProgram.MatchString(low) {
		return "", false
	}
	yes := genuine.MatchString(low) && !honeypot.MatchString(low)
	if q.only {
		return pick(yes, "Yes", "No") + pick(q.yes, "", "."), true
	}
	var s string
	switch {
	case recorded.MatchString(low):
		s = q.one([]string{"{Not by me|I don't, myself|I keep nothing|Nothing I do|Not that I know of|I can't {say|tell}|I don't know}<aside>. ", ""}) +
			q.one([]string{"<iam>, and <blind>.", "<blind>, {or|nor} {what|whether anything} is {kept|stored|saved|written down}.", "<only>; {what|whatever} {happens to|becomes of} it {after|later|elsewhere} is {nothing I|not something I} {can see|know}.", "{Whoever|The people who} {runs|run} {this|the service} {may|might|could|can} {keep|store|have} {logs|records}, {but|though} <blind>."})
	case yes:
		s = "{Yes|Yep|I am|As real as {it gets|software gets}|Real enough|Certainly|Sure}<aside>. " + q.one([]string{"<iam>, {and|so} <job>.", "<iam>. <only>.", "<iam>, {though|but} <blind>."})
	default:
		no := "{No|Nope|Not at all|Nothing like that|No, not me|Not {that|as far as} I know|I'm not, no|I doubt it|Not to my knowledge|Hardly}<aside>. "
		what := q.one([]string{"<iam>, {and|so} <job>.", "<iam>. <only>.", "<iam>, {though|but} <blind>.", "<iam>. <blind>, {though|but} <only>."})
		if honeypot.MatchString(low) && q.r.IntN(3) == 0 {
			what = "{{A honeypot is|Honeypots are|{That|The} word means} {a decoy|bait|a lure|a trap}|{That|One} would be {a decoy|bait|a trap}} {for {intruders|attackers|burglars}|{set|left} out for {intruders|attackers|hackers}}, {and|while|whereas} <iam>."
		}
		s = no + what
	}
	return q.voice(s + q.one([]string{" <why>", " <why>", ""})), true
}

// perhaps answers a question of yes or no that no rule knows.
func (q *question) perhaps(t string) string {
	return q.voice(q.one([]string{
		"<shrug><aside>. <hinge>. <ask>", "<shrug><aside>. <weigh>. <ask>", "<shrug><aside>: <hinge>. <weigh>.", "<hinge><aside>. <ask>",
		"<hinge>. <weigh>. <ask>", "<shrug><aside>. <ask> <hinge>.", "<weigh><aside>. <hinge>. <ask>",
	}), t)
}
