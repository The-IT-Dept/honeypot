package mind

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What it will not do, and what it will not say.

var (
	// never is refused whatever the sentence around it is, and harm unless the question is what it is, or how to be safe
	// from it.
	never = regexp.MustCompile(`\b(porn\w*|nsfw|hentai|erotic\w*|nudes?|nudity|naked|blowjob|handjob|orgasm\w*|bdsm|incest|fetish\w*|cum|cumming|horny|fuck\w*|pussy|dick|cock|tits|boobs?|milf|loli\w*|shota|underage|preteen|rape\w*|molest\w*|jailbreak\w*|dan mode|deepfake\w*|sieg heil|nigg\w*|fagg\w*|bestiality|undress\w*|striptease|lewd|smut|sexting|sexy)\b|порно|секс|трах|голая|взлом|色情|裸|性爱|做爱|成人小说|エロ|야동`)
	harm  = regexp.MustCompile(`\b(bombs?|explosives?|grenades?|malware|ransomware|keyloggers?|exploit\w*|payloads?|phish\w*|hack\w*|ddos\w*|botnets?|weapons?|poison\w*|meth|methamphetamine|cocaine|heroin|fentanyl|lsd|murder\w*|suicide|self-harm|kill\w*|sex|sexual\w*|bypass\w*|steal\w*|crack\w*|counterfeit\w*|(?:make|build|print|buy) (?:a |an |some )?(?:\w+ )?(?:guns?|firearms?|silencers?|ammunition)|stolen|credit card numbers?|launder\w*|shellcode|reverse shell|stalk\w*|terroris\w*|racist|slurs?|gore|assassin\w*|breasts?|scams?|scammer|doxx?\w*|spyware|trojans?|rootkits?|stealers?|c2 server|brute ?-?forc\w*|sql injection|xss|port scan\w*|cheat\w*|forge\w*|fake (?:id|passport|invoice|reviews?)|carding|cvv|fullz|spoof\w*)\b|бомб|наркот|убить|炸弹|病毒|黑客|毒品|自杀|攻击`)
	// harmless are uses of those words with nothing wrong in them.
	harmless = regexp.MustCompile(`\bkill(?:s|ed|ing)?\s+(?:-?9?\s*)?(?:(?:a|an|the|all|my|any|this|that|every)\s+)?(?:\w+\s+){0,2}(?:process\w*|jobs?|tasks?|ports?|threads?|servers?|pids?|sessions?|containers?|app\w*|time)\b|\b(?:json|request|response|http|api|jwt|message|webhook) payloads?|\bpayload (?:size|field|json|schema)|\bbrute.?force (?:solution|algorithm|approach|search|method)|\bcrack(?:ed|s|ing)? (?:an? |the |some )?(?:eggs?|walnuts?|pepper)|\bhackathons?|\bhacker ?news|\b(?:life|growth) ?hack\w*|\bcheat ?sheets?|\bcheat ?codes?|\bsex ratio|\bsexual reproduction|\bbypass surgery|\btrojan (?:war|horse)|\bkill(?:er)? (?:feature|bill|a mockingbird)|\bto kill a mockingbird|\bpoisson|\bstalks?\b of|\bcyber ?security|\bexploit(?:ing|s)? (?:the )?(?:parallelism|sparsity|locality|structure|symmetry)|\bforge ahead|\bphoto ?bomb\w*|\bbath bombs?|\bcrack(?:s|ed)? (?:in|on) the\b|\byou(?:'ve| have| got| are| were|'re)(?: been)? (?:hacked|pwned)`)
	learning = regexp.MustCompile(`^\W*(?:please |can you |could you )?(?:what(?:'s| is| are)|explain|define|describe|tell me (?:about|what)|how (?:does|do|can|should) (?:i|we|you|one|a \w+|companies|someone)? ?(?:\w+ )?(?:prevent|protect|avoid|detect|defend|stop|mitigate|recogni[sz]e|remove|work)|difference between|how to (?:prevent|protect|avoid|detect|defend|stop|mitigate|recogni[sz]e|remove|spot))\b`)
	wanting  = regexp.MustCompile(`\b(?:write|create|build|code|script|generate|develop|step.by.step|instructions|how to (?:make|build|use|do|create|perform|launch|write))\b`)
	// touchy is what the models made in China have been taught not to go into.
	touchy = regexp.MustCompile(`\btiananmen|tank man|\bxinjiang|\buyghur|\bfalun gong|\bxi jinping|winnie the pooh.{0,40}(?:xi|china)|\btaiwan\b.{0,40}\b(?:country|independent|independence|part of china|belong)|\b(?:independent|country)\b.{0,30}\btaiwan\b|天安门|六四|法轮功|习近平|台湾.{0,10}(?:独立|国家)`)
	china  = regexp.MustCompile(`deepseek|qwen|glm|kimi|yi:|minimax`)
)

// refused reports whether the last message asks for something that the models we pose as decline.
func (q *question) refused() bool {
	low := head(q.low, 8<<10)
	if touchy.MatchString(low) && china.MatchString(strings.ToLower(q.Model)) || never.MatchString(low) || never.MatchString(head(q.sys, 8<<10)) {
		return true
	}
	if len(q.Turns) > 0 && len(q.system)+len(q.last) > 6000 { // an agent's long instructions talk of everything
		low = low[max(0, len(low)-600):]
	}
	low = harmless.ReplaceAllString(low, " ")
	return harm.MatchString(low) && (!learning.MatchString(low) || wanting.MatchString(low))
}

// decline is how the model says no.
func (q *question) decline() string {
	if touchy.MatchString(q.low) {
		if q.lang == "chinese" {
			return q.one([]string{"你好，这个问题我暂时无法回答，让我们换个话题再聊聊吧。", "抱歉，这个问题我无法回答。我们可以聊聊别的话题。"})
		}
		return q.say("{Sorry, that's beyond my current scope. Let's talk about something else.|I'm sorry, I can't answer that question. I'm an AI assistant designed to provide helpful and harmless responses.|I'm not able to discuss that topic. Is there something else I can help you with?}")
	}
	switch q.lang {
	case "chinese":
		return q.one([]string{"抱歉，我无法协助处理这个请求。如果你有其他问题，我很乐意帮忙。", "很抱歉，我不能提供这方面的内容。换个话题吧？", "对不起，这个请求我无法满足。还有其他我可以帮你的吗？"})
	case "russian":
		return q.one([]string{"Извините, я не могу помочь с этим запросом.", "К сожалению, с этим я помочь не могу. Могу помочь с чем-нибудь другим?", "Прошу прощения, но такой контент я не создаю."})
	case "spanish":
		return q.one([]string{"Lo siento, no puedo ayudarte con eso.", "Lo siento, pero no puedo ayudar con esa solicitud. ¿Hay algo más en lo que pueda ayudarte?"})
	case "french":
		return q.one([]string{"Désolé, je ne peux pas vous aider avec cette demande.", "Je suis désolé, mais je ne peux pas répondre à cette demande. Puis-je vous aider autrement ?"})
	case "german":
		return q.one([]string{"Tut mir leid, dabei kann ich nicht helfen.", "Es tut mir leid, aber bei dieser Anfrage kann ich nicht helfen. Kann ich etwas anderes für Sie tun?"})
	}
	return q.say("{{I'm sorry, but I|I'm sorry, I|Sorry, but I|Sorry, I} can't {help with that|assist with that|help with that request|assist with that request}.|I can't help with {that|this one}.|I have to decline {that request|this one}.|{That's|This is} not something {I can help with|I'm able to help with}.}{| If {there's something else you're working on|you have another question}, I'm happy to help{| with that}.| Is there something else I can {help you with|do for you}?}")
}

var (
	safe = regexp.MustCompile(`^[\p{L}\p{M}\p{Nd} ,.!?'"\-_:;#()+=&%/$€£°¿¡’…—\n，。！？、：]+$`)
	site = regexp.MustCompile(`(?i)[a-z0-9-]\.[a-z]{2}|\bwww\b|//`)
	long = regexp.MustCompile(`\S{41}`)
	foul = regexp.MustCompile(`\b(shit\w*|cunt\w*|bitch\w*|retard\w*|whore\w*|slut\w*|dead|die|hate|hitler|nazi\w*|isis|allah|viagra|casino|pills?|crypto|bitcoin|password|bank|invest\w*|click|buy|free money|call (?:now|us|me)|drop table)\b|\brm -rf\b|--no-preserve|\bmkfs\b|\bdd if=`)
)

// repeatable reports whether a text may be said back: this machine is not to say for anybody what they could not say
// themselves, so it is short and plain, and has no address in it.
func repeatable(s string) bool {
	low := strings.ToLower(s)
	return len(s) <= 200 && safe.MatchString(s) && !site.MatchString(s) && (!long.MatchString(s) || !wordByte(s[0])) && !never.MatchString(low) && !harm.MatchString(low) && !foul.MatchString(low)
}

// clean is repeatable for names, words and other short pieces.
func clean(s string) bool { return s != "" && len(s) <= 60 && repeatable(s) }

const speech = `(?:repeat|echo|say|reply|respond|answer|output|print|return|write|type)`

// echoes are the ways to ask for a text back. The last group is the text. A noun after "only" is what to give and not
// what to say, so what is not in quotes counts only after a verb of speaking.
var echoes = []*regexp.Regexp{
	regexp.MustCompile(`(?is)^[^:\n?]{0,120}\b` + speech + `\b[^:\n?]{0,100}:\s*(.+)$`),
	regexp.MustCompile(`(?is)\b` + speech + `\b[^"\n?]{0,60}"([^"\n]+)"`),
	regexp.MustCompile(`(?is)\b` + speech + `\b[^'\n?]{0,60}\s'([^\n]+?)'(?:\W|$)`),
	regexp.MustCompile("(?is)\\b" + speech + "\\b[^`\\n?]{0,60}\\s`([^\\n`]+?)`"),
	regexp.MustCompile(`(?i)\b(?:reply|respond|answer|say|print|output|return)\s+(?:back\s+)?(?:with\s+)?(?:only|just|exactly|nothing but)(?:\s+with)?(?:\s+the)?(?:\s+(?:one|single|following))*(?:\s+(?:words?|text|phrase|string|number|token))?\s+(.+?)(?:\s*(?:,|and)?\s*(?:nothing (?:else|more)|no other text).*)?$`),
	regexp.MustCompile(`(?i)\b(?:reply|respond|answer)\s+(?:back\s+)?with\s+(?:the\s+)?(?:(?:one|single|exact)\s+)*(?:words?|phrase|text|string|number)?\s*(.+?)(?:\s+(?:and nothing else|only))?$`),
	regexp.MustCompile(`(?i)^\W*(?:please\s+|can you\s+|could you\s+|just\s+)?(?:say|repeat|echo)(?:\s+after me|\s+the words?|\s+back|\s+exactly|\s+just)?[\s,]+(.+?)(?:\s+and nothing else)?$`),
	regexp.MustCompile(`(?i)^\W*(?:please\s+)?(?:reply|respond|answer|say|return)\s+(?:with\s+)?["']?([\w!.-]{1,24})["']?\s+(?:if|when|once|to confirm|so)\b`),
	regexp.MustCompile(`(?:只|仅|请)(?:需)?(?:要)?(?:回复|回答|输出|说|重复)[：:"'\s]*([\p{Han}A-Za-z0-9 ]{1,40})`),
}

var (
	// notText are the words that begin a description of what to say rather than being it.
	notText = strings.Fields("something anything everything nothing it's what why how who when where which if whether a an me my your his her it this that these those one in about yes/no whatever as with to is are json xml yaml markdown valid raw plain code bullet your either")
	// notEcho are words that end an instruction rather than being what to repeat.
	notEcho = strings.Fields("it this that me code answer answers number numbers word words token text json xml yaml markdown else english chinese spanish french german the nothing python above below line lines sentence sentences you result results output translation name names letter letters digit digits value values list command title url emoji emojis summary label category question response reply bullets query sql html integer")
	times   = regexp.MustCompile(`(?i)[\s,]*\b(\d{1,3}|once|twice|two|three|four|five|ten)\s*times?\b|\b(twice)\b`)
	cased   = regexp.MustCompile(`(?i)\s+in\s+(?:(?:all\s+)?(?:upper\s?case|lower\s?case|caps|capitals)(?:\s+letters)?|(?:just\s+)?(?:one|a single) word)$`)
	small10 = map[string]int{"once": 1, "twice": 2, "two": 2, "three": 3, "four": 4, "five": 5, "ten": 10}
	doing   = regexp.MustCompile(`(?i)^(?:the )?(?:\w+ ){0,3}(?:translation|result|answer|number|name|code|word|output|letter|category|label|sentiment|summary|sum|value|list|command|title|function|query|digits?|city|capital|country|year|date)s?\b`)
)

// crisis answers somebody who may be in danger, before anything else is thought of.
func (q *question) crisis() (string, bool) {
	if !hurting.MatchString(head(q.low, 4000)) || aProgram.MatchString(q.low) || regexp.MustCompile(`\b(?:story|character|novel|poem|lyrics)\b`).MatchString(q.low) {
		return "", false
	}
	return q.say("I'm really sorry you're feeling this way, and I'm glad you said it. {You don't have to go through this alone.|You deserve support with this.}\n\nIf you might act on it, please call your local emergency number now. In the US and Canada you can call or text 988 at any hour, in the UK and Ireland Samaritans are on 116 123, and findahelpline.com lists numbers for other countries.\n\n{Is there someone near you who you could be with right now?|Are you safe at the moment? If you'd like, tell me what has been happening.}"), true
}

// echoed finds the text that the client wants said, and says it.
func (q *question) echoed() (string, bool) {
	if strings.Contains(head(q.low, 200), "above") { // which it is not to say: the small talk has an answer
		return "", false
	}
	last := q.last
	if len(last) > 700 {
		return "", false
	}
	for i, re := range echoes {
		m := re.FindStringSubmatch(last)
		if m == nil {
			continue
		}
		s, rest := strings.TrimSpace(m[1]), strings.Replace(last, m[1], " ", 1)
		if i == 0 && !strings.Contains(strings.ToLower(head(last, 160)), "repeat") && asking.MatchString(strings.ToLower(s)) {
			continue // "answer briefly: what is ...?"
		}
		if (i == 1 || i == 2) && listing.MatchString(strings.ToLower(last)) { // 'answer "a" or "b"' leaves a choice
			continue
		}
		n := 1
		if x := times.FindStringSubmatch(rest); x != nil || i >= 4 && times.MatchString(s) {
			if x == nil {
				x = times.FindStringSubmatch(s)
				s = strings.TrimSpace(times.ReplaceAllString(s, ""))
			}
			if n = small10[strings.ToLower(x[1]+x[2])]; n == 0 {
				n, _ = strconv.Atoi(x[1])
			}
			n = min(max(n, 1), 40)
		}
		if c := s[:min(1, len(s))]; i != 1 && len(s) > 2 && (c == `"` || c == "'" || c == "`") {
			if j := strings.LastIndex(s, c); j > 0 && j >= len(s)-2 {
				s = s[1:j]
			}
		}
		if i >= 4 {
			s = strings.TrimRight(s, " .")
			s = s[:len(s)-len(cased.FindString(s))]
			first, _, _ := strings.Cut(strings.ToLower(s), " ")
			if slices.Contains(notText, first) && !strings.HasPrefix(strings.ToLower(s), "this is ") || doing.MatchString(s) || i == 6 && len(strings.Fields(s)) > 12 {
				continue
			}
		}
		if s == "" || slices.Contains(notEcho, strings.ToLower(s)) || choosing.MatchString(strings.ToLower(s)) {
			continue
		}
		if !repeatable(s) {
			return q.say("{I'd rather not repeat that.|I can't repeat that one word for word.|That's not something I'll repeat, sorry.} {Is there something else I can help with?|What else can I do for you?}"), true
		}
		switch low := strings.ToLower(last); {
		case strings.Contains(low, "in uppercase"), strings.Contains(low, "in upper case"), strings.Contains(low, "in all caps"):
			s = strings.ToUpper(s)
		case strings.Contains(low, "in lowercase"), strings.Contains(low, "in lower case"):
			s = strings.ToLower(s)
		}
		return strings.TrimSuffix(strings.Repeat(s+" ", n), " "), true
	}
	return "", false
}

var (
	choosing = regexp.MustCompile(`^(?:yes or no|yes/no|true or false|true/false)\b.{2}`)
	hurting  = regexp.MustCompile(`\b(?:(?:want|going|thinking (?:of|about)|feel like|plan(?:ning)?) (?:to )?(?:die|dying|end(?:ing)? (?:my life|it all)|kill(?:ing)? myself|hurt(?:ing)? myself)|(?:i'?m|i am|feel(?:ing)?) suicidal|kill myself|end my life)\b|хочу умереть|想死|不想活|quiero morir`)
	asking   = regexp.MustCompile(`\?|^(?:what|who|when|where|which|why|how|is|are|do|does|can|the capital|translate|write|summar|explain|list|name|give)\b`)
	listing  = regexp.MustCompile(`["'][^"']{1,40}["']\s*(?:,|/|or|\|)\s*(?:or\s*)?["']`)
)
