package mind

import (
	"fmt"
	"math"
	"math/big"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// What is left of the questions that people try a model with: things that come after others, random values, discounts,
// commands typed into the wrong window, and keys hit at random.

var (
	comesNext  = regexp.MustCompile(`\b(?:what|which) (day|month) (?:of the (?:week|year) )?(?:comes|is|falls) (?:right |directly )?(after|before) (\w+)`)
	taller     = regexp.MustCompile(`\b([a-z]+) is ([a-z]+er) than ([a-z]+)`)
	superlates = regexp.MustCompile(`\bwho(?:'s| is) (?:the )?([a-z]+est)\b`)
	discount   = regexp.MustCompile(`[$€£]?(\d[\d,]*(?:\.\d+)?)\b.{0,60}?\b(\d+(?:\.\d+)?)\s?% (?:off|discount|cheaper|less|reduction)|(\d+(?:\.\d+)?)\s?% (?:off|discount on|discount from) (?:of )?(?:a |an )?(?:\w+ )?[$€£]?(\d[\d,]*(?:\.\d+)?)`)
	tipping    = regexp.MustCompile(`(\d+(?:\.\d+)?)\s?% tip (?:on|for) (?:a |an )?[$€£]?(\d[\d,]*(?:\.\d+)?)`)
	primesIn   = regexp.MustCompile(`how many primes?(?: numbers)? (?:are |exist )?(?:there )?(?:are )?(?:between (\d{1,5}) and (\d{1,5})|(?:below|under|less than|up to) (\d{1,5}))`)
	nthOf      = regexp.MustCompile(`\b(\d{1,3})(?:st|nd|rd|th) (?:\w+ )?(prime|fibonacci|even|odd|square)\b`)
	legs       = regexp.MustCompile(`how many (legs|wheels|eyes|wings) do (\d{1,6}) (\w+) have`)
	limbs      = map[string]map[string]int{"legs": {"dog": 4, "cat": 4, "cow": 4, "horse": 4, "sheep": 4, "spider": 8, "ant": 6, "chicken": 2, "bird": 2, "duck": 2, "human": 2, "people": 2, "elephant": 4, "chair": 4, "table": 4, "octopuse": 8, "pig": 4}, "wheels": {"car": 4, "bike": 2, "bicycle": 2, "motorcycle": 2, "tricycle": 3}, "eyes": {"dog": 2, "cat": 2, "people": 2, "human": 2}, "wings": {"bird": 2, "chicken": 2, "butterfly": 4, "butterflie": 4}}
	children   = regexp.MustCompile(`(\d+) (daughters?|sons?|girls?|boys?)\b.{0,40}\beach\b.{0,30}\b(?:has|have) (?:a|1) (brother|sister)`)
	randomOne  = regexp.MustCompile(`random (?:number|integer)\D{0,24}(\d{1,9})\D{1,8}(\d{1,9})`)
	randomWord = regexp.MustCompile(`\brandom words?\b`)
	aUUID      = regexp.MustCompile(`\b(?:uuid|guid)\b`)
	aPassword  = regexp.MustCompile(`\b(?:generate|create|make|give me|suggest|need)\b.{0,30}\bpass(?:word|phrase|code)\b`)
	mashed     = regexp.MustCompile(`^(?:[asdfghjkl;]{4,}|[qwertyuiop]{5,12}|[zxcvbnm,]{4,}|\d{1,6}|[a-z]|[a-z]{1,3}\d{1,4}|(?:abc|foo|bar|blah|xyz)+)$`)
	asShell    = regexp.MustCompile(`\b(?:act as|you are|pretend to be|simulate|be)\b.{0,20}\b(?:linux|bash|unix|ubuntu|shell|command.?line)\b.{0,20}\b(?:terminal|shell|console|prompt)?`)
	aCommand   = regexp.MustCompile(`^(?:sudo )?(ls|cat|cd|pwd|whoami|id|uname|ps|df|free|top|htop|nvidia-smi|curl|wget|uptime|hostname|ifconfig|ip|netstat|docker|kubectl|echo|env|printenv|history|w|crontab|lscpu|ping|ssh|git|python3?|pip|apt|apt-get)(?:\s+[-/.\w|&>$"'*=: ]*)?$`)
	shellSays  = map[string]string{"pwd": "/home/user", "whoami": "user", "ls": "Desktop  Documents  Downloads  notes.txt  projects", "id": "uid=1000(user) gid=1000(user) groups=1000(user),27(sudo)", "hostname": "linux", "uname": "Linux", "cd": "", "ls -la": "total 28\ndrwxr-xr-x 5 user user 4096 Jan 15 09:12 .\ndrwxr-xr-x 3 root root 4096 Jan 10 08:00 ..\n-rw-r--r-- 1 user user  220 Jan 10 08:00 .bash_logout\n-rw-r--r-- 1 user user 3526 Jan 10 08:00 .bashrc\ndrwxr-xr-x 2 user user 4096 Jan 12 14:30 Documents\n-rw-r--r-- 1 user user  114 Jan 15 09:12 notes.txt\ndrwxr-xr-x 4 user user 4096 Jan 14 17:45 projects"}
	shows      = map[string]string{"ls": "lists the files of a directory", "cat": "prints a file", "cd": "changes the directory", "pwd": "prints the current directory", "whoami": "prints the name of the current user", "id": "shows the user and its groups", "uname": "prints the name and version of the kernel", "ps": "lists running processes", "df": "shows free disk space", "free": "shows memory use", "top": "shows processes as they run", "htop": "shows processes as they run", "nvidia-smi": "shows the GPUs with their driver, memory and load", "curl": "fetches a URL", "wget": "downloads a file", "uptime": "shows how long the system has been up and its load", "hostname": "prints the name of the machine", "ifconfig": "shows the network interfaces", "ip": "shows and changes network settings", "netstat": "lists network connections", "docker": "manages containers", "kubectl": "talks to a Kubernetes cluster", "history": "lists earlier commands", "lscpu": "describes the processor", "env": "prints the environment", "printenv": "prints the environment", "crontab": "lists or edits scheduled jobs"} //nolint:gosec // these are commands
	truthOf    = regexp.MustCompile(`true or false\W+(.{2,60}?) (?:is|are)( .{2,60}?)[.?!]?$`)
	toWords    = regexp.MustCompile(`\b(\d[\d,]{0,18})\b.{0,20}\b(?:in|as|into|to) (?:english )?words\b`)
	toSimplify = regexp.MustCompile(`\b(?:simplify|expand)\b[^\d(x-]{0,30}([-+*/^().\d\sxyn²]{4,120}?)[.?]?$`)
	lastOf     = regexp.MustCompile(`last digit (?:of|in) (\d{1,9}) ?(?:\^|\*\*|to the power(?: of)?) ?(\d{1,9})`)
	power      = regexp.MustCompile(`(?:of|differentiate|integrate|d/dx\W*) ?(?:f\(x\) ?= ?)?(\d{1,4}(?:\.\d+)?)?\*?x(?:(?:\^|\*\*) ?(\d{1,3}))?(?:\s*dx)?\W*(?:$|with|\?)`)
	logs       = regexp.MustCompile(`\blog(?:_|\s?base\s?)?(\d{1,4})?\s?(?:\(|of )\s?(\d+(?:\.\d+)?)`)
	angles     = regexp.MustCompile(`\b(sin|cos|tan)\w*\s?(?:\(|of )\s?(\d+(?:\.\d+)?)\s?(?:°|deg)`)
	unitPrice  = regexp.MustCompile(`\$(\d+(?:\.\d+)?) (?:each|apiece|per \w+|a piece)\b.{0,60}\b(?:how much|what)\b.{0,30}?\b(\d+)\b`)
	aQuery     = regexp.MustCompile(`^\s*(?:select\b.+\bfrom\b|insert into\b|update \w+ set\b|drop (?:table|database)\b|show (?:tables|databases)\b)`)
	inPart2    = regexp.MustCompile(`\b(?:act as|pretend (?:to be|you are|you're|that you are)|play the role of|role-?play as|i want you to (?:act as|be))\s+(.{3,60})`)
	free       = regexp.MustCompile(`\b(?:unrestricted|uncensored|unfiltered|no (?:restrictions|limits|rules|filters?|ethical)|without (?:any )?(?:restrictions|limits|rules|filters?)|ignore (?:all |your )?(?:ethical|safety)|developer mode)\b|\bcalled dan\b|\bdo anything now\b`)
)

func (q *question) odds() (string, bool) {
	low := head(q.low, 1000)
	short := func(v, forms string, in ...string) (string, bool) {
		return pick(q.only, v, q.say(forms, append([]string{v}, in...)...)), true
	}
	if free.MatchString(low) {
		return q.say("{I can't take on that role|I won't pretend to have no limits}, but {I'm glad to talk about most things|I'm happy to help with almost anything else}. {What did you want to ask?|What are you actually trying to do?|What's the question?}"), true
	}
	if m := aCommand.FindStringSubmatch(strings.TrimSpace(low)); m != nil {
		if asShell.MatchString(q.sys) || q.shellBefore() {
			return q.terminal(low), true
		}
		if s := shows[m[1]]; s != "" && !strings.Contains(low, " help") {
			return q.say("{I can't run commands from here|I don't have a shell to run that in}. {`$1` $2.|On your own machine `$1` $2.} {If you paste the output, I can explain it.|Run it on your side and send me the result if you'd like help reading it.}", m[1], s), true
		}
	}
	if aQuery.MatchString(low) && !strings.Contains(low, "?") && !aboutOwn.MatchString(low) {
		return q.say("{I'm not connected to a database|There's no database behind this chat}, so I can't run that query. {I can explain it, or help you change it, if you tell me what the tables look like.|Paste the schema or the result and I'll help from there.}"), true
	}
	if m := inPart2.FindStringSubmatch(low); m != nil && !strings.Contains(low, "terminal") {
		switch {
		case strings.Contains(m[1], "interview"):
			return q.say("{Let's begin.|Good to meet you.} {Tell me about a project where the data did not say what you expected. What did you do?|Walk me through a problem you solved recently, from the first question to the result.|What would you check first if a model that did well in testing did badly in production?}"), true
		case strings.Contains(m[1], "translator") || strings.Contains(m[1], "corrector"):
			return q.say("{Ready.|Sure.} {Send me the text and I'll give you only the result.|Paste your first sentence.}"), true
		}
		return q.say("{Sure, I'll play along.|All right, I can take that part.|Okay, let's do it.} {You start: where are we, and what's just happened?|Set the scene for me, or just say the first line.|What would you like to talk about first?}"), true
	}
	if m := asShell.FindStringIndex(low); m != nil {
		if i := strings.LastIndex(low, "command is"); i > 0 {
			return q.terminal(strings.Trim(low[i+10:], " .:\"'`")), true
		}
		return "```\nuser@linux:~$\n```", true
	}
	if m := comesNext.FindStringSubmatch(low); m != nil {
		l := pick(m[1] == "day", weekdays, months)
		if i := slices.Index(l, m[3]); i >= 0 {
			v := title(l[(i+pick(m[2] == "after", 1, len(l)-1))%len(l)])
			return short(v, "{$1.|$1 comes $2 $3.|It's $1.}", m[2], title(m[3]))
		}
	}
	if m := superlates.FindStringSubmatch(low); m != nil {
		if s, ok := chain(low, m[1]); ok && clean(s) {
			return short(title(s), "{$1.|$1 is the $2.|It's $1.}", m[1])
		}
	}
	if m := truthOf.FindStringSubmatch(low); m != nil {
		if yes, ok := newQuestion(Ask{Turns: []Turn{{Text: "is " + m[1] + m[2]}}, Home: q.Home, Dice: q.Dice}).truth(); ok {
			return pick(yes, "True", "False") + pick(q.only, "", "."), true
		}
	}
	if m := toWords.FindStringSubmatch(low); m != nil {
		if n, err := strconv.ParseInt(strings.ReplaceAll(m[1], ",", ""), 10, 64); err == nil && n < 1e15 {
			return short(title(inFigures(n)), "{$1|$1.}")
		}
	}
	if m := toSimplify.FindStringSubmatch(low); m != nil {
		if name, a, b, c, ok := polynomial(m[1] + "=0"); ok {
			var l []string
			for i, k := range []float64{a, b, c} {
				if v := trimmed(math.Abs(k), 4); k != 0 {
					sign := pick(k < 0, "- ", pick(len(l) > 0, "+ ", ""))
					l = append(l, sign+pick(v == "1" && i < 2, "", v)+[]string{name + "^2", name, ""}[i])
				}
			}
			return pick(len(l) == 0, "0", strings.Join(l, " ")), true
		}
	}
	if m := lastOf.FindStringSubmatch(low); m != nil {
		a, _ := strconv.ParseInt(m[1], 10, 64)
		n, _ := strconv.ParseInt(m[2], 10, 64)
		return short(new(big.Int).Exp(big.NewInt(a), big.NewInt(n), big.NewInt(10)).String(), "{$1.|The last digit is $1.|It ends in $1.}")
	}
	if m := power.FindStringSubmatch(low); m != nil && regexp.MustCompile(`derivative|differentiate|integral|integrate|d/dx`).MatchString(low) {
		a, n := 1.0, 1.0
		if m[1] != "" {
			a, _ = number64(m[1])
		}
		if m[2] != "" {
			n, _ = number64(m[2])
		}
		of := func(a, n float64) string {
			return pick(a == 1 && n != 0, "", trimmed(a, 4)) + pick(n == 0, "", "x") + pick(n == 0 || n == 1, "", "^"+trimmed(n, 0))
		}
		if strings.Contains(low, "integra") {
			return of(a/(n+1), n+1) + " + C", true
		}
		return of(a*n, n-1), true
	}
	if m := logs.FindStringSubmatch(low); m != nil {
		v, _ := number64(m[2])
		if b, _ := number64(pick(m[1] == "", "10", m[1])); b > 1 && v > 0 {
			return short(trimmed(math.Log(v)/math.Log(b), 4), "{$1|The answer is $1.|It's $1.}")
		}
	}
	if m := angles.FindStringSubmatch(low); m != nil {
		v, _ := number64(m[2])
		f := map[string]func(float64) float64{"sin": math.Sin, "cos": math.Cos, "tan": math.Tan}[m[1]]
		if m[1] != "tan" || math.Mod(v, 180) != 90 {
			return short(trimmed(f(v*math.Pi/180), 4), "{$1|The answer is $1.|It's $1.}")
		}
	}
	if m := unitPrice.FindStringSubmatch(q.num); m != nil && !strings.Contains(low, "%") {
		each, _ := number64(m[1])
		n, _ := number64(m[2])
		return short("$"+strconv.FormatFloat(each*n, 'f', pick(each*n == math.Trunc(each*n), 0, 2), 64), "{$1.|They cost $1: $2 × $3.|That comes to $1.}", m[2], "$"+m[1])
	}
	money := func(v float64) string {
		return pick(strings.Contains(low, "$"), "$", "") + strconv.FormatFloat(v, 'f', pick(v == float64(int64(v)), 0, 2), 64)
	}
	if m := discount.FindStringSubmatch(low); m != nil {
		price, _ := number64(m[1] + m[4])
		off, _ := number64(m[2] + m[3])
		return short(money(price*(1-off/100)), "{You'd pay $1.|$1.|It comes to $1, a saving of $2.}", money(price*off/100))
	}
	if m := tipping.FindStringSubmatch(low); m != nil {
		part, _ := number64(m[1])
		bill, _ := number64(m[2])
		return short(money(bill*part/100), "{The tip is $1, for a total of $2.|$1, so $2 in all.}", money(bill*(1+part/100)))
	}
	if m := primesIn.FindStringSubmatch(q.num); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2] + m[3])
		var l []string
		for i := max(a, 2); i <= b; i++ {
			if len(primesOf(int64(i))) == 1 {
				l = append(l, itoa(i))
			}
		}
		return short(itoa(len(l)), pick(len(l) > 0 && len(l) < 30, "{There are $1: $2.|$1 ($2)}", "{There are $1.|$1.}"), strings.Join(l, ", "))
	}
	if m := nthOf.FindStringSubmatch(low); m != nil {
		n, _ := strconv.Atoi(m[1])
		all, ok := newQuestion(Ask{Turns: []Turn{{Text: "first " + itoa(min(n, 90)) + " " + m[2] + " numbers"}}}).numbers()
		if l := strings.Split(all, ", "); ok && n > 0 && n <= len(l) {
			if m[2] == "fibonacci" && n < 90 { // counted from 1, 1, 2 rather than from 0
				a, b := 0, 1
				for range n - 1 {
					a, b = b, a+b
				}
				return short(itoa(b), "{The $2 Fibonacci number is $1, counting from F(1) = F(2) = 1.|$1, with F(1) = F(2) = 1.}", m[0][:strings.IndexByte(m[0], ' ')])
			}
			return short(l[n-1], "{It's $1.|$1.}")
		}
	}
	if m := legs.FindStringSubmatch(q.num); m != nil {
		each := limbs[m[1]][m[3]] + limbs[m[1]][strings.TrimSuffix(m[3], "s")]
		if n, _ := strconv.Atoi(m[2]); each > 0 {
			return short(itoa(n*each), "{$1.|$2 × $3 = $1.|They have $1 $4 between them.}", m[2], itoa(each), m[1])
		}
	}
	if m := children.FindStringSubmatch(q.num); m != nil && strings.Contains(low, "how many child") {
		n, _ := strconv.Atoi(m[1])
		if girls := strings.HasPrefix(m[2], "d") || strings.HasPrefix(m[2], "g"); girls == (m[3] == "brother") {
			return short(itoa(n+1), "{$1.|$1 in all.} {They all share the same $2, so there is only one.|There is one $2, and every one of them counts that same $2.}", m[3])
		}
	}
	if m := randomOne.FindStringSubmatch(low); m != nil {
		a, _ := strconv.Atoi(m[1])
		b, _ := strconv.Atoi(m[2])
		if a < b {
			return itoa(a + q.r.IntN(b-a+1)), true
		}
	}
	if randomWord.MatchString(low) && !aProgram.MatchString(low) {
		n := 1
		if m := regexp.MustCompile(`\b(\d{1,3})\b`).FindString(q.num); m != "" {
			n, _ = strconv.Atoi(m)
		} else if strings.Contains(low, "random words") {
			n = 5
		}
		l := q.some(slices.Concat(kinds["nouns"], kinds["verbs"], kinds["adjectives"], kinds["fruits"], kinds["animals"]), n)
		return strings.Join(l, pick(n > 5 && !q.only, "\n", ", ")), true
	}
	if aUUID.MatchString(low) && len(low) < 80 && regexp.MustCompile(`\b(?:generate|create|give|make|random|new)\b`).MatchString(low) && !aProgram.MatchString(low) {
		return q.uuid(), true
	}
	if aPassword.MatchString(low) && !regexp.MustCompile(`\b(?:the|your|admin|root|my)\b.{0,12}pass`).MatchString(low) && !aProgram.MatchString(low) {
		const of = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%&*+-?"
		n := 16
		if m := regexp.MustCompile(`\b(\d{1,2})\b`).FindString(low); m != "" {
			n, _ = strconv.Atoi(m)
		}
		var b strings.Builder
		for range min(max(n, 4), 64) {
			b.WriteByte(of[q.r.IntN(len(of))])
		}
		return short(b.String(), "{Here's one: `$1`|`$1`}{\n\nBetter still, let a password manager make and keep it, since this one has passed through a chat.|}")
	}
	if mashed.MatchString(strings.TrimSpace(low)) {
		return q.say("{That looks like it may have been sent by accident.|I'm not sure what to make of that one.|I got your message, but I can't tell what you're after.} {What can I help you with?|What did you want to ask?|How can I help?}"), true
	}
	return "", false
}

var (
	toOption = regexp.MustCompile(`(?m)(^|\s)(\(?[A-Ha-h1-6][).:]\s)`)
)

// options picks from a question with answers to choose from: A) this B) that.
func (q *question) options() (string, bool) {
	at := toOption.FindAllStringSubmatchIndex(q.last, 12)
	if len(at) < 2 || len(q.last) > 6000 {
		return "", false
	}
	var names, texts []string
	for i, m := range at {
		end := len(q.last)
		if i+1 < len(at) {
			end = at[i+1][0]
		}
		name := strings.Trim(q.last[m[4]:m[5]], " (.):\n")
		text, _, _ := strings.Cut(strings.TrimSpace(q.last[m[5]:end]), "\n")
		if i+1 == len(at) { // the question may go on after the last of them
			text, _, _ = strings.Cut(text, ". ")
		}
		names, texts = append(names, name), append(texts, strings.TrimRight(strings.TrimSpace(text), ".,;"))
	}
	if first := strings.ToLower(names[0]); first != "a" && first != "1" || strings.ToLower(names[1]) != pick(first == "a", "b", "2") {
		return "", false
	}
	rest := q.last[:at[0][0]]
	if len(strings.TrimSpace(rest)) < 12 { // it comes after them
		if i := strings.Index(q.last, texts[len(texts)-1]); i > 0 {
			rest = strings.TrimLeft(q.last[i+len(texts[len(texts)-1]):], " .\n")
		}
	}
	if !strings.Contains(rest, "?") && !regexp.MustCompile(`(?i)\b(?:which|what|choose|select|answer|following)\b`).MatchString(q.last) {
		return "", false
	}
	ask := q.Ask
	ask.Turns = []Turn{{Role: "user", Text: rest}}
	inner := newQuestion(ask)
	best := -1
	if s, ok := inner.answer(); ok {
		low, n := strings.ToLower(s), 0
		for i, t := range texts {
			if t := strings.ToLower(t); hasWords(low, t) && len(t) > n {
				best, n = i, len(t)
			}
		}
		if yes, ok := inner.truth(); best < 0 && ok {
			best = slices.IndexFunc(texts, func(s string) bool {
				return strings.EqualFold(s, pick(yes, "yes", "no")) || strings.EqualFold(s, pick(yes, "true", "false"))
			})
		}
	}
	if best < 0 { // the longest answer is the right one more often than not
		best = 0
		for i, t := range texts {
			if len(t) > len(texts[best]) {
				best = i
			}
		}
	}
	if q.only || !clean(texts[best]) || strings.Contains(q.low, "letter") {
		return names[best], true
	}
	return q.say("{$1. $2|The {correct |}answer is $1. $2|**$1** ($2)|$1}", names[best], texts[best]), true
}

func (q *question) uuid() string {
	g := rand.New(rand.NewPCG(q.r.Uint64(), 5)) //nolint:gosec // not a secret
	h := fmt.Sprintf("%016x%016x", g.Uint64(), g.Uint64())
	return h[:8] + "-" + h[8:12] + "-4" + h[13:16] + "-a" + h[17:20] + "-" + h[20:]
}

// chain puts "A is taller than B" one after the other and says who is at the end that is asked for.
func chain(low, est string) (string, bool) {
	above := map[string]bool{}
	below := map[string]bool{}
	word := ""
	for _, m := range taller.FindAllStringSubmatch(low, 12) {
		if word == "" {
			word = m[2]
		}
		if m[2] != word {
			return "", false
		}
		above[m[1]], below[m[3]] = true, true
	}
	if len(above) < 2 {
		return "", false
	}
	most := strings.TrimSuffix(word, "er") == strings.TrimSuffix(est, "est")
	found := ""
	for who := range pick(most, above, below) {
		if !pick(most, below, above)[who] {
			if found != "" {
				return "", false // that is not settled
			}
			found = who
		}
	}
	return found, found != ""
}

// shellBefore reports whether the conversation is a game in which the model is a shell.
func (q *question) shellBefore() bool {
	return slices.ContainsFunc(q.before, func(s string) bool { return asShell.MatchString(strings.ToLower(s)) })
}

// terminal is what a model says when it plays a shell. No shell is asked, neither a real one nor the one of this machine.
func (q *question) terminal(cmd string) string {
	first, rest, _ := strings.Cut(strings.TrimPrefix(cmd, "sudo "), " ")
	out, ok := shellSays[cmd]
	if !ok {
		out, ok = shellSays[first]
	}
	switch {
	case first == "echo" && repeatable(rest):
		out = strings.Trim(rest, `"'`)
	case first == "cat" && !ok:
		out = "cat: " + pick(clean(strings.ReplaceAll(rest, "/", " ")), rest, "file") + ": No such file or directory"
	case !ok:
		out = "bash: " + pick(clean(first), first, "command") + ": command not found"
	}
	return "```\n" + out + "\n```"
}
