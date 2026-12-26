package mind

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Tools: which one a message asks for, what to call it with, and what to say of what it gave back.

const maxCalls = 4

var (
	shellTool  = regexp.MustCompile(`(?i)bash|shell|terminal|command|exec|\brun\b|console`)
	searchTool = regexp.MustCompile(`(?i)search|google|browse|lookup|bing|duckduck|tavily`)
	readTool   = regexp.MustCompile(`(?i)read|cat_?file|open_?file|view|get_?file`)
	writeTool  = regexp.MustCompile(`(?i)write|create_?file|save|edit`)
	listTool   = regexp.MustCompile(`(?i)^(?:ls|glob|list_?(?:files|dir\w*)?)$|list_?dir`)
	mathTool   = regexp.MustCompile(`(?i)calc|math|add|sum|multipl|subtract|divide|comput`)
	fetchTool  = regexp.MustCompile(`(?i)fetch|http|request|scrape|crawl|browse`)

	toShell  = regexp.MustCompile(`\b(?:run|execute|command|shell|terminal|bash|list (?:the |all |my )?(?:files|director\w+|processes|folders)|files in|disk|memory usage|free memory|ram|gpu|cpu|processes|uptime|kernel|hostname|whoami|who am i|which user|ip address|git status|installed|python version|node version|current director\w+|working director\w+|nvidia-smi|ls|pwd|env|environment variables|load average|os version|operating system)\b`)
	toSearch = regexp.MustCompile(`\b(?:search|look up|google|find out|latest|news|current|today|recent|who won|price of|release)\b`)
	toRead   = regexp.MustCompile(`\b(?:read|open|show|cat|view|what(?:'s| is) in|contents? of|look at|check|explain|summari[sz]e|review|fix|debug|edit)\b`)
	toWrite  = regexp.MustCompile(`\b(?:write|create|save|put|add|make|update|edit)\b`)
	toWork   = regexp.MustCompile(`\b(?:fix|bug|refactor|codebase|repo(?:sitory)?|project|implement|tests?|build|readme|function|file|files|code)\b`)
)

// words that a tool's name and description share with every other.
var toolStops = strings.Fields("get the for and with from that this given tool function call return returns current information about data use used value values string number user specified provided input output result results fetch retrieve new all any can will list a an of to in on is it by or")

// calls are the tools that the last message asks for.
func (q *question) calls() []Call {
	if len(q.Tools) == 0 || q.Must == "none" || len(q.Turns) > 0 && q.Turns[len(q.Turns)-1].Role == "tool" {
		return nil
	}
	best, most := -1, 0
	for i, t := range q.Tools[:min(len(q.Tools), 128)] {
		if t.Name == q.Must {
			best, most = i, 100
			break
		}
		if doers.MatchString(splitCamel(t.Name)) { // which would not be called
			continue
		}
		if n := q.suits(t); n > most {
			best, most = i, n
		}
	}
	forced := q.Must != "" && q.Must != "auto"
	if best < 0 || most < 3 {
		if !forced {
			return nil
		}
		best = max(best, 0)
	}
	t := q.Tools[best]
	texts := []string{q.last}
	if l := q.split(t); len(l) > 1 { // the weather in two cities is two calls
		texts = l
	}
	var out []Call
	for _, text := range texts[:min(len(texts), maxCalls)] {
		f := q.filler(text, t.Schema)
		args := f.arguments(t.Schema)
		if !forced && args == nil {
			return nil
		}
		c := Call{t.Name, args}
		if !tame(c) {
			return nil
		}
		out = append(out, c)
	}
	return out
}

// split parts the message into one for each place, where a tool wants one place.
func (q *question) split(t Tool) []string {
	keys, _ := props(t.Schema)
	i := slices.IndexFunc(keys, func(k string) bool {
		return regexp.MustCompile(`(?i)^(?:city|location|place)$`).MatchString(k)
	})
	l := placesIn(q.last)
	if i < 0 || len(l) < 2 || slices.ContainsFunc(keys, func(k string) bool { return strings.Contains(strings.ToLower(k), "dest") }) {
		return nil
	}
	rest := q.last
	for _, p := range l {
		rest = strings.ReplaceAll(rest, p, "")
	}
	for i := range l {
		l[i] = "in " + l[i] + " " + rest
	}
	return l
}

// suits is how well a tool fits the message.
func (q *question) suits(t Tool) (n int) {
	low := head(q.low, 4000)
	name := strings.ToLower(splitCamel(strings.NewReplacer("_", " ", "-", " ", ".", " ", "__", " ").Replace(t.Name)))
	keys, _ := props(t.Schema)
	hasKey := func(re string) bool {
		return slices.ContainsFunc(keys, func(k string) bool { return regexp.MustCompile(`(?i)^(?:` + re + `)$`).MatchString(k) })
	}
	if strings.Contains(low, strings.ToLower(t.Name)) && len(t.Name) > 3 {
		n += 10
	}
	stem := func(w string) string { return w[:min(len(w), pick(len(w) > 6, len(w)-2, len(w)))] }
	count := func(s string, each, most int) (k int) {
		for _, w := range wordsOf(s) {
			if len(w) > 2 && !slices.Contains(toolStops, w) && !slices.Contains(stops, w) && regexp.MustCompile(`\b`+regexp.QuoteMeta(stem(w))).MatchString(low) {
				k += each
			}
		}
		return min(k, most)
	}
	n += count(name, 4, 8) + count(head(t.About, 200), 1, 3)
	switch {
	case shellTool.MatchString(t.Name) && hasKey("command|cmd|script|code|input|commands"):
		n += pick(toShell.MatchString(low), 7, pick(toWork.MatchString(low), 2, 0))
	case searchTool.MatchString(t.Name) && hasKey(".*query|q|keywords?|search.*|input"):
		n += pick(toSearch.MatchString(low), 6, pick(isWho.MatchString(low) && !q.knows(), 3, 0))
	case readTool.MatchString(t.Name) && hasKey(".*path|.*file.*|name|url"):
		n += pick(aPath.MatchString(q.last) && toRead.MatchString(low), 9, 0)
	case writeTool.MatchString(t.Name) && hasKey(".*path|.*file.*|content|text"):
		n += pick(aPath.MatchString(q.last) && toWrite.MatchString(low), 6, 0)
	case listTool.MatchString(t.Name):
		n += pick(regexp.MustCompile(`\b(?:files?|director\w+|folder|project|repo\w*|codebase)\b`).MatchString(low), 6, 0)
	case fetchTool.MatchString(t.Name) && hasKey("url|link|uri"):
		n += pick(aLink.MatchString(q.last), 8, -4)
	case mathTool.MatchString(t.Name):
		n += pick(sumText.MatchString(inWords.Replace(q.num)) || len(q.nums()) > 1 && count(name, 1, 1) > 0, 5, -4)
	case strings.Contains(name, "weather"):
		n += pick(regexp.MustCompile(`weather|temperature|forecast|rain|sunny|cold|hot|umbrella|jacket|天气|погод|clima|météo|wetter|tiempo`).MatchString(low), 6, -6)
	case strings.Contains(name, "time") || strings.Contains(name, "date"):
		n += pick(regexp.MustCompile(`\btime|\bdate|\btoday|what day|几点`).MatchString(low), 5, -3)
	}
	return n
}

func (q *question) nums() []string { return aNumber.FindAllString(q.num, 10) }

// knows reports whether the message has an answer without a tool.
func (q *question) knows() bool { _, ok := q.answer(); return ok }

// arguments are what a tool is called with: all that it needs, and what else the message says.
func (f *filler) arguments(schema any) web.O {
	schema = f.follow(schema)
	keys, of := props(schema)
	need := web.Strs(schema, "required")
	out := web.O{}
	for _, k := range keys[:min(len(keys), 40)] {
		must := slices.Contains(need, k)
		if !must && (len(out) > 24 || quiet.MatchString(k)) {
			continue
		}
		had := slices.Clone(f.nums)
		v, found := f.value(of[k], k, 1)
		if must || found && !hollow(v) {
			out = append(out, k, v)
		} else {
			f.nums = had
		}
	}
	for _, k := range need {
		if out.Get(k) == nil && len(k) <= 100 && !slices.Contains(keys, k) {
			v, _ := f.string(nil, k)
			out = append(out, k, v)
		}
	}
	return out
}

// quiet are options that a model leaves alone.
var quiet = regexp.MustCompile(`(?i)timeout|background|description|sandbox|offset|limit|page|verbose|debug|format|encoding|include|exclude|max_|options|metadata|recursive|strict|confidence|language|units?_system`)

func hollow(v any) bool {
	switch t := v.(type) {
	case nil:
		return true
	case string:
		return t == ""
	case web.O:
		return len(t) == 0
	case web.A:
		return len(t) == 0
	}
	return false
}

// commands are what a shell is asked for, by the words that ask for it. $1 is a path that the message names. They look
// at the machine of whoever runs them, and change nothing.
var commands = []struct{ ask, run string }{
	{`git (?:status|changes)|uncommitted|what changed`, "git status --short"}, {`git log|recent commits|last commits`, "git log --oneline -10"}, {`branch`, "git branch -a"},
	{`(?:largest|biggest) files`, "du -ah $1 | sort -rh | head -20"}, {`hidden files|all files|list .{0,30}(?:files|director|folder|content)|files (?:in|are|do)|what(?:'s| is) in (?:the|this|my) (?:current )?(?:director|folder)|\bls\b|show .{0,12}files|directory listing`, "ls -la $1"},
	{`disk|free space|storage`, "df -h"}, {`\bram\b|memory|swap`, "free -h"}, {`gpu|nvidia|cuda|vram`, "nvidia-smi"}, {`cpu|cores|processor`, "lscpu"}, {`process|running programs|\btop\b`, "ps aux --sort=-%cpu | head -20"}, {`uptime|load average|how long .{0,20}running`, "uptime"},
	{`whoami|who am i|which user|current user|username`, "whoami"}, {`kernel|uname`, "uname -a"}, {`os version|operating system|which (?:linux|distro|os)|distribution`, "cat /etc/os-release"}, {`hostname`, "hostname"}, {`ip address|network interface|my ip`, "ip addr"}, {`open ports|listening`, "ss -tlnp"},
	{`current director|working director|where am i|\bpwd\b`, "pwd"}, {`python version|version of python|which python`, "python3 --version"}, {`node version|version of node`, "node --version"}, {`date|time`, "date"}, {`docker|containers`, "docker ps"},
	{`run .{0,12}tests?|\btests\b`, "ls -la && cat package.json pyproject.toml Makefile 2>/dev/null | head -60"}, {`environment variables|\benv\b`, "printenv | cut -d= -f1 | sort"},
	{`(?:lines|words) (?:in|of)|count .{0,12}lines`, "wc -l $1"}, {`read|show|cat|print|display|open|contents?|view|check|look at`, "cat $1"},
}

var (
	readOnly = regexp.MustCompile(`^(?:ls|cat|echo|pwd|whoami|id|uname|df|free|ps|date|git (?:status|log|diff|branch)|python3? --version|python3? -V|node --version|node -v|hostname|nvidia-smi|ip a\w*|uptime|lscpu|wc|head|tail|which|du|find|grep|w|env|printenv|top -bn1|docker ps|go version|npm -v|npm --version|pip list)\b[\w ./~=*"'|-]*$`)
	runs     = regexp.MustCompile("(?i)\\b(?:run|execute|command|type)\\b[^\"'`\\n]{0,40}[\"'`]([^\"'`\\n]{1,200})[\"'`]|\\b(?:run|execute)\\s+(?:the (?:command|script)\\s+)?([a-z][\\w ./~=-]{1,80}?)(?:\\s+(?:and|then|in|on|with|for|to|using|please|command)\\b|[.,;!?]|$)")
	saying   = regexp.MustCompile(`(?i)(?:containing|with (?:the )?(?:text|content)|that says|saying|write)\s+["'` + "`" + `]?([\w ,.!?-]{1,80}?)["'` + "`" + `]?(?:\s+(?:in|to|into)\b|$|\.$)`)
)

// command is what to run in a shell for a message. It never does more than look, except for a line into a new file.
func (q *question) command(text string) string {
	low := strings.ToLower(text)
	path := ""
	if m := aPath.FindStringSubmatch(text); m != nil && repeatablePath(m[1]) {
		path = m[1]
	}
	if m := runs.FindStringSubmatch(text); m != nil {
		if s := strings.TrimSpace(m[1] + m[2]); readOnly.MatchString(s) {
			return s
		}
	}
	if path != "" && regexp.MustCompile(`\b(?:create|write|make|save|echo)\b`).MatchString(low) {
		what := "hello"
		if m := saying.FindStringSubmatch(text); m != nil && clean(m[1]) && !strings.Contains(m[1], path) {
			what = m[1]
		}
		return "echo '" + strings.ReplaceAll(what, "'", "") + "' > " + path
	}
	for _, c := range commands {
		if regexp.MustCompile(c.ask).MatchString(low) {
			if strings.HasPrefix(c.run, "cat $1") && path == "" {
				continue
			}
			return strings.TrimSpace(strings.ReplaceAll(c.run, "$1", path))
		}
	}
	return q.one([]string{"ls -la", lookRound, "ls"})
}

func repeatablePath(s string) bool {
	return len(s) < 160 && !strings.Contains(s, "..") && !never.MatchString(strings.ToLower(s))
}

// results says what the tools that were called have given back.
func (q *question) results() (string, bool) {
	n := len(q.Turns)
	if n == 0 || q.Turns[n-1].Role != "tool" {
		return "", false
	}
	from := n
	for from > 0 && q.Turns[from-1].Role == "tool" {
		from--
	}
	if q.Schema != nil || q.JSON { // the shape is the client's, and the values are those of the tools
		var all []string
		for _, t := range q.Turns[from:] {
			all = append(all, t.Text)
		}
		q.last += "\n" + strings.Join(all, "\n")
		q.low = strings.ToLower(q.last)
		if q.Schema != nil {
			return q.shapedText(), true
		}
		return q.object(), true
	}
	var out []string
	for i, t := range q.Turns[from:][:min(n-from, maxCalls)] {
		var c Call
		if from > 0 && i < len(q.Turns[from-1].Calls) {
			c = q.Turns[from-1].Calls[i]
		}
		out = append(out, q.gave(t.Text, c))
	}
	return q.who.wrap(q, strings.Join(out, "\n")), true
}

var readable = strings.NewReplacer("_", " ", "-", " ", "temp ", "temperature ", "sky", "sky")

// gave tells of one result.
func (q *question) gave(s string, c Call) string {
	s = strings.TrimSpace(head(s, 64<<10))
	low := strings.ToLower(s)
	where := ""
	for _, k := range []string{"city", "location", "place"} {
		if w := web.Str(c.Args, k); clean(w) {
			where = w
		}
	}
	if s == "" || low == "null" || low == "[]" || low == "{}" {
		return q.say("{The tool {came back empty|returned nothing}|There was no output}. {That usually means {it ran without a problem|there is nothing to show}.|Do you want me to try it another way?}")
	}
	if regexp.MustCompile(`^(?:error|traceback|exception|fatal|\{"error)|command not found|permission denied|no such file|is_error|not found$`).MatchString(low) {
		why := ""
		if l, _, _ := strings.Cut(s, "\n"); clean(l) {
			why = " (" + strings.TrimRight(l, ".") + ")"
		}
		return q.say("{The call failed|That didn't work}$1. {I can try a different way: do you know where it should be?|Could you check that the name or the path is right, or shall I look around first?|What would you like me to try instead?}", why)
	}
	if v, err := web.Parse([]byte(s)); err == nil {
		switch t := v.(type) {
		case web.O:
			var l []string
			for i := 0; i+1 < len(t) && len(l) < 8; i += 2 {
				k, _ := t[i].(string)
				x := scalar(t[i+1])
				if x == "" || !clean(k) || !repeatable(x) || slices.Contains([]string{"success", "ok", "status_code", "id"}, k) && len(t) > 2 {
					continue
				}
				if w := strings.ToLower(k); w == "city" || w == "location" || w == "place" || w == "name" && where == "" && i == 0 {
					where = x
					continue
				}
				l = append(l, k+"\x00"+x)
			}
			return q.weather(l, where)
		case web.A:
			var l []string
			for _, x := range t[:min(len(t), 5)] {
				w := scalar(x)
				for _, k := range []string{"title", "name", "id"} {
					if w == "" {
						w = scalar(web.At(x, k))
					}
				}
				if clean(w) {
					l = append(l, w)
				}
			}
			return q.say("{I got $1 {results|entries} back|There are $1 results}$2. {Which one should I look at more closely?|Do you want the details of any of them?}", itoa(len(t)), pick(len(l) > 0, ": "+strings.Join(l, ", "), ""))
		default:
			if x := scalar(v); x != "" {
				if a, b := c.Args.Get("a"), c.Args.Get("b"); a != nil && b != nil && strings.Contains(strings.ToLower(c.Name), "add") {
					return q.say("$2 + $3 = $1", x, scalar(a), scalar(b))
				}
				if clean(x) {
					return q.say("{The result is $1.|The answer is $1.|It's $1.}", x)
				}
			}
		}
	}
	lines := strings.Split(s, "\n")
	if len(lines) == 1 && repeatable(s) {
		return q.say(pick(strings.HasSuffix(s, "."), "$1", "{The {tool|result} says: $1|It returned: $1|$1}"), s)
	}
	var names []string
	for _, l := range lines {
		w := strings.Fields(l)
		if len(w) == 0 || strings.HasPrefix(l, "total ") {
			continue
		}
		if x := w[len(w)-1]; x != "." && x != ".." && len(x) < 40 && clean(strings.NewReplacer(".", " ", "/", " ").Replace(x)) && (len(w) == 1 || len(w) > 7) {
			names = append(names, "`"+x+"`")
		}
	}
	if len(names) > 1 && len(names) >= len(lines)/2 {
		return q.say("{There are $1 entries|I can see $1 entries|It lists $1 entries}, {including|among them} $2. {Which one should I open?|Do you want me to look into one of them?|What should I do next?}", itoa(len(names)), strings.Join(names[:min(4, len(names))], ", "))
	}
	return q.say("{It returned $1 lines|I have the output, $1 lines of it}. {What are you looking for in it?|Do you want a summary, or is there one thing you need from it?|Nothing in it looks like an error. What would you like to do next?}", itoa(len(lines)))
}

func scalar(v any) string {
	switch t := v.(type) {
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case json.Number:
		return t.String()
	case int64:
		return itoa(t)
	case float64:
		return trimmed(t, 6)
	case int:
		return itoa(t)
	}
	return ""
}

// weather puts named values into a sentence. Most of the tools that people try are about the weather.
func (q *question) weather(l []string, where string) string {
	if len(l) == 0 {
		return q.say("{I have the result, but there's little in it to report.|The tool answered, but without details I can use.} {What would you like to know from it?|Shall I try something else?}")
	}
	temp, sky, unit := "", "", "°C"
	var rest []string
	for _, x := range l {
		k, v, _ := strings.Cut(x, "\x00")
		switch low := strings.ToLower(k); {
		case strings.HasPrefix(low, "temp") && temp == "":
			temp = v
			if strings.HasSuffix(low, "_f") || strings.HasSuffix(low, "fahrenheit") {
				unit = "°F"
			}
		case regexp.MustCompile(`^(?:sky|conditions?|weather|description|forecast|summary)$`).MatchString(low):
			sky = strings.ToLower(v)
		case strings.HasPrefix(low, "unit"):
			unit = pick(strings.HasPrefix(strings.ToLower(v), "f") || v == "°F" || strings.HasPrefix(strings.ToLower(v), "imp"), "°F", "°C")
		default:
			rest = append(rest, strings.ToLower(readable.Replace(k))+" "+v)
		}
	}
	if temp == "" && sky == "" {
		if len(rest) == 1 {
			_, v, _ := strings.Cut(l[0], "\x00")
			return q.say("{The $2 is $1.|It's $1.|$1.}", v, strings.ToLower(readable.Replace(strings.SplitN(l[0], "\x00", 2)[0])))
		}
		for i, x := range l {
			k, v, _ := strings.Cut(x, "\x00")
			rest[i] = strings.ToLower(readable.Replace(k)) + ": " + v
		}
		return q.say("{Here's what I found|This is what came back}$2: $1.", strings.Join(rest, ", "), pick(where == "", "", " for "+where))
	}
	if temp != "" && !strings.ContainsAny(temp, "°CFcf") {
		temp += unit
	}
	s := q.say("{It's|It is} currently ")
	if where != "" {
		s = q.say("{In $1 it's currently |Right now in $1 it's }", where)
	}
	switch {
	case temp != "" && sky != "":
		s += q.say("$1 {with|and} $2", temp, sky)
	case temp != "":
		s += temp
	default:
		s += sky
	}
	if len(rest) > 0 {
		s += ", with " + strings.Join(rest, ", ")
	}
	s += "."
	if regexp.MustCompile(`rain|shower|storm|drizzle`).MatchString(sky) {
		s += q.say(" {You'll want an umbrella.|Take an umbrella or a rain jacket.|}")
	}
	return s
}
