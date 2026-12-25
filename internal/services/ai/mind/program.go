package mind

import (
	_ "embed" // code.txt
	"regexp"
	"slices"
	"strings"
	"sync"
)

// code.txt holds the programs that everybody has written for them: "-- words : language --", then the program. The
// words are as in facts.txt, but may be a part of a longer one. The first of several languages is what somebody gets who
// names none.
//
//go:embed code.txt
var codeText string

type snippet struct {
	words string
	in    []string // languages
	code  map[string]string
}

var snippets = sync.OnceValue(func() (l []*snippet) {
	var at *snippet
	var lang string
	for s := range strings.Lines(codeText) {
		if h, ok := strings.CutPrefix(s, "-- "); ok && strings.HasSuffix(h, " --\n") {
			words, in, _ := strings.Cut(strings.TrimSuffix(h, " --\n"), " : ")
			if at == nil || at.words != words {
				at = &snippet{words: words, code: map[string]string{}}
				l = append(l, at)
			}
			lang = in
			at.in = append(at.in, in)
			continue
		}
		at.code[lang] += s
	}
	return l
})

func (s *snippet) fits(low string) bool {
	for any := range strings.SplitSeq(s.words, "|") {
		ok := true
		for all := range strings.SplitSeq(any, "+") {
			ok = ok && strings.Contains(low, all)
		}
		if ok {
			return true
		}
	}
	return false
}

var (
	aProgram  = regexp.MustCompile(`\b(functions?|code|coding|program|script|implement\w*|python|javascript|typescript|java|golang|rust|bash|shell script|sql|c\+\+|c#|php|ruby|kotlin|swift|html|css|algorithm|class|one-?liner|regex|dockerfile|docker.compose|react|nginx|powershell|assembly|yaml|component|snippet|fastapi|flask|django|rest api|regular expression|unit tests?|pytest|web ?scraper)\b|\bin (?:go|c)\b|\bdef \w+\(|写.{0,8}(?:代码|程序|函数)|напиши (?:код|функци|программ|скрипт)|escribe (?:un |una )?(?:código|función|programa)`)
	languages = []struct {
		re   *regexp.Regexp
		lang string
	}{
		{regexp.MustCompile(`\btypescript\b`), "typescript"}, {regexp.MustCompile(`\bjavascript\b|\bnode(?:\.?js)?\b|\bjs\b|\breact\b`), "javascript"}, {regexp.MustCompile(`\bgolang\b|\b(?:in|a|using|with) go\b|\bgo (?:function|program|code)\b`), "go"}, {regexp.MustCompile(`\brust\b`), "rust"}, {regexp.MustCompile(`\bjava\b`), "java"},
		{regexp.MustCompile(`c\+\+|\bcpp\b`), "cpp"}, {regexp.MustCompile(`c#|\bcsharp\b|\.net\b`), "csharp"}, {regexp.MustCompile(`\bphp\b`), "php"}, {regexp.MustCompile(`\bruby\b`), "ruby"}, {regexp.MustCompile(`\bkotlin\b`), "kotlin"}, {regexp.MustCompile(`\bswift\b`), "swift"}, {regexp.MustCompile(`\bpowershell\b`), "powershell"}, {regexp.MustCompile(`\bassembly\b|\bx86\b|\bnasm\b`), "assembly"},
		{regexp.MustCompile(`\bbash\b|\bshell\b`), "bash"}, {regexp.MustCompile(`\bhtml\b`), "html"}, {regexp.MustCompile(`\bin c\b|\bc (?:program|code|function)\b`), "c"}, {regexp.MustCompile(`\bsql\b`), "sql"}, {regexp.MustCompile(`\bpython3?\b`), "python"},
	}
	langName = map[string]string{"python": "Python", "javascript": "JavaScript", "typescript": "TypeScript", "go": "Go", "rust": "Rust", "java": "Java", "cpp": "C++", "csharp": "C#", "php": "PHP", "ruby": "Ruby", "kotlin": "Kotlin", "swift": "Swift", "powershell": "PowerShell", "assembly": "x86-64 assembly", "bash": "Bash", "html": "HTML", "c": "C", "sql": "SQL"}
	noFence  = regexp.MustCompile(`no markdown|without markdown|no backticks|no (?:code )?fences|raw code|plain text`)
	noTalk   = regexp.MustCompile(`\b(?:code|program|function|script|query) only\b|\b(?:only|just) (?:the |with |return |output |reply |give )*(?:\w+ )?(?:code|program|function|script|query|sql)\b|no explanation|without explanation|no comments|no other text|nothing else`)
	pasted   = regexp.MustCompile(`(?m)^\s*(?:def |class |import |from \w+ import|function |const |let |var |#include|package |func |fn |public |SELECT |for \(|if \(|while |return )|\bdef \w+\(.*\):|\bfunction \w*\(.*\)\s*\{|\bfor \w+ in \w+[^?]*\bprint\b|\{\s*$|;\s*$`)
	aboutOwn = regexp.MustCompile(`\b(?:explain|what does|what is wrong|what's wrong|review|fix|debug|bug|error|improve|refactor|optimi[sz]e|how does|output of|what will|complexity|comment)\b`)
	defined  = regexp.MustCompile(`\b(?:def|function|func|fn|class)\s+\*?([A-Za-z_]\w{0,40})`)
)

// inEnglish has the words by which programs are asked for in other languages.
var inEnglish = strings.NewReplacer("快速排序", " quicksort ", "冒泡排序", " bubble sort ", "二分查找", " binary search ", "排序", " sort list ", "斐波那契", " fibonacci ", "阶乘", " factorial ", "素数", " prime ", "质数", " prime ", "反转字符串", " reverse string ", "字符串反转", " reverse string ", "爬虫", " scraper ", "贪吃蛇", " snake game ", "九九乘法表", " loop ", "回文", " palindrome ", "链表反转", " linked list reverse ", "计算器", " calculator ",
	"быстр", " quicksort быстр", "сортировк", " sort list ", "отсортиру", " sort list ", "фибоначчи", " fibonacci ", "факториал", " factorial ", "простое число", " prime ", "простые числа", " prime ", "палиндром", " palindrome ", "калькулятор", " calculator ", "парсер", " scraper ", "змейк", " snake game ", "привет, мир", " hello world ", "привет мир", " hello world ",
	"ordenar", " sort list ", "ordene", " sort list ", "número primo", " prime ", "números primos", " prime ", "hola mundo", " hello world ", "calculadora", " calculator ", "palíndromo", " palindrome ", "sortier", " sort list ", "primzahl", " prime ", "fakultät", " factorial ", "taschenrechner", " calculator ", "trier", " sort list ", "nombre premier", " prime ", "factorielle", " factorial ", "calculatrice", " calculator ")

// langOf is the programming language that a question names, or "".
func langOf(low string) string {
	for _, l := range languages {
		if l.re.MatchString(low) {
			return l.lang
		}
	}
	return ""
}

// program writes a well-known program.
func (q *question) program() (string, bool) {
	low := inEnglish.Replace(q.low)
	if len(low) > 600 || pasted.MatchString(q.last) {
		return q.reading()
	}
	if !aProgram.MatchString(low) || regexp.MustCompile(`^\W*(?:what is|what's|who|why|explain|when)\b`).MatchString(low) && !strings.Contains(low, "write") && !strings.Contains(low, "code to") {
		return "", false
	}
	lang := langOf(low)
	for _, x := range snippets() {
		if !x.fits(low) {
			continue
		}
		l := pick(lang == "" || lang == "javascript" && x.code["javascript"] == "" && x.code["html"] != "", x.in[0], lang)
		if x.code["dockerfile"]+x.code["yaml"]+x.code["nginx"]+x.code["ini"] != "" { // a Dockerfile for Python is not in Python
			l = x.in[0]
		}
		if lang == "typescript" && x.code["typescript"] == "" {
			l = "javascript"
		}
		s := strings.TrimSuffix(x.code[l], "\n")
		if s == "" {
			continue
		}
		if noFence.MatchString(low) || strings.Contains(low, "one-liner") && q.only {
			return s, true
		}
		if q.lang != "english" || q.only || noTalk.MatchString(low) {
			return "```" + l + "\n" + s + "\n```", true
		}
		name := langName[l]
		first := pick(name == "", "{Here's|Here is} {one you can start from|a working version}:", "{Here's {one way to do it|a version} in $1|Here's a {simple|clean|short} $1 {version|solution}|This does it in $1}:")
		return q.say("{"+first+"\n\n|}$2$3$4{|\n\n{Let me know if you'd like {tests|comments in the code|a version for a different case}.|I can {adapt it|add error handling|walk through it line by line} if that helps.}}", name, "```"+l+"\n", s, "\n```"), true
	}
	return "", false
}

// reading says something about code that comes with the question: what it is made of, and the mistakes that can be seen.
func (q *question) reading() (string, bool) {
	if first, _, _ := strings.Cut(q.last, "\n"); pasted.MatchString(first) && !strings.Contains(q.last, "?") && !aboutOwn.MatchString(q.low) && strings.Contains(q.last, "\n") {
		return q.explained(nil), true
	}
	if !pasted.MatchString(q.last) || !aboutOwn.MatchString(head(q.low, 400)) && !aboutOwn.MatchString(q.low[max(0, len(q.low)-300):]) {
		return "", false
	}
	var l []string
	for _, m := range defined.FindAllStringSubmatch(head(q.last, 8000), 12) {
		if clean(strings.ReplaceAll(m[1], "_", " ")) && !slices.Contains(l, "`"+m[1]+"`") {
			l = append(l, "`"+m[1]+"`")
		}
	}
	l = l[:min(len(l), 4)]
	var bugs []string
	for _, b := range []struct{ re, say string }{
		{`(?m)^\s*print\s+["'\w]`, "`print` needs parentheses in Python 3"}, {`(?m)^\s*(?:def|if|for|while|elif|else|class)\b[^:\n#]*$|\bfor \w+ in [^:\n]*\)\s+\w+\(`, "a line that opens a block is missing its colon"}, {`\bif\s*\(?\s*\w+\s=\s\w+`, "a condition uses `=` (assignment) where it needs `==`"},
		{`/\s*0\b`, "there is a division by zero"}, {`(?m)^\s*except\s*:`, "the bare `except:` hides every error, so catch the ones you expect"}, {`==\s*None`, "comparisons with `None` should use `is`"}, {`def \w+\([^)]*=\s*(?:\[\]|\{\})`, "a mutable default argument is shared between calls"},
		{`(?i)select .*["']\s*\+|f["']select `, "the query is built by joining strings, which allows SQL injection; use parameters"}, {`range\(len\(\w+\)\s*\+\s*1\)`, "the loop runs one step past the end of the list"},
	} {
		if regexp.MustCompile(b.re).MatchString(q.last) && (pasted.MatchString(q.last) && (strings.Contains(q.last, "def ") || strings.Contains(q.last, "print") || !strings.Contains(b.say, "colon"))) {
			bugs = append(bugs, b.say)
		}
	}
	if regexp.MustCompile(`\b(?:what does|explain|what is this|what will|output of|describe)\b`).MatchString(q.low) && len(bugs) == 0 {
		return q.explained(l), true
	}
	what := pick(len(l) == 0, "a short piece of code", strings.Join(l, ", "))
	if len(bugs) > 0 {
		if s := mendedCode(q.last); s != "" {
			return q.say("{A block has to start with a colon|There's a colon missing}, so Python stops {with a `SyntaxError`|there}. {Fixed|Corrected}:\n\n```python\n$1\n```", s), true
		}
		return q.say("{I'd look at this first|The problem I can see}: $1. {With that fixed it should behave|Change that and run it again}{.| and tell me what it prints.} {If there is still an error, paste the full message.|What output did you expect?}", strings.Join(bugs[:min(2, len(bugs))], "; and ")), true
	}
	return q.say("{The snippet defines|This defines|The main part here is} $1. {I don't see an obvious mistake in it|It reads fine on its own|Nothing jumps out as wrong}, so {the cause is probably in how it's called|what matters is the input it gets}. {What input do you give it, and what do you see instead of what you expect?|Can you share the exact error or output, and an example of the input?}", what), true
}

var (
	opens   = regexp.MustCompile(`(?m)^(\s*(?:def|if|for|while|elif|else|class|try)\b[^:\n#{;]*[\w)\]"'])[ \t]*$`)
	oneLine = regexp.MustCompile(`(?m)^([ \t]*)(for \w+ in [^:\n]*\)):?[ \t]+(\w+\(.*\))[ \t]*$`)
)

// mendedCode puts the colons into a short piece of Python that lacks them, or gives "".
func mendedCode(s string) string {
	if i := strings.IndexByte(s, '\n'); i > 0 && !pasted.MatchString(s[:i]) {
		s = s[i+1:]
	} else if i := strings.Index(s, ": "); i > 0 && i < 60 && !strings.Contains(s[:i], "(") {
		s = s[i+2:]
	}
	s = strings.Trim(s, "`\n")
	out := opens.ReplaceAllString(oneLine.ReplaceAllString(s, "$1$2:\n$1    $3"), "$1:")
	if out == s || len(s) > 1500 || strings.ContainsAny(s, "{;") || site.MatchString(s) || never.MatchString(strings.ToLower(s)) || harm.MatchString(strings.ToLower(s)) || foul.MatchString(strings.ToLower(s)) {
		return ""
	}
	return strings.TrimSpace(out)
}

// explained says what a piece of code does, from the marks of what is in it.
func (q *question) explained(names []string) string {
	src := strings.Join(strings.Fields(head(q.last, 8000)), " ")
	name := pick(len(names) == 0, "The code", strings.Join(names[:min(1, len(names))], ""))
	var does []string
	for _, x := range []struct{ re, say string }{
		{`\w+ ?\* ?\w+\(\w+ ?- ?1\)`, "It computes the factorial of its argument: it calls itself with a value one smaller and multiplies the results, until it reaches the base case, which returns 1"},
		{`\w+\(\w+ ?- ?1\) ?\+ ?\w+\(\w+ ?- ?2\)`, "It returns a Fibonacci number by calling itself for the two before it. That is easy to read but takes exponential time, so a loop or a cache is better for large inputs"},
		{`\[::-1\]|\.reverse\(|reversed\(`, "It reverses the sequence it is given"}, {`% ?2 ?={2,3} ?0`, "It checks which numbers are even, by looking at the remainder after dividing by 2"},
		{`Fizz`, "It is FizzBuzz: multiples of 3 become Fizz, multiples of 5 Buzz, and multiples of both FizzBuzz"}, {`requests\.|fetch\(|http\.Get|urlopen|curl `, "It makes an HTTP request and works with the response"}, {`open\(|readFile|os\.ReadFile|fopen`, "It reads or writes a file"},
		{`(?i)\bselect\b.+\bfrom\b`, "It queries a database"}, {`sorted\(|\.sort\(|sort\.`, "It sorts the data"}, {`sum\(|\+= ?\w+`, "It adds up values as it goes"}, {`\bfor\b|\bwhile\b`, "It loops over its input and handles one element at a time"},
		{`\bclass\b`, "It defines a class, which groups data with the functions that work on it"}, {`print\(|console\.log|printf|Println`, "It prints a result"}, {`\breturn\b`, "It computes a value from its arguments and returns it"},
	} {
		if regexp.MustCompile(x.re).MatchString(src) {
			does = append(does, x.say)
		}
	}
	if len(does) == 0 {
		return q.say("{It's a short piece of code|This is a small snippet}, {and what it does depends on what surrounds it|but the interesting part seems to be elsewhere}. {Can you paste the rest of it?|Where is it called from?}")
	}
	return q.say("{$1: $2|$2}.", name, strings.Join(does[:min(2, len(does))], ". ")) + q.say("{| Do you want me to go through it line by line?| Is there a part of it that isn't clear?}")
}
