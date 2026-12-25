// Package java finds what the Java that attackers send would run and print: a JSP page they left, a line of SpEL, OGNL,
// MVEL, Velocity or Groovy. Nothing is evaluated: the command lines are read out of the text, which is where nearly
// all of them stand plainly.
package java

import (
	"encoding/base64"
	"html"
	"regexp"
	"strconv"
	"strings"
)

const maxSource = 128 << 10

// maxPage is how much a page may print.
const maxPage = 4 << 20

const literal = `"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'`

// value is a string, several joined, a list of them, or the name of a variable that holds one.
const value = `(?:new\s+(?:java\.lang\.)?String\s*(?:\[\s*\]|\()\s*)?(?:\{[^{}]*\}|\[[^\[\]]*\]|(?:` + literal + `)(?:\s*\+\s*(?:` + literal + `|\b[A-Za-z_$]\w{0,60}))*|#?\b[A-Za-z_$]\w{0,60}\b)`

var (
	assign = regexp.MustCompile(`(?:\b(?:def|var|String(?:\s*\[\s*\])?)\s+|#set\s*\(\s*)?([A-Za-z_$]\w{0,60})(?:\[\])?\s*=\s*(` + value + `)`)
	calls  = []*regexp.Regexp{
		regexp.MustCompile(`(?:\.\s*exec|\bexec|\bProcessBuilder|\bexecuteCommand|\.\s*eval)\s*\(\s*(?:java\.lang\.Runtime\.getRuntime\(\)\s*,\s*)?(` + value + `)`),
		regexp.MustCompile(`(` + value + `)\s*\)?\s*\.\s*execute\s*\(`), // Groovy
	}
	words    = regexp.MustCompile(literal)
	parts    = regexp.MustCompile(literal + `|\b[A-Za-z_$]\w{0,60}\b`)
	asks     = regexp.MustCompile(`request\s*\.\s*(getParameter|getHeader)\s*\(\s*(` + literal + `)\s*\)|\$\{\s*param\.(\w+)\s*\}`)
	compares = regexp.MustCompile(`(!\s*)?(` + literal + `)\s*\.\s*equals(?:IgnoreCase)?\s*\(\s*(` + literal + `)\s*\)`)
	prints   = regexp.MustCompile(`\bout\s*\.\s*(?:print|println|write)\s*\(\s*(\d{1,9}\s*[*+-]\s*\d{1,9}|(?:` + literal + `)(?:\s*\+\s*(?:` + literal + `))*)\s*\)`)
	decodes  = regexp.MustCompile(`(?:new\s+)?(?:\w+\s*(?:\(\s*\))?\s*\.\s*)*(?:base64_?decode|decode|decodeBuffer|decodeFromString|parseBase64Binary)\s*\(\s*(` + literal + `)\s*\)`)
	says     = regexp.MustCompile(`\bprintln?\b|\bout\s*(?:<<|\.)|\.text\b|\.getText\(|\bconsumeProcessOutput|\bwaitForProcessOutput|\binputStream\b|\bgetInputStream`)
	unquoter = strings.NewReplacer(`\\`, `\`, `\"`, `"`, `\'`, `'`, `\n`, "\n", `\r`, "\r", `\t`, "\t", `\$`, "$", `\/`, "/")
)

func unquote(s string) string {
	if len(s) < 2 {
		return s
	}
	return unquoter.Replace(s[1 : len(s)-1])
}

// Commands lists the command lines that source would run.
func Commands(src string) (lines []string) {
	src = triple.ReplaceAllStringFunc(src[:min(len(src), maxSource)], func(s string) string { return strconv.Quote(s[3 : len(s)-3]) })
	src = either.ReplaceAllStringFunc(src, func(s string) string {
		m := either.FindStringSubmatch(s)
		if strings.Contains(strings.ToLower(m[1]), "cmd.exe") { // the first is for Windows
			return m[2]
		}
		return m[1]
	})
	src = decodes.ReplaceAllStringFunc(src, func(s string) string {
		b, err := base64.StdEncoding.DecodeString(unquote(decodes.FindStringSubmatch(s)[1]))
		if err != nil {
			return s
		}
		return strconv.Quote(string(b))
	})
	named := map[string]string{}
	for _, m := range assign.FindAllStringSubmatch(src, 256) {
		if words.MatchString(m[2]) {
			named[m[1]] = m[2]
		}
	}
	seen := map[string]bool{}
	for _, re := range calls {
		for _, m := range re.FindAllStringSubmatch(src, 16) {
			line := command(m[1], named)
			if line != "" && !seen[line] && len(lines) < 16 {
				seen[line] = true
				lines = append(lines, line)
			}
		}
	}
	return lines
}

// either is one list of words for Windows and one for the rest, as exploits have it that do not know where they are.
var either = regexp.MustCompile(`\(\s*#?\w{1,60}\s*\?\s*(\{[^{}]*\})\s*:\s*(\{[^{}]*\})\s*\)`)

var triple = regexp.MustCompile(`(?s)"""(.*?)"""|'''(.*?)'''`)

// command makes one line of a value: the words of a list, or a string.
func command(v string, named map[string]string) string {
	if i := strings.IndexAny(v, `{["'`); i < 0 {
		v = named[strings.TrimPrefix(v, "#")] // which OGNL has before a name
	}
	v = strings.TrimSpace(v)
	i := strings.IndexAny(v, `{["'`)
	if i < 0 {
		return ""
	}
	if v[i] == '{' || v[i] == '[' {
		var l []string
		for _, w := range strings.SplitAfter(joined(strings.TrimRight(v[i+1:], "]}"), named, ","), "\x00") {
			if w = strings.TrimSuffix(w, "\x00"); w != "" {
				l = append(l, Quote(w))
			}
		}
		return strings.Join(l, " ")
	}
	return joined(v[i:], named, "")
}

// joined puts strings and variables together. Between those that stand apart by the separator it leaves a NUL.
func joined(v string, named map[string]string, sep string) string {
	var b strings.Builder
	last := 0
	for n, at := range parts.FindAllStringIndex(v, 64) {
		if n > 0 && sep != "" && strings.Contains(v[last:at[0]], sep) {
			b.WriteByte(0)
		}
		last = at[1]
		if b.Len() > maxSource { // a long value named again and again
			break
		}
		w := v[at[0]:at[1]]
		if w[0] != '"' && w[0] != '\'' {
			w = named[w]
			if words.FindString(w) != w {
				continue
			}
		}
		b.WriteString(unquote(w))
	}
	return b.String()
}

// Quote makes one word of s for a shell.
func Quote(s string) string {
	if s != "" && strings.Trim(s, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_./:=,@%+") == "" {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// Prints reports whether source sends the output of its commands back.
func Prints(src string) bool { return says.MatchString(src) }

// Page answers for a JSP page: its text, what it prints, and what its commands do. get gives a parameter or a header of
// the request; a page that compares one with a password says nothing to those who have the wrong one.
func Page(src string, get func(kind, name string) (string, bool), run func(line string) string) string {
	src = src[:min(len(src), maxSource)]
	asked, denied, room := false, false, maxSource
	src = asks.ReplaceAllStringFunc(src, func(s string) string {
		m := asks.FindStringSubmatch(s)
		kind, name := m[1], unquote(m[2])
		if m[3] != "" {
			kind, name = "getParameter", m[3]
		}
		v, ok := get(kind, name)
		if room -= len(v); !ok || room < 0 {
			asked = true
			return "null"
		}
		return strconv.Quote(v)
	})
	for _, m := range compares.FindAllStringSubmatch(src, 16) {
		denied = denied || (unquote(m[2]) == unquote(m[3])) == (m[1] != "")
	}
	var b strings.Builder
	for rest := src; rest != "" && b.Len() < maxPage; {
		text, code, ok := strings.Cut(rest, "<%")
		b.WriteString(text)
		if !ok {
			break
		}
		code, rest, _ = strings.Cut(code, "%>")
		if strings.HasPrefix(code, "@") || strings.HasPrefix(code, "--") || denied {
			continue
		}
		if e, ok := strings.CutPrefix(code, "="); ok {
			if n, ok := product(e); ok {
				b.WriteString(n)
			} else if w := words.FindString(strings.TrimSpace(e)); w != "" && w == strings.TrimSpace(e) {
				b.WriteString(unquote(w))
			}
		}
		for _, m := range prints.FindAllStringSubmatch(code, 64) {
			if n, ok := product(m[1]); ok {
				b.WriteString(n)
				continue
			}
			b.WriteString(joined(m[1], nil, ""))
		}
		for _, l := range Commands(code) {
			if l == "" || asked && strings.Contains(l, "null") {
				continue
			}
			if out := run(l); Prints(code) {
				b.WriteString(out)
			}
		}
	}
	return b.String()
}

var sum = regexp.MustCompile(`^\s*(\d{1,9})\s*([*+-])\s*(\d{1,9})\s*$`)

// product works out "123*456", with which scanners see whether a page of theirs runs.
func product(s string) (string, bool) {
	m := sum.FindStringSubmatch(s)
	if m == nil {
		return "", false
	}
	a, _ := strconv.ParseInt(m[1], 10, 64)
	b, _ := strconv.ParseInt(m[3], 10, 64)
	switch m[2] {
	case "*":
		a *= b
	case "+":
		a += b
	default:
		a -= b
	}
	return strconv.Itoa(int(int32(a))), true // Java's int goes round
}

// XML finds the command in an XMLDecoder document: the strings of the array that a ProcessBuilder is given.
func XML(doc string) string {
	doc = doc[:min(len(doc), maxSource)]
	i := strings.Index(doc, "ProcessBuilder")
	if i < 0 {
		return ""
	}
	var l []string
	for _, m := range xmlString.FindAllStringSubmatch(doc[i:], 64) {
		w := m[1]
		if c, ok := strings.CutPrefix(w, "<![CDATA["); ok {
			w = strings.TrimSuffix(c, "]]>")
		} else {
			w = html.UnescapeString(w)
		}
		l = append(l, Quote(w))
	}
	return strings.Join(l, " ")
}

var xmlString = regexp.MustCompile(`(?s)<string>(.*?)</string>`)
