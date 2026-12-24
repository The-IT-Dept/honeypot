package rx

import (
	"strings"
	"testing"
	"time"
)

func TestTranslate(t *testing.T) {
	for _, c := range []struct {
		pat  string
		syn  Syntax
		o    Options
		in   string
		want string // the match, or "!" for none
	}{
		{`a\+b`, Basic, Options{}, "xaab", "aab"},
		{`a+b`, Basic, Options{}, "aab a+b", "a+b"},
		{`a+b`, Extended, Options{}, "xaab", "aab"},
		{`*a`, Basic, Options{}, "x*a", "*a"},
		{`a^b$c`, Basic, Options{}, "a^b$c", "a^b$c"},
		{`\(ab\)*c`, Basic, Options{}, "ababc", "ababc"},
		{`\(a^b\|^c\)`, Basic, Options{}, "c", "c"},
		{`x\{2,3\}`, Basic, Options{}, "xxxx", "xxx"},
		{`x{2}`, Basic, Options{}, "xx x{2}", "x{2}"},
		{`x{2}`, Extended, Options{}, "xxx", "xx"},
		{`x{,2}y`, Extended, Options{}, "xxxy", "xxy"},
		{`{a`, Extended, Options{}, "{a", "{a"},
		{`a|ab|abc`, Extended, Options{}, "abcd", "abc"},
		{`a*?b`, Extended, Options{}, "aab", "aab"},
		{`a+*b`, Extended, Options{}, "b", "b"},
		{`[]a]`, Basic, Options{}, "]", "]"},
		{`[^]a]`, Basic, Options{}, "]ab", "b"},
		{`[\.]`, Basic, Options{}, `\`, `\`},
		{`[\n]`, Basic, Options{Escapes: true}, "a\n", "\n"},
		{`[\/]x`, Awk, Options{}, "/x", "/x"},
		{`[[:space:]]+[[:digit:]]`, Extended, Options{}, "a \t9", " \t9"},
		{`[a-]`, Basic, Options{}, "-", "-"},
		{`\<foo\>`, Basic, Options{}, "a foo b", "foo"},
		{`\<foo\>`, Basic, Options{}, "xfoo", "!"},
		{`foo`, Basic, Options{Word: true}, "food foo", "foo"},
		{`foo`, Basic, Options{Line: true}, "foo ", "!"},
		{`FOO`, Extended, Options{Fold: true}, "xfoo", "foo"},
		{`a.b`, Fixed, Options{}, "axb a.b", "a.b"},
		{"one\ntwo", Basic, Options{}, "two", "two"},
		{`\(a\)\1`, Basic, Options{}, "aa", "aa"},
		{`(`, Basic, Options{}, "(", "("},
		{`a)`, Extended, Options{}, "a)", "a)"},
		{`\d+(\.\d+){3}`, Perl, Options{}, "ip 10.1.2.3;", "10.1.2.3"},
		{`(?<=inet\s)\d+(\.\d+){3}`, Perl, Options{}, "inet 10.1.2.3/24", "10.1.2.3"},
		{`x=\K[^ ]+`, Perl, Options{}, "a x=12 b", "12"},
		{`[a-z]+(?=:)`, Perl, Options{}, "ab cd: ef", "cd"},
		{"caf\xe9", Basic, Options{}, "caf\xe9", "caf\xe9"},
	} {
		re, err := Compile(c.pat, c.syn, c.o)
		if err != nil {
			t.Errorf("%q: %v", c.pat, err)
			continue
		}
		got := "!"
		if m := re.FindStringSubmatchIndex(c.in); m != nil {
			got = c.in[m[2*re.Report]:m[2*re.Report+1]]
		}
		if got != c.want {
			t.Errorf("%q on %q: %q, want %q (as %s)", c.pat, c.in, got, c.want, re)
		}
	}
}

func TestBadPatterns(t *testing.T) {
	for pat, want := range map[string]string{
		`[abc`: "Unmatched [", `\(a`: "Unmatched (", `a\`: "Trailing backslash", `[[:nope:]]`: "Invalid character class name",
		`[z-a]`: "Invalid range end", `\1`: "Invalid back reference", `a\)`: "Unmatched )",
	} {
		if _, err := Compile(pat, Basic, Options{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", pat, err, want)
		}
	}
}

// A pattern made to be slow is refused or runs in linear time.
func TestHostilePatterns(t *testing.T) {
	start := time.Now()
	text := strings.Repeat("a", 32<<10)
	for _, p := range []string{`(a*)*b`, `(a|a)*b`, `(((a{30}){30}){30})b`, strings.Repeat("(a?", 500), `(x{1000}y?){900}`, strings.Repeat("a?", 1800) + "b"} {
		if re, err := Compile(p, Extended, Options{}); err == nil {
			re.MatchString(text)
		}
	}
	if d := time.Since(start); d > 20*time.Second {
		t.Errorf("took %v", d)
	}
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{`a\{1,2\}`, `[[:alpha:]-z]`, `(a|b)*?`, `\(\1\)`, `[\]`, `(?<=a)b`} {
		f.Add(s, 0)
	}
	f.Fuzz(func(t *testing.T, pat string, syn int) {
		if len(pat) > 200 {
			return
		}
		re, err := Compile(pat, Syntax(uint(syn)%5), Options{Groups: 9, Escapes: syn%2 == 0})
		if err == nil {
			if m := re.FindStringSubmatchIndex("some text [x] 12\n"); m != nil && len(m) < 2*re.Report+2 {
				t.Fatal("the reported group is missing")
			}
		}
	})
}
