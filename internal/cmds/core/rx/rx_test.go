package rx

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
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
		{`\([a-z]\)\1`, Basic, Options{}, "abcddc", "dd"},
		{`\([a-z]\)\1`, Basic, Options{}, "abcd", "!"},
		{`(.)(.)\2\1`, Extended, Options{}, "xabba", "abba"},
		{`(a|b)+\1c`, Extended, Options{}, "abaac", "abaac"},
		{`^(.*) \1$`, Extended, Options{}, "foo bar foo bar", "foo bar foo bar"},
		{`(z|zz)\1y`, Extended, Options{}, "xzzzy", "zzy"},
		{`(ab?)\1*`, Extended, Options{Fold: true}, "xaBAbab", "aBAbab"},
		{"q\n\\(o\\)\\1", Basic, Options{}, "foo", "oo"},
		{`(foo)\1`, Extended, Options{Word: true}, "foofoox foofoo", "foofoo"},
		{`x(?!y)`, Perl, Options{}, "xy xz", "x"},
		{`(?<!a)b+`, Perl, Options{}, "ab bb", "bb"},
		{`(?<q>['"]).*?\k<q>`, Perl, Options{}, `a "b" 'c'`, `"b"`},
		{`a++b`, Perl, Options{}, "aab", "aab"},
		{`*a`, Extended, Options{}, "x*a", "a"},
		{`a{,2}b`, Extended, Options{}, "aaab", "aab"},
		{`\x61\o142\d099`, Basic, Options{Escapes: true}, "abc", "abc"},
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
		if m := re.FindSubmatchIndex([]byte(c.in)); m != nil {
			got = c.in[m[0]:m[1]]
		}
		if got != c.want {
			t.Errorf("%q on %q: %q, want %q (as %s)", c.pat, c.in, got, c.want, re.re)
		}
	}
}

func TestBadPatterns(t *testing.T) {
	for pat, want := range map[string]string{
		`[abc`: "Unmatched [", `\(a`: "Unmatched (", `a\`: "Trailing backslash", `[[:nope:]]`: "Invalid character class name",
		`[z-a]`: "Invalid range end", `\1`: "Invalid back reference", `a\)`: "Unmatched )",
		`a[`: "Invalid regular expression", `[:alpha:]`: "character class syntax", `a\{1`: `Unmatched \{`, `a\{2,1\}`: "Invalid content", `[[.no.]]`: "Invalid collation",
		`\(a\1\)`: "Invalid back reference", `[[:alpha:]-z]`: "Invalid range end",
	} {
		if _, err := Compile(pat, Basic, Options{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", pat, err, want)
		}
	}
}

func TestPerlErrors(t *testing.T) {
	for pat, want := range map[string]string{
		`(`: "missing closing parenthesis", `[`: "missing terminating ] for character class", `a{2,1}`: "numbers out of order in {} quantifier",
		`*`: "quantifier does not follow a repeatable item", `\`: `\ at end of pattern`, `[b-a]`: "range out of order in character class",
		`(?z)`: "unrecognized character after (? or (?-", `a)`: "unmatched closing parenthesis", `[[:foo:]]`: "unknown POSIX class name",
		`\1`: "reference to non-existent subpattern", `(?<=a+)b`: "lookbehind assertion is not fixed length", `a(?=b`: "missing closing parenthesis",
	} {
		if _, err := Compile(pat, Perl, Options{}); err == nil || err.Error() != want {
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
	for _, p := range []string{`(a*)*\1b`, `(a?){20}\1c`, `((a*)*)*\2b`, `(.*)(.*)(.*)(.*)\1\2\3\4b`} {
		if re, err := Compile(p, Extended, Options{}); err == nil {
			re.FindAllStringIndex(text, MaxMatches)
		}
	}
	if d := time.Since(start); d > raced.Limit(20*time.Second) {
		t.Errorf("took %v", d)
	}
}

func FuzzCompile(f *testing.F) {
	for _, s := range []string{`a\{1,2\}`, `[[:alpha:]-z]`, `(a|b)*?`, `\(\1\)`, `[\]`, `(?<=a)b`, `\(.\)\1`, `(?<n>a)(?!b)\k<n>`} {
		f.Add(s, 0)
	}
	f.Fuzz(func(t *testing.T, pat string, syn int) {
		if len(pat) > 200 {
			return
		}
		re, err := Compile(pat, Syntax(uint(syn)%5), Options{Groups: 9, Escapes: syn%2 == 0})
		if err == nil {
			for _, m := range re.FindAllSubmatchIndex([]byte("some text text [x] 12 é\n"), -1) {
				if len(m) < 2 || m[0] < 0 || m[1] < m[0] {
					t.Fatal(m)
				}
			}
		}
	})
}

// A list of matches is far longer than the text when the pattern has many groups.
func TestMatchesAreBounded(t *testing.T) {
	text := strings.Repeat("a", 1<<20)
	for _, pat := range []string{"a", strings.Repeat("(", 400) + "a" + strings.Repeat(")", 400), "(?=a)" + strings.Repeat("(", 400) + "a" + strings.Repeat(")", 400)} {
		re, err := Compile(pat, Perl, Options{})
		if err != nil {
			t.Fatal(err)
		}
		held := 0
		for _, m := range re.FindAllSubmatchIndex([]byte(text), -1) {
			held += 24 + 8*len(m)
		}
		if held == 0 || held > 8<<20 {
			t.Errorf("the places of the matches of %.20s take %d bytes", pat, held)
		}
	}
}
