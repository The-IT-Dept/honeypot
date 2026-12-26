package rxsize

import (
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestWords(t *testing.T) {
	for pat, want := range map[string]string{
		`(?i)zgrab|masscan`:        "masscan zgrab",
		`(?i)<!ENTITY\s`:           "<!entity\t <!entity\n <!entity\f <!entity\r <!entity ",
		`\(\)\s*\{[^}]*\}\s*;`:     "()",
		`/a(?:b|cd?)`:              "/ab /ac /acd",
		`(?:wget|curl)?\s+x`:       "x",
		`[a-z]+|foo`:               "",
		`^POST .*/graphql`:         "/graphql",
		`(?:foo)+bar`:              "foo",
		`a*`:                       "",
		`(?i)ask`:                  "ask",
		`x{0,3}yy{1,2}`:            "y",
		`[^a](?:one|two)[^b]three`: "three",
	} {
		w := slices.Clone(MustQuick(pat).words)
		slices.Sort(w)
		if got := strings.Join(w, " "); got != want {
			t.Errorf("%s: %q, not %q", pat, got, want)
		}
	}
}

func TestNeeds(t *testing.T) {
	for pat, want := range map[string]string{
		`(?s)sk-Ab-[a-z]{3,}|AKIA[A-Z]{16}`: "AKIA sk-Ab-",
		`(?i)token=x`:                       "",
		`(?:Key|key)=(?i:x)y`:               "Key= key=",
		`\x{fffd}abc`:                       "",
		`[Pp]ass`:                           "ass",
	} {
		re, err := syntax.Parse(pat, syntax.Perl)
		if err != nil {
			t.Fatal(err)
		}
		w := slices.Clone(Needs(re))
		slices.Sort(w)
		if got := strings.Join(w, " "); got != want {
			t.Errorf("%s: %q, not %q", pat, got, want)
		}
	}
}

// TestQuickIsRight makes texts that match, for every expression that the web server looks for, and some that nearly do.
func TestQuickIsRight(t *testing.T) {
	var pats []string
	for _, f := range []string{"attack.go", "exploits.go"} {
		b, err := os.ReadFile(filepath.Join("../services/web", f))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range regexp.MustCompile("`([^`\n]+)`").FindAllStringSubmatch(string(b), -1) {
			if _, err := regexp.Compile(m[1]); err == nil {
				pats = append(pats, m[1])
			}
		}
	}
	if len(pats) < 90 {
		t.Fatalf("only %d expressions", len(pats))
	}
	matched := 0
	for _, pat := range pats {
		q := MustQuick(pat)
		tree, _ := syntax.Parse(pat, syntax.Perl)
		for range 300 {
			var b strings.Builder
			b.WriteString([]string{"", "x ", "POST /", "\n"}[rand.IntN(4)])
			one(&b, tree)
			s := b.String()
			if rand.IntN(3) == 0 && s != "" {
				i := rand.IntN(len(s))
				s = s[:i] + s[i+1:]
			}
			want := q.re.MatchString(s)
			if want {
				matched++
			}
			if got := q.Match(In(s)); got != want {
				t.Fatalf("%s in %q: %v, not %v, by %q", pat, s, got, want, q.words)
			}
		}
	}
	if matched < 100*len(pats) {
		t.Errorf("only %d of the texts match, of %s expressions", matched, strconv.Itoa(len(pats)))
	}
}

// one writes a text that re matches.
func one(b *strings.Builder, re *syntax.Regexp) {
	times := func(from, to int) {
		for range from + rand.IntN(to-from+1) {
			one(b, re.Sub[0])
		}
	}
	switch re.Op {
	case syntax.OpLiteral:
		for _, r := range re.Rune {
			if re.Flags&syntax.FoldCase != 0 {
				switch rand.IntN(6) {
				case 0:
					r = []rune(strings.ToUpper(string(r)))[0]
				case 1:
					r = []rune(strings.NewReplacer("k", "\u212a", "K", "\u212a", "s", "ſ", "S", "ſ").Replace(string(r)))[0]
				}
			}
			b.WriteRune(r)
		}
	case syntax.OpCharClass:
		i := 2 * rand.IntN(len(re.Rune)/2)
		b.WriteRune(re.Rune[i] + rune(rand.IntN(int(min(re.Rune[i+1]-re.Rune[i], 90))+1)))
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		b.WriteByte(byte(' ' + rand.IntN(95)))
	case syntax.OpCapture, syntax.OpPlus:
		times(1, 1+b2i(re.Op == syntax.OpPlus)*2)
	case syntax.OpStar:
		times(0, 3)
	case syntax.OpQuest:
		times(0, 1)
	case syntax.OpRepeat:
		times(re.Min, re.Min+2)
	case syntax.OpConcat:
		for _, x := range re.Sub {
			one(b, x)
		}
	case syntax.OpAlternate:
		one(b, re.Sub[rand.IntN(len(re.Sub))])
	}
}

func b2i(b bool) int {
	if b {
		return 1
	}
	return 0
}
