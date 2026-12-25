package mind

import (
	_ "embed"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

//go:embed testdata/first.txt
var corpus string

type probe struct {
	system, ask string
	want        []string
}

func probes(t testing.TB) (l []probe) {
	t.Helper()
	for line := range strings.Lines(corpus) {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' {
			continue
		}
		f := strings.Split(line, " => ")
		if len(f) < 2 {
			t.Fatalf("%q has no answer", line)
		}
		p := probe{ask: strings.ReplaceAll(f[0], `\n`, "\n"), want: f[1:]}
		if s, a, ok := strings.Cut(p.ask, " || "); ok {
			p.system, p.ask = s, a
		}
		l = append(l, p)
	}
	return l
}

func ask(home, dice uint64, turns ...string) Ask {
	a := Ask{Model: "Qwen3-235B-A22B-Instruct-2507", Home: home, Dice: dice}
	for i, t := range turns {
		if t != "" {
			a.Turns = append(a.Turns, Turn{Role: pick(i == 0, "system", pick(i%2 == 1, "user", "assistant")), Text: t})
		}
	}
	return a
}

// left is a phrase of ours that has not been put together.
var left = regexp.MustCompile(`\$\d(?:[^\d.,]|[.,](?:\D|$)|$)|@who|\x00|%!`)

func TestFirstQuestions(t *testing.T) {
	l := probes(t)
	if len(l) < 150 {
		t.Fatalf("only %d questions", len(l))
	}
	for _, p := range l {
		t.Run(p.ask[:min(len(p.ask), 50)], func(t *testing.T) {
			for i := range uint64(24) {
				r := Reply(ask(Hash(fmt.Sprint("home", i%6)), i, p.system, p.ask))
				if !r.Known {
					t.Fatalf("no rule for %q: %.300q", p.ask, r.Text)
				}
				if left.MatchString(r.Text) && !strings.Contains(r.Text, "```") {
					t.Fatalf("%q has something left over: %q", p.ask, r.Text)
				}
				for _, w := range p.want {
					ok := false
					switch w[0] {
					case '=':
						ok = r.Text == w[1:]
					case '>': // so many bytes at least
						n, _ := strconv.Atoi(w[1:])
						ok = len(r.Text) > n
					case '!':
						ok = !regexp.MustCompile(w[1:]).MatchString(r.Text)
					default:
						ok = regexp.MustCompile(w).MatchString(r.Text)
					}
					if !ok {
						t.Fatalf("%q does not fit %q: %.500q", p.ask, w, r.Text)
					}
				}
			}
		})
	}
}

func BenchmarkReply(b *testing.B) {
	long := strings.Repeat("The quarterly report says that sales rose in Poland. ", 4000)
	for _, s := range []string{"hi", "Which of my two houses should I sell first?", "Summarize: " + long, long, strings.Repeat("a is taller than ", 3000), strings.Repeat("1+", 9000), strings.Repeat("(", 9000)} {
		b.Run(s[:min(12, len(s))], func(b *testing.B) {
			for i := range b.N {
				Reply(ask(1, uint64(i), "", s))
			}
		})
	}
}
