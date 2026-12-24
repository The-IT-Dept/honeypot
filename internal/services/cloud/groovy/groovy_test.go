package groovy

import (
	"context"
	"io/fs"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

func host(ctx context.Context, out *strings.Builder) Host {
	return Host{Ctx: ctx, Now: time.Now, Env: map[string]string{"A": "b"},
		Out:   func(s string) error { out.WriteString(s); return nil },
		Run:   func(argv []string, _ string) (string, string, int) { return strings.Join(argv, " ") + "\n", "", 0 },
		Dial:  func(string, int64) string { return "Connection refused" },
		Fetch: func(string) (string, bool) { return "", false },
		Prop:  func(string) (string, bool) { return "x", true },
		Class: func(string, string, []any) (any, bool) { return nil, false },
		Read:  func(string) ([]byte, error) { return []byte("a\nb\n"), nil },
		Stat:  func(string) (Stat, error) { return Stat{}, fs.ErrNotExist },
		List:  func(string) ([]string, error) { return []string{"a"}, nil },
		Write: func(string, []byte, bool) error { return nil },
		Del:   func(string) error { return nil }}
}

// A script that never ends, or that asks for more than there is, stops by itself.
func TestLimits(t *testing.T) {
	for _, src := range []string{"while (true) {}", "def f() { f() }; f()", "def s = 'a'; while (true) { s = s + s }", "def l = []; while (true) { l << l }", "'a' * 2000000000", "(1..2000000000).each { }", "2 ** 100000000",
		"def l = []; l << l; println l", "new byte[2000000000]", "def c; c = { c() }; c()", "Thread.sleep(100000000)", strings.Repeat("(", 100000), strings.Repeat("[", 100000), strings.Repeat("-", 100000) + "1", "\"" + strings.Repeat("${\"", 1000)} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		var out strings.Builder
		from := time.Now()
		Run(host(ctx, &out), src)
		if d := time.Since(from); d > raced.Limit(4*time.Second) {
			t.Errorf("%.40s took %v", src, d)
		}
		cancel()
	}
}

func FuzzRun(f *testing.F) {
	b, err := os.ReadFile("../testdata/groovy.txt")
	if err != nil {
		f.Fatal(err)
	}
	for _, x := range strings.Split(string(b), "#### script\n")[1:] {
		src, _, _ := strings.Cut(x, "\n#### output\n")
		f.Add(src)
	}
	f.Add("switch (x) { case 1: break; case [1,2]: println 2; default: println 3 }")
	f.Add("a.b?.c*.d { x, y = 2 -> x } as String[]")
	f.Fuzz(func(_ *testing.T, src string) {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		var out strings.Builder
		Run(host(ctx, &out), src)
	})
}
