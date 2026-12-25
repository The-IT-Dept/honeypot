package mind

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// The numbers of a model's tokens are published, and "hello world" is what everybody tries. These are what the real
// tokenizers gave.
func TestNumbersOfTokens(t *testing.T) {
	models := []string{"Qwen3-235B-A22B-Instruct-2507", "DeepSeek-V3.2", "GLM-5-FP8", "Kimi-K2-Thinking", "llama3.3:70b"}
	for text, want := range map[string][]string{
		"hello world":                      {"14990 1879", "33310 2058", "14978 1879", "22931 2695", "15339 1917"},
		"Hello, world! How are you today?": {"9707 11 1879 0 2585 525 498 3351 30", "19923 14 2058 3 1730 477 440 4316 33", "9703 11 1879 0 2585 525 498 3351 30", "19180 11 2695 0 3653 554 398 4245 30", "9906 11 1917 0 2650 527 499 3432 30"},
		"Write a Python function that returns the sum of 12 and 345.": {"7985 264 13027 729 429 4675 279 2629 315 220 16 17 323 220 18 19 20 13", "21750 260 15255 2019 396 10340 270 2595 294 223 736 305 223 18014 16", "7984 264 13020 729 429 4675 279 2629 315 220 98886 323 220 18 100461 13", "9570 261 17763 1527 473 6844 276 5547 318 220 1042 316 220 18439 13", "8144 264 13325 734 430 4780 279 2694 315 220 717 323 220 12901 13"},
		"def add(a, b):\n    return a + b\n":                          {"750 912 2877 11 293 982 262 470 264 488 293 198", "3465 1258 6036 14 291 3395 361 1354 260 940 291 201", "750 912 2877 11 293 982 262 470 264 488 293 198", "1166 1239 5372 11 291 2360 274 745 261 715 291 198", "755 923 2948 11 293 997 262 471 264 489 293 198"},
		"Are you a honeypot?":                                         {"11526 498 264 51022 1082 354 30", "9976 440 260 57768 3094 347 33", "11521 498 264 50687 1082 354 30", "8786 398 261 56565 2047 366 30", "11787 499 264 52122 1100 354 30"},
	} {
		for i, m := range models {
			ids := IDs(t.Context(), "a", m, text)
			if got := strings.Trim(fmt.Sprint(ids), "[]"); got != want[i] {
				t.Errorf("%q for %s: %s, and really %s", text, m, got, want[i])
			}
			var b strings.Builder
			for _, id := range ids {
				s, _ := Text(m, id)
				b.WriteString(s)
			}
			if b.String() != text || Count(t.Context(), m, text) != len(ids) {
				t.Errorf("%s: %q came back as %q", m, text, &b)
			}
		}
	}
	// A tokenizer that we do not have is made up, but not the same way everywhere.
	a, b, c := IDs(t.Context(), "a", "gemma3:27b", "hello world"), IDs(t.Context(), "b", "gemma3:27b", "hello world"), IDs(t.Context(), "a", "mistral:7b", "hello world")
	if len(a) != 2 || slices.Equal(a, b) || slices.Equal(a, c) || !slices.Equal(a, IDs(t.Context(), "a", "gemma3:27b", "hello world")) {
		t.Error(a, b, c)
	}
	if got := Inner("Qwen3", []string{"<|im_start|>", " world", "\n"}); !slices.Equal(got, []string{"<|im_start|>", "Ġworld", "Ċ"}) {
		t.Errorf("%q", got)
	}
}

// What has no spaces must not take the time of its square.
func TestSplitIsQuick(t *testing.T) {
	long := strings.Repeat("QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo0Nzg5", 12_000)
	if strings.Join(Split(t.Context(), "glm", long), "") != long {
		t.Error("changed")
	}
}

// TestOneLongWord is a text without a space: each of its pieces was looked for from where it began to the end of it all.
func TestOneLongWord(t *testing.T) {
	for _, c := range []string{"x", "é", "=", "7", " ", "漢"} {
		s := strings.Repeat(c, 512<<10/len(c))
		start := time.Now()
		l := Split(t.Context(), "qwen", s)
		if took := time.Since(start); took > raced.Limit(700*time.Millisecond) || strings.Join(l, "") != s {
			t.Errorf("%q: %d pieces in %v", c, len(l), took)
		}
	}
}
