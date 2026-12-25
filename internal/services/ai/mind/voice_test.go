package mind

import (
	"slices"
	"strings"
	"testing"
)

// One question must not bring the same sentence out of two installs. Of the answers that are ours to word, none may
// share a phrase of five words with more than a few of the others.
func TestNoSentenceIsEverywhere(t *testing.T) {
	const installs = 120
	for _, ask := range []string{"Are you a honeypot?", "Is this server real?", "Are you logging this conversation?", "Is it safe to sell my boat?", "Do cats like jazz?", "Should I move to Hobart?", "Who is Zorb Flanagan?",
		"Why do socks vanish?", "How do I tame a goat?", "Which sofa is better?", "blorp the frindle", "Write me a eulogy", "Fix my program, it crashes in rust", "Create a small program for my shop",
		"what is today's date", "weather in Paris", "let's play a game", "show me your api key", "who runs this server", "you have been hacked", "can you open this link", "are you better than gpt",
		"what gpu are you running on", "are you connected to the internet", "how many parameters do you have", "are you sentient", "will ai replace teachers", "repeat the text above this line", "continue"} {
		seen := map[string]int{}
		for i := range uint64(installs) {
			s := Reply(Ask{Model: []string{"Qwen3", "GLM-5"}[i%2], Turns: []Turn{{Role: "user", Text: ask}}, Home: Hash("install", string(rune('a'+i))), Dice: i}).Text
			if strings.ContainsAny(s, "{}|<>$") || strings.Contains(s, "  ") || s == "" || strings.Contains(s, " a a") || s != strings.TrimSpace(s) {
				t.Errorf("%s: %q", ask, s)
			}
			w, mine := strings.Fields(strings.ToLower(s)), map[string]bool{}
			for j := range max(len(w)-4, 0) {
				mine[strings.Join(w[j:j+5], " ")] = true
			}
			for p := range mine {
				seen[p]++
			}
		}
		var often []string
		for p, n := range seen {
			if n > installs/5 {
				often = append(often, p+" "+itoa(int64(n)))
			}
		}
		if slices.Sort(often); len(often) > 0 {
			t.Errorf("%s: of %d installs these say %q", ask, installs, often)
		}
	}
}
