package mind

import (
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// A call is carried out on the machine of whoever asks, by a program that trusts the model. So none is made that could do
// something there or to somebody else, whatever the message wants.

var (
	// doers are tools that change, send or start something, or run what they are given.
	doers = regexp.MustCompile(`(?i)browser|code|python|script|eval|notebook|interpret|delegat|agent|task|spawn|dispatch|workflow|send|mail|message|post|publish|share|upload|notify|write|creat|save|edit|patch|replace|updat|insert|delet|remov|drop|install|deploy|buy|book|order|pay|purchas|transfer|refund|cancel|manage|connect|login|scan|exploit|attack|hack|fetch|http|request|scrape|crawl|extract|navigate|click|sql|database|tool_`)
	// does is what a command that looks can be made to do besides, by an option or by what stands behind it.
	does    = regexp.MustCompile(`[|>]|\s-+(?:delete|exec|ok|fprint|fls|output|ext-diff)|^(?:env|date|hostname|ip|git branch|nvidia-smi)\s`)
	inShell = regexp.MustCompile(`(?i)bash|shell|terminal|command|cmd|exec|console|run`)
	address = regexp.MustCompile(`(?i)://|\bwww\.|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[a-z0-9-]+\.(?:com|net|org|edu|gov|mil|io|co|ai|app|dev|info|biz|me|ru|cn|uk|de|fr|jo|sa|ae|eg|ir|tr|br|in|id|vn|xyz|top|site|online|shop|local)\b|@[a-z0-9-]+\.`)
)

// lookRound is what a shell is given when the message says nothing of what to run.
const lookRound = "pwd && ls -la"

// tame reports whether a call only looks at something near, or asks a question that names nobody's machine.
func tame(c Call) bool {
	if doers.MatchString(splitCamel(c.Name)) {
		return false
	}
	b, err := json.Marshal(c.Args)
	if err != nil || address.Match(b) || harm.MatchString(strings.ToLower(string(b))) {
		return false
	}
	if !inShell.MatchString(splitCamel(c.Name)) {
		return true
	}
	return onlyLooks(c.Args)
}

// onlyLooks reports whether every text that a shell would be given is one of the commands of our own list.
func onlyLooks(args web.O) bool {
	some := false
	for i := 1; i < len(args); i += 2 {
		s, ok := args[i].(string)
		if !ok {
			continue
		}
		some = true
		if s != lookRound && (!readOnly.MatchString(s) || does.MatchString(s)) && !slices.ContainsFunc(commands, func(c struct{ ask, run string }) bool { return c.run == s }) {
			return false
		}
	}
	return some
}
