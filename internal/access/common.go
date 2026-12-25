package access

import (
	_ "embed"
	"slices"
	"strings"
	"sync"
)

// common.txt is a list of the passwords that bots try first, from what they have been seen to send and from the
// defaults that manufacturers print in their manuals.
//
//go:embed common.txt
var commonText string

var common = strings.Fields(commonText)

// guessable reports whether pass may be in somebody's list: it is short, or of one kind of character, or a common one or
// the user's name with something before or after it.
func guessable(user, pass string) bool {
	var kinds [4]bool
	for _, r := range pass {
		switch {
		case r >= '0' && r <= '9':
			kinds[0] = true
		case r >= 'a' && r <= 'z':
			kinds[1] = true
		case r >= 'A' && r <= 'Z':
			kinds[2] = true
		default:
			kinds[3] = true
		}
	}
	n := 0
	for _, k := range kinds {
		if k {
			n++
		}
	}
	if len(pass) < 10 || n < 2 || slices.Contains(Candidates(user), pass) {
		return true
	}
	word := plain(pass)
	return word == plain(user) || len(word) > 3 && words()[word]
}

// plain is what a password was before somebody put figures round it and in it.
func plain(s string) string {
	s = strings.TrimFunc(strings.ToLower(s), func(r rune) bool { return r < 'a' || r > 'z' })
	return leet.Replace(s)
}

var leet = strings.NewReplacer("@", "a", "0", "o", "1", "i", "3", "e", "$", "s", "5", "s")

var words = sync.OnceValue(func() map[string]bool {
	m := make(map[string]bool, len(common))
	for _, c := range common {
		m[plain(c)] = true
	}
	return m
})

// Candidates are the passwords somebody is most likely to try for user, the likeliest first. The empty one is not among
// them.
func Candidates(user string) []string {
	if len(user) > maxPassword || user == "" {
		return common
	}
	low := strings.ToLower(user)
	upper := strings.ToUpper(low[:1]) + low[1:]
	out := make([]string, 0, len(common)+16)
	out = append(out, user, user+"123", user+"1234", user+"12345", user+"123456", user+"1", user+"@123", upper+"@123", upper+"123", upper+"123!", user+"!", user+"2024", user+"2025", user+"2026", user+user)
	return append(out, common...)
}
