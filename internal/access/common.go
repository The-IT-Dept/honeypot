package access

import (
	_ "embed"
	"strings"
)

// common.txt is a list of the passwords that bots try first, from what they have been seen to send and from the
// defaults that manufacturers print in their manuals.
//
//go:embed common.txt
var commonText string

var common = strings.Fields(commonText)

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
