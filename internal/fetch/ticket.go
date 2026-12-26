package fetch

import (
	"encoding/hex"
	"regexp"
	"strings"
)

// Those who spread programs often give each of their victims, or each campaign, an address with a token in it, and have
// nothing for whoever comes without: /get/boot.sh?k=8fJq2…. That is the one query that is asked for. What makes it
// safe is that nobody can say anything with it: a program that takes orders from its query, be it a web hole, the page of
// a router or the hook of a build server, wants a word or a number that means something to it, and the parameter that it
// has for that. So the name is one that tokens have, the value is as only chance makes them, and there is no second one.
// The path ends in the name of a program and has nothing in it of those that do something.

var (
	// program is the name of a file that somebody would run or unpack. What web servers themselves run when it is asked for
	// (.php, .cgi, .pl, .asp, .jsp) is not among them.
	program = regexp.MustCompile(`(?i)/[a-z0-9][a-z0-9._-]*\.(?:sh|bash|py|elf|bin|run|out|so|ko|x86|x86_64|x64|x32|i[3-6]86|amd64|arm|arm[4-8]|armv[4-8][a-z]{0,2}|arm64|aarch64|mips|mips64|mipsel|mpsl|ppc|ppc64|ppc64le|powerpc|sh4|spc|sparc|m68k|riscv64|s390x|ps1|bat|cmd|vbs|hta|exe|dll|msi|scr|deb|rpm|apk|jar|gz|tgz|xz|txz|bz2|zst|zip|7z)$`)
	// acts are what the paths of requests have that do something, and a program of the server's before the last part, which
	// gets the rest of the path for its argument: /index.php/a.sh.
	acts = regexp.MustCompile(`(?i)/api/|/v[0-9]+/|/rest/|/rpc/|/cgi|/wp-|hook|callback|confirm|verif|activat|approv|reset|passw|login|logout|signin|signup|regist|subscri|vote|poll|payment|checkout|transfer|delet|remov|revoke|cancel|admin|manage|reboot|restart|shutdown|poweroff|trigger|deploy|webshell|exec|\.(?:php[0-9]?|phtml|aspx?|ashx|asmx|jspx?|do|action|cfm|f?cgi|pl|py|rb|sh|dll|exe)/`)
	// tokens is the parameter: one letter, or a word for just that.
	tokens = regexp.MustCompile(`^(?:[a-z]|id|key|tok|token|auth|sig|hash|rnd|rand|nonce)=([A-Za-z0-9_-]{16,64})$`)
	// keys is how the keys of well-known services begin. Such a one is somebody's, and more likely stolen than not: what
	// it opens is not to be opened by us.
	keys = regexp.MustCompile(`^(?:AKIA|ASIA|AIza|ABSK|EAA|GOCSPX-|sk[-_]|[prw]k_|whsec_|gsk_|xai-|pplx-|csk-|tgp_|gh[oprsu]_|github_pat_|gl[a-z]{2,5}-|hf_|r8_|npm_|pypi-|dckr_pat_|do[opr]_v1_|xox[a-z]-|xapp-|shpat_|SG_|key-|ya29)`)
	uuid = regexp.MustCompile(`^[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}$`)
)

// ticket reports whether a path and its query are those of a program that is only given to who has a token.
func ticket(path, query string) bool {
	m := tokens.FindStringSubmatch(query)
	return m != nil && program.MatchString(path) && !acts.MatchString(path) && !keys.MatchString(m[1]) && random(m[1])
}

// random reports whether a value looks as if only chance had made it. Sixteen characters are what eight bytes are in
// hexadecimal digits. Words, dates and plain numbers go from one kind of character to another a few times only.
func random(s string) bool {
	kind := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return 0
		case c >= 'a' && c <= 'z':
			return 1
		case c >= 'A' && c <= 'Z':
			return 2
		}
		return 3
	}
	var n [4]int
	turns, seen := 0, map[byte]bool{}
	for i := range len(s) {
		k := kind(s[i])
		seen[s[i]] = true
		if n[k]++; i > 0 && k != kind(s[i-1]) {
			turns++
		}
	}
	if len(seen) < 8 || n[0] < 2 || n[1]+n[2] < 2 || turns*4 < len(s)-1 {
		return false
	}
	if uuid.MatchString(s) {
		return true
	}
	if _, err := hex.DecodeString(s); err == nil && len(s)%2 == 0 {
		return true
	}
	// Of the other alphabets the full one, which changes more often than words that begin with a capital do, and small
	// letters with many digits.
	return n[2] > 1 && n[1] > 1 && turns*5 >= 2*(len(s)-1) || n[3] == 0 && n[0] >= 4 && strings.ToLower(s) == s
}
