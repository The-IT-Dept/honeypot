package evidence

import (
	"net/netip"
	"strings"
)

// Shape is a command without what changes from one victim to the next: addresses, numbers, names made up at random and
// what is encoded become marks, and spaces are one. Two commands of one shape were written by one hand, or by one
// program, whatever server they fetch from this week.
func Shape(command string) string {
	const most = 600
	var b strings.Builder
	gap := false
	for i := 0; i < len(command) && b.Len() < most; {
		c := command[i]
		if c == ' ' || c == '\t' || c == '\r' || c == '\n' {
			gap = b.Len() > 0
			i++
			continue
		}
		if gap {
			b.WriteByte(' ')
			gap = false
		}
		if !wordy(c) {
			b.WriteByte(c)
			i++
			continue
		}
		n := i
		for n < len(command) && wordy(command[n]) {
			n++
		}
		if command[n-1] == ':' && strings.HasPrefix(command[n:], "//") { // the whole address, whose path is as fresh as its host
			for n < len(command) && !strings.ContainsRune(" \t\r\n\"'<>|;&)`", rune(command[n])) {
				n++
			}
			b.WriteString("<url>")
		} else {
			b.WriteString(word(command[i:n]))
		}
		i = n
	}
	return b.String()
}

// wordy bytes make up names, numbers, paths and addresses. A slash ends a word, so that a path keeps the parts that are
// always the same.
func wordy(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-' || c == ':' || c == '+' || c == '=' || c >= 0x80
}

// word is a word as a shape has it.
func word(w string) string {
	if k, v, ok := strings.Cut(w, "="); ok && k != "" && v != "" { // a variable or a long option keeps its name
		return k + "=" + word(v)
	}
	host, port, _ := strings.Cut(w, ":")
	if a, err := netip.ParseAddr(host); err == nil && a.Is4() {
		if port != "" {
			return "<ip>:#"
		}
		return "<ip>"
	}
	digits, upper, lower, hex := 0, 0, 0, true
	for i := range len(w) {
		switch c := w[i]; {
		case c >= '0' && c <= '9':
			digits++
		case c >= 'A' && c <= 'Z':
			upper++
			hex = hex && c <= 'F'
		case c >= 'a' && c <= 'z':
			lower++
			hex = hex && c <= 'f'
		default:
			hex = false
		}
	}
	switch {
	case digits == len(w):
		return "#"
	case hex && digits > 0 && len(w) >= 8, len(w) >= 24 && digits > 0 && upper > 0 && lower > 0: // a hash or a token
		return "<id>"
	case len(w) >= 8 && !strings.ContainsAny(w, ".-_:") && digits >= 2 && lower+upper >= 3 && changes(w) >= 4: // a name made up at random
		return "<id>"
	}
	return w
}

// changes counts how often a word goes from letters to digits or back, or from small letters to capitals in its middle.
func changes(w string) (n int) {
	class := func(c byte) int {
		switch {
		case c >= '0' && c <= '9':
			return 0
		case c >= 'A' && c <= 'Z':
			return 1
		}
		return 2
	}
	for i := 1; i < len(w); i++ {
		if class(w[i]) != class(w[i-1]) {
			n++
		}
	}
	return n
}
