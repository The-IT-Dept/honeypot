// Package cc runs the small C programs that people compile to see what a machine is: a greeting, a loop, a sum, their
// own user ID, a command given to system. It reads the source and follows it; no machine code is ever made or run, and
// what it does not know it refuses as a whole, so that the caller can let the program crash.
package cc

import (
	"errors"
	"strconv"
	"strings"
)

var errUnknown = errors.New("cc: beyond the subset")

type token struct {
	kind byte // 'i' a name, 'n' a number, 's' text, 'p' punctuation, 0 the end
	text string
	v    val
}

const (
	maxSource = 256 << 10
	maxTokens = 60_000
)

// known are names from the headers whose value a program may print or compare.
var known = map[string]int64{"NULL": 0, "EOF": -1, "true": 1, "false": 0, "EXIT_SUCCESS": 0, "EXIT_FAILURE": 1, "INT_MAX": 1<<31 - 1, "INT_MIN": -1 << 31, "UINT_MAX": 1<<32 - 1, "RAND_MAX": 1<<31 - 1, "LONG_MAX": 1<<63 - 1, "LONG_MIN": -1 << 63, "CHAR_BIT": 8, "BUFSIZ": 8192, "PATH_MAX": 4096,
	"STDIN_FILENO": 0, "STDOUT_FILENO": 1, "STDERR_FILENO": 2, "SIGINT": 2, "SIGTERM": 15, "SIGKILL": 9, "SIGHUP": 1, "CLOCKS_PER_SEC": 1_000_000, "_SC_NPROCESSORS_ONLN": 84, "_SC_NPROCESSORS_CONF": 83, "_SC_PAGESIZE": 30, "_IONBF": 2, "_IOLBF": 1, "_IOFBF": 0, "stdin": 0, "stdout": 1, "stderr": 2}

// lex splits a source into tokens, with its simple macros in place.
func lex(src string) (out []token, err error) {
	if len(src) > maxSource {
		return nil, errUnknown
	}
	src = strings.ReplaceAll(strings.ReplaceAll(src, "\r\n", "\n"), "\\\n", "")
	macros := map[string][]token{}
	for len(src) > 0 {
		src = strings.TrimLeft(src, " \t\n\f\v")
		if !strings.HasPrefix(src, "#") {
			i := strings.Index(src, "\n#")
			// A directive starts a line. One that is inside a comment or a string would be odd.
			part := src
			if i >= 0 {
				part = src[:i]
			}
			src = src[len(part):]
			if out, err = scan(out, part, macros); err != nil {
				return nil, err
			}
			continue
		}
		line, rest, _ := strings.Cut(src, "\n")
		src = rest
		word, arg, _ := strings.Cut(strings.TrimSpace(line[1:]), " ")
		switch strings.TrimSpace(word) {
		case "include", "pragma", "undef", "":
		case "define":
			name, body, _ := strings.Cut(strings.TrimSpace(arg), " ")
			if strings.Contains(name, "(") || len(macros) > 500 {
				return nil, errUnknown
			}
			if macros[name], err = scan(nil, body, macros); err != nil {
				return nil, err
			}
			if len(macros[name]) > 200 {
				return nil, errUnknown
			}
		default:
			return nil, errUnknown
		}
	}
	return append(out, token{}), nil
}

var puncts = []string{"...", "<<=", ">>=", "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "&&", "||", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="}

func scan(out []token, s string, macros map[string][]token) ([]token, error) {
	for len(s) > 0 {
		if len(out) > maxTokens {
			return nil, errUnknown
		}
		c := s[0]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\f' || c == '\v':
			s = s[1:]
		case strings.HasPrefix(s, "//"):
			if i := strings.IndexByte(s, '\n'); i >= 0 {
				s = s[i:]
			} else {
				s = ""
			}
		case strings.HasPrefix(s, "/*"):
			i := strings.Index(s[2:], "*/")
			if i < 0 {
				return nil, errUnknown
			}
			s = s[i+4:]
		case letter(c):
			n := 1
			for n < len(s) && (letter(s[n]) || digit(s[n])) {
				n++
			}
			if l, ok := macros[s[:n]]; ok {
				out = append(out, l...)
			} else {
				out = append(out, token{kind: 'i', text: s[:n]})
			}
			s = s[n:]
		case digit(c) || c == '.' && len(s) > 1 && digit(s[1]):
			n := 1
			for n < len(s) && (letter(s[n]) || digit(s[n]) || s[n] == '.' || (s[n] == '-' || s[n] == '+') && strings.IndexByte("eE", s[n-1]) >= 0 && !strings.HasPrefix(s, "0x")) {
				n++
			}
			v, ok := number(s[:n])
			if !ok {
				return nil, errUnknown
			}
			out = append(out, token{kind: 'n', v: v})
			s = s[n:]
		case c == '"' || c == '\'':
			t, n, ok := quoted(s)
			if !ok {
				return nil, errUnknown
			}
			s = s[n:]
			if c == '\'' {
				if len(t) != 1 {
					return nil, errUnknown
				}
				out = append(out, token{kind: 'n', v: val{i: int64(int8(t[0])), t: tInt}})
			} else if l := len(out); l > 0 && out[l-1].kind == 's' {
				out[l-1].text += t
			} else {
				out = append(out, token{kind: 's', text: t})
			}
		default:
			t := s[:1]
			for _, p := range puncts {
				if strings.HasPrefix(s, p) {
					t = p
					break
				}
			}
			if !strings.Contains("+-*/%=<>!&|^~?:;,.()[]{}", t[:1]) {
				return nil, errUnknown
			}
			out = append(out, token{kind: 'p', text: t})
			s = s[len(t):]
		}
	}
	return out, nil
}

func letter(c byte) bool { return c == '_' || c|0x20 >= 'a' && c|0x20 <= 'z' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }

func number(s string) (val, bool) {
	hex := strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X")
	if !hex && strings.ContainsAny(s, ".eE") {
		f, err := strconv.ParseFloat(strings.TrimRight(s, "fFlL"), 64)
		return val{f: f, t: tDouble}, err == nil
	}
	n := strings.TrimRight(s, "uUlL")
	suffix := strings.ToLower(s[len(n):])
	u, err := strconv.ParseUint(n, 0, 64)
	t := tInt
	switch {
	case strings.Contains(suffix, "l"), u > 1<<32-1, u > 1<<31-1 && !hex:
		t = tLong
	}
	t.uns = strings.Contains(suffix, "u") || hex && t.size == 4 && u > 1<<31-1
	return val{i: int64(u), t: t}, err == nil
}

// quoted reads a string or a character, and says how long it was in the source.
func quoted(s string) (text string, n int, ok bool) {
	var b strings.Builder
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case c == s[0]:
			return b.String(), i + 1, true
		case c == '\n':
			return "", 0, false
		case c == '\\' && i+1 < len(s):
			i++
			if k := strings.IndexByte(`abefnrtv\'"?`, s[i]); k >= 0 {
				b.WriteByte("\a\b\x1b\f\n\r\t\v\\'\"?"[k])
				continue
			}
			base, most, from := 8, 3, i
			if s[i] == 'x' {
				base, most, from = 16, 2, i+1
			}
			end := from
			for end < len(s) && end-from < most && strings.IndexByte("0123456789abcdefABCDEF"[:map[int]int{8: 8, 16: 22}[base]], s[end]) >= 0 {
				end++
			}
			v, err := strconv.ParseUint(s[from:end], base, 32)
			if err != nil {
				return "", 0, false
			}
			b.WriteByte(byte(v))
			i = end - 1
		default:
			b.WriteByte(c)
		}
	}
	return "", 0, false
}
