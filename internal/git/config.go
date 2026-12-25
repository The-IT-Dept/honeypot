package git

import (
	"strings"
)

// Setting is a line of a configuration: its name as git prints it, "remote.origin.url".
type Setting struct{ Key, Value string }

// Settings reads a configuration file.
func Settings(b []byte) (l []Setting) {
	section := ""
	for s := range strings.SplitSeq(string(b[:min(len(b), 1<<18)]), "\n") {
		s = strings.TrimSpace(s)
		switch {
		case s == "" || s[0] == '#' || s[0] == ';':
		case s[0] == '[':
			name, sub, quoted := strings.Cut(strings.Trim(s, "[]"), " ")
			if section = strings.ToLower(name); quoted {
				section += "." + strings.Trim(strings.TrimSpace(sub), `"`)
			}
		case section != "":
			k, v, ok := strings.Cut(s, "=")
			if !ok {
				v = "true"
			}
			l = append(l, Setting{section + "." + strings.ToLower(strings.TrimSpace(k)), strings.Trim(strings.TrimSpace(v), `"`)})
		}
	}
	return l
}

// SetSetting changes a configuration file: value replaces what key has, or is added, or with drop the key goes.
// changed is false when there was nothing to drop.
func SetSetting(b []byte, key, value string, drop bool) (out []byte, changed bool) {
	i, j := strings.IndexByte(key, '.'), strings.LastIndexByte(key, '.')
	if i < 0 {
		return b, false
	}
	head := "[" + key[:i]
	if j > i {
		head += " \"" + key[i+1:j] + "\""
	}
	head += "]"
	line := "\t" + key[j+1:] + " = " + value
	var l []string
	in, last := "", -1
	for s := range strings.SplitSeq(strings.TrimSuffix(string(b), "\n"), "\n") {
		t := strings.TrimSpace(s)
		if strings.HasPrefix(t, "[") {
			in = t
		} else if strings.EqualFold(in, head) {
			if k, _, _ := strings.Cut(t, "="); strings.EqualFold(strings.TrimSpace(k), key[j+1:]) {
				changed = true
				if drop {
					continue
				}
				s = line
			}
		}
		if s == "" && len(b) == 0 {
			continue
		}
		if l = append(l, s); strings.EqualFold(in, head) {
			last = len(l)
		}
	}
	if !changed && !drop {
		if changed = true; last < 0 {
			l = append(l, head, line)
		} else {
			l = append(l[:last], append([]string{line}, l[last:]...)...)
		}
	}
	if len(l) == 0 {
		return nil, changed
	}
	return []byte(strings.Join(l, "\n") + "\n"), changed
}
