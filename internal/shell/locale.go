package shell

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// locale takes a new value of LC_ALL or one of its relatives. One that the machine does not have changes nothing, and
// bash says so.
func (r *runner) locale(name, val string) {
	r.relocate()
	if r.dash || r.hushed || !category(name) {
		return
	}
	if all := r.getVar("LC_ALL"); all != "" { // it is what counts, and is tried again
		name, val = "LC_ALL", all
	}
	if knownLocale(val) {
		return
	}
	why := ": No such file or directory"
	switch {
	case len(val) > 255 || strings.Contains(val, "/"):
		why = ": Invalid argument"
	case slices.Contains(r.unknown, val): // the C library remembers, and gives no reason
		why = ""
	case len(r.unknown) < 64:
		r.unknown = append(slices.Clip(r.unknown), val)
	}
	r.errorf("warning: setlocale: %s: cannot change locale (%s)%s", name, val, why)
}

// relocate works out whether text is UTF-8, which it is not in dash. An unknown locale leaves that as it was.
func (r *runner) relocate() {
	for _, k := range []string{"LC_ALL", "LC_CTYPE", "LANG"} {
		if v := r.getVar(k); v != "" {
			if knownLocale(v) {
				r.wide = isUTF8(v)
			}
			return
		}
	}
	r.wide = false
}

// firstLocale is for a shell that starts, called name, in which one unknown locale puts all of them off. Bash only
// complains about LC_ALL then.
func (r *runner) firstLocale(name string) {
	r.wide = false
	for k, v := range r.vars.vars {
		if (k == "LANG" || category(k)) && !knownLocale(v.Str) {
			if v := r.getVar("LC_ALL"); !r.dash && !knownLocale(v) {
				r.printErr(name + ": warning: setlocale: LC_ALL: cannot change locale (" + v + ")\n")
			}
			return
		}
	}
	r.relocate()
}

func category(name string) bool {
	switch name {
	case "LC_ALL", "LC_CTYPE", "LC_COLLATE", "LC_MESSAGES", "LC_NUMERIC", "LC_TIME":
		return true
	}
	return false
}

func knownLocale(s string) bool { return s == "" || isC(s) || isUTF8(s) }

func isC(s string) bool { return s == "C" || s == "POSIX" }

// isUTF8 lists what "locale -a" does.
func isUTF8(s string) bool {
	lang, set, _ := strings.Cut(s, ".")
	set = strings.ReplaceAll(strings.ToLower(set), "-", "")
	return set == "utf8" && (lang == "C" || lang == "en_US")
}

// narrow reports whether a character is a byte.
func (r *runner) narrow() bool { return r.dash || !r.wide }

// char is the size of the first character of s.
func (r *runner) char(s string) int {
	if r.narrow() && s != "" {
		return 1
	}
	_, n := utf8.DecodeRuneInString(s)
	return n
}

// length is the number of characters in s.
func (r *runner) length(s string) int {
	if r.narrow() {
		return len(s)
	}
	return utf8.RuneCountInString(s)
}

// cut returns n characters of s from the one numbered from.
func (r *runner) cut(s string, from, n int) string {
	if r.narrow() {
		from = min(from, len(s))
		return s[from:min(from+n, len(s))]
	}
	at := 0
	for ; from > 0 && at < len(s); from-- {
		_, k := utf8.DecodeRuneInString(s[at:])
		at += k
	}
	end := at
	for ; n > 0 && end < len(s); n-- {
		_, k := utf8.DecodeRuneInString(s[end:])
		end += k
	}
	return s[at:end]
}
