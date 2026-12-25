package php

import "strings"

// The options of curl that say what is asked, by their numbers in curl.h.
const (
	curlOut     = 10001
	curlURL     = 10002
	curlBody    = 10015
	curlAgent   = 10018
	curlHead    = 10023
	curlMethod  = 10036
	curlReturns = 19913
)

// asking is the line for the machine's curl that sends what a script has put together. A body that is an array is a
// form, as a script sends a file to a bot.
func (m *vm) asking(line, url, method string, head, body any) string {
	s := m.build()
	_, _ = s.WriteString(line)
	add := func(flag, v string) {
		for _, x := range []string{" ", flag, " ", m.shellQuote(v)} {
			_, _ = s.WriteString(x)
		}
	}
	if method != "" {
		add("-X", method)
	}
	if a, ok := head.(*Array); ok {
		n := 0
		a.each(func(_, v any) bool { add("-H", str(plain(v))); n++; return n < 50 })
	} else if h := str(head); h != "" {
		n := 0
		for l := range strings.SplitSeq(h, "\n") {
			if l = strings.TrimSpace(l); l != "" && n < 50 {
				add("-H", l)
				n++
			}
		}
	}
	a, form := body.(*Array)
	switch {
	case form:
		n := 0
		a.each(func(k, v any) bool {
			name := str(k) + "="
			switch v := plain(v).(type) {
			case *object: // a CURLFile
				get := func(k string) string { x, _ := v.props.get(k); return str(plain(x)) }
				if name += "@" + get("name"); get("mime") != "" {
					name += ";type=" + get("mime")
				}
				if get("postname") != "" {
					name += ";filename=" + get("postname")
				}
				add("-F", name)
			default:
				if t := str(v); strings.HasPrefix(t, "@") { // what a file was before PHP 5.5
					add("-F", name+t)
				} else {
					add("--form-string", name+t)
				}
			}
			n++
			return n < 50
		})
	case body != nil:
		add("--data-raw", str(body))
	}
	add("--", url)
	return m.text(s.String())
}

// post is the line for file_get_contents with a context that says how to ask, or "" where there is none.
func (m *vm) post(url string, context any) string {
	o, ok := context.(*Array)
	if !ok || !strings.HasPrefix(lower(url), "http") {
		return ""
	}
	x, _ := o.get("http")
	h, ok := plain(x).(*Array)
	if !ok {
		return ""
	}
	of := func(k string) any { v, _ := h.get(k); return plain(v) }
	flags := "curl -fsSL"
	if truth(of("ignore_errors")) {
		flags = "curl -sL"
	}
	return m.asking(flags, url, str(of("method")), of("header"), of("content"))
}

func curlExec(m *vm, a args) any {
	s := streamOf(a, 0)
	if s == nil || s.set == nil {
		return false
	}
	line := "curl -sL"
	if v := s.set[curlAgent]; v != nil {
		line += " -A " + m.shellQuote(str(v))
	}
	out, status := m.Run(m.asking(line, str(s.set[curlURL]), str(s.set[curlMethod]), s.set[curlHead], s.set[curlBody]))
	if status != 0 {
		return false
	}
	if truth(s.set[curlReturns]) {
		return m.text(out)
	}
	if f, ok := s.set[curlOut].(*stream); ok {
		f.out = append(f.out, m.text(out)...)
	} else {
		m.print(m.text(out))
	}
	return true
}

// file makes o the file that a CURLFile is made of.
func (o *object) file(m *vm, a args) {
	for i, k := range []string{"name", "mime", "postname"} {
		o.props.Set(k, m.str(a.any(i)))
	}
}
