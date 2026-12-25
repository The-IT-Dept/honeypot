package web

import (
	"fmt"
	"math/rand/v2"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// skin is how this install writes the pages of its own. Search engines keep what a page says and whoever reads this
// knows what to look for, so two installs may share no more than two strangers' pages do: the elements, how they nest,
// their classes, the sheet, the words and the layout of the text all come from the seed, and a page has rules only for
// what is on it.
type skin struct {
	seed                 identity.Seed
	quote, void, indent  string // of the markup; no indent at all is a page on one line
	classes              int    // words, words with a prefix, or hashes
	prefix               string
	bare                 bool // an element that is the only one of its kind needs no class
	sheet                int  // how the rules are laid out
	rem                  bool
	colour               func(h, s, l int) string
	hue, tint            int
	dark                 bool
	fields, facts, items int      // which way those are built
	order                []string // of the rules
	head                 []int
	refusal              int  // how the API says no
	camel, spaced        bool // how it writes JSON
}

// script is text that is not for the reader, and stays as it is.
type script string

// el is an element by what it is for: its role chooses the tag, the class and the rules. kids are strings and elements.
type el struct {
	role string
	at   []string // names and values
	kids []any
}

func e(role string, kids ...any) el { return el{role: role, kids: kids} }

func (x el) with(at ...string) el { x.at = append(slices.Clip(x.at), at...); return x }

// part is what a role may be: its tags, the words a class of it may be, and the declarations it may have, of which each
// is one of several and the ones in brackets are not always there. {8-16} is a number, {ink} a colour.
type part struct {
	tags, words string
	rules       []string
}

var parts = map[string]part{
	"body":  {"body", "", []string{"margin:0", "font-family:{font}", "font-size:{13-17}px", "(line-height:1.{35-65})", "color:{ink}", "background:{paper}|background-color:{paper}"}},
	"bar":   {"header|nav|div|div", "topbar|navbar|header|menu|nav|masthead|appbar", []string{"background:{deep}|background-color:{deep}|background:{accent}", "padding:{6-18}px {12-36}px", "display:flex|overflow:hidden", "(gap:{8-30}px)", "(align-items:center|align-items:baseline)", "(margin-bottom:{10-30}px)"}},
	"brand": {"b|strong|span|div|a", "brand|logo|site|product|app-name", []string{"font-weight:{5-8}00", "(font-size:{15-22}px)", "(margin-right:{12-40}px)", "color:{pale}", "(letter-spacing:.{1-9}px)"}},
	"entry": {"a", "item|entry|tab|nav-link|menu-item", []string{"color:{pale}", "text-decoration:none|padding:{4-10}px", "(margin-left:{6-20}px)"}},
	"who":   {"span|small|em|div|code", "host|whoami|where|machine|right", []string{"(margin-left:auto)|(float:right)", "color:{pale}", "(font-size:{11-14}px)"}},
	"page":  {"main|div|section|article", "content|page|container|wrap|main|body|inner", []string{"max-width:{860-1380}px|width:{86-97}%", "margin:{10-40}px auto|margin:0 auto {10-40}px", "(padding:{8-30}px)", "(background:{white})"}},
	"title": {"h1|h1|h2|div|p", "title|heading|headline|page-title|caption", []string{"font-size:{19-32}px", "font-weight:{4-7}00", "(margin:0 0 {8-24}px|margin:{8-24}px 0)", "(color:{deep})"}},
	"sub":   {"h2|h3|h4|h2", "section-title|subhead|group|part|legend", []string{"font-size:{14-20}px", "margin:{16-40}px 0 {4-12}px", "(font-weight:{4-7}00)", "(color:{accent})", "(border-bottom:1px solid {line})"}},
	"grid":  {"table", "grid|list|data|table|rows", []string{"width:100%", "border-collapse:collapse|border-spacing:0", "(background:{white})", "(font-size:{12-15}px)", "(border:1px solid {line})"}},
	"th":    {"th", "", []string{"text-align:left", "padding:{4-11}px {6-16}px", "(color:{grey})", "(background:{pale})", "(font-weight:{5-7}00)", "(border-bottom:{1-2}px solid {line})"}},
	"td":    {"td", "", []string{"padding:{4-11}px {6-16}px", "border-bottom:1px solid {line}|border-top:1px solid {line}|border:1px solid {line}", "(vertical-align:top)"}},
	"num":   {"td", "num|right|r|amount|figure", []string{"text-align:right", "(white-space:nowrap)", "padding:{4-11}px {6-16}px", "border-bottom:1px solid {line}|border-top:1px solid {line}"}},
	"box":   {"div|section|main|div", "login|signin|auth|panel|card|dialog|window|access", []string{"width:{280-460}px|max-width:{280-460}px", "margin:{5-16}vh auto|margin:{40-150}px auto 0", "padding:{16-44}px|padding:{16-40}px {18-48}px", "background:{white}", "(border:1px solid {line})", "(border-radius:{2-14}px)", "(box-shadow:0 {1-8}px {6-32}px {line})"}},
	"about": {"div|footer|aside|p", "info|footer|about|system|meta|note", []string{"color:{grey}", "font-size:{11-14}px", "(margin-top:{12-40}px)", "(text-align:center)"}},
	"form":  {"form", "", []string{"(margin:0)", "(padding:{2-12}px 0)"}},
	"row":   {"div|p|div", "field|row|form-group|control|line|input-group", []string{"margin:0 0 {8-22}px|margin:{8-20}px 0"}},
	"label": {"label", "", []string{"display:block", "(margin-bottom:{2-8}px)", "(font-weight:{4-6}00)", "(color:{grey})", "(font-size:{12-15}px)"}},
	"input": {"input", "", []string{"width:100%", "box-sizing:border-box", "padding:{5-13}px {7-14}px|height:{30-46}px", "border:1px solid {line}|border:{1-2}px solid {grey}", "(border-radius:{2-9}px)", "(font:inherit|font-size:{13-17}px)"}},
	"send":  {"button", "submit|btn|button|primary|go|action", []string{"background:{accent}|background-color:{accent}", "color:{white}", "border:0|border:none|border:1px solid {deep}", "padding:{6-13}px {12-32}px", "(border-radius:{2-9}px)", "(cursor:pointer)", "(width:100%)", "(font:inherit)"}},
	"bad":   {"div|p|span|strong", "error|alert|message|warning|flash|notice", []string{"color:{bad}", "(padding:{6-14}px)", "(margin:{6-16}px 0)", "(border:1px solid {bad}|border-left:{2-5}px solid {bad})"}},
	"out":   {"pre", "output|result|console|terminal|log", []string{"padding:{8-20}px", "background:{deep}", "color:{pale}", "(overflow:auto|overflow-x:auto)", "(font-size:{12-14}px)"}},
	"facts": {"div", "facts|summary|details|overview|stats", []string{"margin:{6-20}px 0", "(line-height:1.{5-9})", "(color:{ink})"}},
	"post":  {"article|div|section", "post|entry|article|story", []string{"margin:0 0 {20-50}px", "(padding-bottom:{10-30}px)", "(border-bottom:1px solid {line})"}},
	"by":    {"p|div|small|footer", "byline|meta|author|posted", []string{"color:{grey}", "font-size:{11-14}px"}},
}

func newSkin(seed identity.Seed) *skin {
	n := func(label string, n int) int { return seed.Int("web/skin/"+label, n) }
	k := &skin{seed: seed, quote: `"`, void: seed.Pick("web/skin/void", ">", ">", " />", "/>"), indent: seed.Pick("web/skin/indent", "", "\n", "\n  ", "\n    ", "\n\t"), classes: n("classes", 3),
		prefix: string(rune('a'+n("prefix", 26))) + seed.Hex("web/skin/prefix", 1+n("prefix/n", 3)) + seed.Pick("web/skin/join", "-", "_", "__"), bare: n("bare", 2) == 0, sheet: n("sheet", 4), rem: n("rem", 3) == 0,
		hue: n("hue", 360), tint: 4 + n("tint", 24), dark: n("dark", 5) == 0, fields: n("fields", 5), facts: n("facts", 4), items: n("items", 3), head: seed.Rand("web/skin/head").Perm(3),
		refusal: n("refusal", 7), camel: n("camel", 3) == 0, spaced: n("spaced", 3) == 0}
	if n("quote", 9) == 0 {
		k.quote = "'"
	}
	k.colour = []func(h, s, l int) string{
		func(h, s, l int) string { return fmt.Sprintf("hsl(%d,%d%%,%d%%)", h, s, l) },
		func(h, s, l int) string { r, g, b := rgb(h, s, l); return fmt.Sprintf("rgb(%d,%d,%d)", r, g, b) },
		func(h, s, l int) string { r, g, b := rgb(h, s, l); return fmt.Sprintf("#%02x%02x%02x", r, g, b) },
		func(h, s, l int) string { r, g, b := rgb(h, s, l); return fmt.Sprintf("#%02X%02X%02X", r, g, b) },
	}[n("colour", 4)]
	for role := range parts {
		k.order = append(k.order, role)
	}
	slices.Sort(k.order)
	r := seed.Rand("web/skin/order")
	r.Shuffle(len(k.order), func(i, j int) { k.order[i], k.order[j] = k.order[j], k.order[i] })
	return k
}

func rgb(h, s, l int) (r, g, b int) {
	f := func(n int) int { // CSS's own definition
		k := (n + h/30) % 12
		a := s * min(l, 100-l)
		return (l*100 - a*max(-1, min(k-3, 9-k, 1))) * 255 / 10000
	}
	return f(0), f(8), f(4)
}

// say is one of several ways to say something, always the same one.
func (k *skin) say(choices string) string {
	return k.seed.Pick("web/say/"+choices, strings.Split(choices, "|")...)
}

// titled is say for words with the site's name, which may itself have a bar in it, in place of a %.
func (k *skin) titled(name, choices string) string {
	return strings.ReplaceAll(k.say(choices), "%", name)
}

func (k *skin) tag(role string) string {
	if p, ok := parts[role]; ok {
		return k.seed.Pick("web/tag/"+role, strings.Split(p.tags, "|")...)
	}
	return role
}

// class is a role's class, or nothing where the element says enough.
func (k *skin) class(role string) string {
	p := parts[role]
	if p.words == "" || k.bare && slices.Contains(strings.Fields("table pre h1 h2 h3 h4 button main header nav article"), k.tag(role)) {
		return ""
	}
	switch k.classes {
	case 0:
		return k.seed.Pick("web/class/"+role, strings.Split(p.words, "|")...)
	case 1:
		return k.prefix + k.seed.Pick("web/class/"+role, strings.Split(p.words, "|")...)
	}
	return k.prefix + k.seed.Hex("web/class/"+role, 6)
}

func (k *skin) paint(name string) string {
	c := map[string][3]int{"ink": {k.hue, k.tint, 16}, "paper": {k.hue, k.tint, 96}, "white": {0, 0, 100}, "deep": {k.hue, 20 + k.tint, 19}, "pale": {k.hue, k.tint, 91}, "line": {k.hue, k.tint, 80}, "grey": {k.hue, k.tint, 42}, "accent": {k.hue, 40 + k.tint, 36}, "bad": {k.tint / 3, 66, 41}}[name]
	if k.dark {
		switch name {
		case "ink", "paper", "white", "line", "grey":
			c[2] = 108 - c[2]
			if name == "white" {
				c = [3]int{k.hue, k.tint, 14}
			}
		}
	}
	return k.colour(c[0], c[1], max(0, min(100, c[2]+k.seed.Int("web/paint/"+name, 7)-3)))
}

var blank = regexp.MustCompile(`\{([a-z]+|(\d+)-(\d+))\}(px)?`)

const fonts = `"Segoe UI",Roboto,sans-serif|system-ui,sans-serif|Inter,Arial,sans-serif|Verdana,Geneva,sans-serif|Helvetica,Arial,sans-serif|Arial,sans-serif|"Trebuchet MS",sans-serif|"Open Sans",sans-serif|Tahoma,sans-serif|Georgia,serif|"Fira Sans",Ubuntu,sans-serif|"Lato",sans-serif`

// rules writes the sheet for the roles in use.
func (k *skin) rules(used map[string]bool) string {
	var b strings.Builder
	for _, role := range k.order {
		if !used[role] {
			continue
		}
		r := k.seed.Rand("web/rules/" + role)
		var l []string
		for _, d := range parts[role].rules {
			ways := strings.Split(d, "|")
			w := ways[r.IntN(len(ways))]
			if strings.HasPrefix(d, "(") {
				w = strings.Trim(w, "()")
				if r.IntN(2) == 0 {
					continue
				}
			}
			l = append(l, blank.ReplaceAllStringFunc(w, func(s string) string { return k.fill(s, r) }))
		}
		r.Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
		sel := k.tag(role)
		if c := k.class(role); c != "" {
			sel = "." + c
			if k.sheet == 3 {
				sel = k.tag(role) + sel
			}
		}
		switch k.sheet {
		case 0:
			b.WriteString(sel + "{" + strings.Join(l, ";") + "}")
		case 1:
			b.WriteString(sel + " { " + strings.Join(l, "; ") + "; }\n")
		default:
			b.WriteString(sel + " {\n  " + strings.ReplaceAll(strings.Join(l, ";\n  "), ":", ": ") + ";\n}\n")
		}
	}
	return b.String()
}

// fill puts a number or a colour in a blank.
func (k *skin) fill(s string, r *rand.Rand) string {
	m := blank.FindStringSubmatch(s)
	if m[2] == "" {
		if m[1] == "font" {
			return k.say(fonts)
		}
		return k.paint(m[1])
	}
	lo, _ := strconv.Atoi(m[2])
	hi, _ := strconv.Atoi(m[3])
	n := lo + r.IntN(hi-lo+1)
	if m[4] != "" && k.rem && n > 3 {
		return strconv.FormatFloat(float64(n)/16, 'g', 3, 64) + "rem"
	}
	return strconv.Itoa(n) + m[4]
}

// render writes a page: what goes in its head besides the usual, and its body.
func (k *skin) render(title string, head []el, body ...any) string {
	b, used := &strings.Builder{}, map[string]bool{"body": true}
	k.write(b, e("body", body...), 0, used)
	q := func(name, v string) string { return " " + name + "=" + k.quote + v + k.quote }
	lines := []string{"<meta" + q("charset", k.say("utf-8|UTF-8")) + k.void, "<meta" + q("name", "viewport") + q("content", k.say("width=device-width, initial-scale=1|width=device-width, initial-scale=1.0|width=device-width,initial-scale=1|width=device-width")) + k.void, "<title>" + escape(title) + "</title>"}
	var h strings.Builder
	for _, i := range k.head {
		h.WriteString(k.indent + lines[i])
	}
	for _, x := range head {
		k.write(&h, x, 0, used)
	}
	h.WriteString(k.indent + "<style>" + k.rules(used) + "</style>")
	nl := strings.TrimRight(k.indent, " \t")
	return k.say("<!doctype html>|<!DOCTYPE html>") + "\n" + k.say(`<html lang="en">|<html>|<html lang="en-US">|<html lang="en" dir="ltr">`) + nl + "<head>" + h.String() + nl + "</head>" + b.String() + nl + "</html>" + k.say("\n|")
}

func (k *skin) write(b *strings.Builder, x el, depth int, used map[string]bool) {
	tag := k.tag(x.role)
	used[x.role] = parts[x.role].rules != nil
	flat := true // text and what stands in it stay on one line
	for _, c := range x.kids {
		if c, ok := c.(el); ok && (len(c.kids) > 0 || c.role == "input") && c.role != "a" {
			flat = false
		}
	}
	nl := ""
	if k.indent != "" {
		nl = "\n" + strings.Repeat(k.indent[1:], depth)
	}
	b.WriteString(nl + "<" + tag)
	at := x.at
	if c := k.class(x.role); c != "" {
		at = append([]string{"class", c}, at...)
	}
	for _, i := range k.seed.Rand("web/at/" + x.role).Perm(len(at) / 2) {
		if b.WriteString(" " + at[2*i]); at[2*i+1] != "\x00" { // which says that it has no value
			b.WriteString("=" + k.quote + escape(at[2*i+1]) + k.quote)
		}
	}
	if x.role == "input" || x.role == "link" {
		b.WriteString(k.void)
		return
	}
	b.WriteString(">")
	for _, c := range x.kids {
		switch c := c.(type) {
		case string:
			b.WriteString(escape(c))
		case script:
			b.WriteString(string(c))
		case el:
			if flat {
				one := *k
				one.indent = ""
				one.write(b, c, 0, used)
			} else {
				k.write(b, c, depth+1, used)
			}
		}
	}
	if flat {
		nl = ""
	}
	b.WriteString(nl + "</" + tag + ">")
}

// field is a labelled input.
func (k *skin) field(label, kind, name, value string, more ...string) any {
	id := k.seed.Pick("web/id", name, "input-"+name, "id_"+name, name+"-field", "txt"+strings.ToUpper(name[:1])+name[1:], "f"+k.seed.Hex("web/id/"+name, 4))
	in := e("input").with(append([]string{"type", kind, "name", name}, more...)...)
	if value != "" {
		in = in.with("value", value)
	}
	switch k.fields {
	case 0:
		return e("row", e("label", label).with("for", id), in.with("id", id))
	case 1:
		return e("label", label, in)
	case 2:
		if kind != "file" {
			return e("row", in.with("placeholder", label))
		}
		return e("row", in)
	case 3:
		return e("tr", e("td", e("label", label).with("for", id)), e("td", in.with("id", id)))
	}
	return e("row", in.with("id", id, "placeholder", label, "aria-label", label))
}

// form is a form with its fields and its button.
func (k *skin) form(method, action, send string, at []string, fields ...any) el {
	button := e("send", send).with("type", "submit")
	if k.fields == 3 {
		return e("form", e("table", append(fields, e("tr", e("td"), e("td", button)))...)).with(append([]string{"method", method, "action", action}, at...)...)
	}
	return e("form", append(fields, button)...).with(append([]string{"method", method, "action", action}, at...)...)
}

// list is facts about something, as names and values.
func (k *skin) list(l ...string) el {
	var kids []any
	for i := 0; i+1 < len(l); i += 2 {
		if l[i+1] == "" {
			continue
		}
		switch k.facts {
		case 0:
			kids = append(kids, e("dt", l[i]), e("dd", l[i+1]))
		case 1:
			kids = append(kids, e("tr", e("td", l[i]), e("td", l[i+1])))
		case 2:
			kids = append(kids, e("li", l[i]+": "+l[i+1]))
		default:
			kids = append(kids, e("div", e("strong", l[i]), " "+l[i+1]))
		}
	}
	return e("facts", e([]string{"dl", "table", "ul", "div"}[k.facts], kids...))
}

// col is a column of a table; the title of one that not every install has begins with a question mark.
type col struct {
	title string
	num   bool
	cell  func(i int) string
}

func (k *skin) table(label string, rows int, cols ...col) el {
	cols = slices.DeleteFunc(cols, func(c col) bool {
		return c.title[0] == '?' && k.seed.Int("web/col/"+label+c.title, 2) == 0
	})
	line := func(cell func(c col) el) el {
		var l []any
		for _, c := range cols {
			l = append(l, cell(c))
		}
		return e("tr", l...)
	}
	head := line(func(c col) el { return e("th", k.say(strings.TrimPrefix(c.title, "?"))) })
	var body []any
	for i := range rows {
		body = append(body, line(func(c col) el {
			if c.num {
				return e("num", c.cell(i))
			}
			return e("td", c.cell(i))
		}))
	}
	if k.seed.Int("web/skin/thead", 2) == 0 {
		return e("grid", e("thead", head), e("tbody", body...))
	}
	return e("grid", append([]any{head}, body...)...)
}

// links is the site's menu: names and addresses.
func (k *skin) links(l ...string) []any {
	var out []any
	for i := 0; i+1 < len(l); i += 2 {
		a := e("entry", l[i]).with("href", l[i+1])
		if k.items == 1 {
			out = append(out, e("li", a))
		} else {
			out = append(out, a)
		}
	}
	if k.items == 1 {
		return []any{e("ul", out...)}
	}
	return out
}

// obj is a JSON object, as names and values. The names are written the way this install writes them.
type obj []any

func (k *skin) json(v any) string {
	colon, comma := ":", ","
	if k.spaced {
		colon, comma = ": ", ", "
	}
	switch v := v.(type) {
	case obj:
		var l []string
		for i := 0; i+1 < len(v); i += 2 {
			if v[i+1] != nil {
				l = append(l, strconv.Quote(k.name(v[i].(string)))+colon+k.json(v[i+1])) //nolint:forcetypeassert // names are strings
			}
		}
		return "{" + strings.Join(l, comma) + "}"
	case []obj:
		l := make([]string, len(v))
		for i, x := range v {
			l[i] = k.json(x)
		}
		return "[" + strings.Join(l, comma) + "]"
	}
	return toJSON(v)
}

// name is a name in snake case as this install has it.
func (k *skin) name(s string) string {
	if !k.camel || strings.HasPrefix(s, "/") {
		return s
	}
	p := strings.Split(s, "_")
	for i := 1; i < len(p); i++ {
		if p[i] != "" {
			p[i] = strings.ToUpper(p[i][:1]) + p[i][1:]
		}
	}
	return strings.Join(p, "")
}

// no is how the API refuses a request.
func (k *skin) no(code int, text string) string {
	text = k.say(text)
	switch k.refusal {
	case 0, 1:
		return k.json(obj{"error", text})
	case 2:
		return k.json(obj{"message", text})
	case 3:
		return k.json(obj{"detail", text})
	case 4:
		return k.json(obj{"success", false, "message", text})
	case 5:
		return k.json(obj{"code", code, "msg", text})
	}
	return k.json(obj{"error", obj{"code", code, "message", text}})
}
