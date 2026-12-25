package accounts

import "strings"

// This file answers GraphQL: of what there is, a question gets the members that it names, and null for those that there
// are not. Arguments and directives are passed over.

type selection struct {
	alias, name string
	spread      bool // name is a fragment
	sub         []selection
}

const (
	maxGraph      = 64 << 10 // of a question
	maxGraphDepth = 24
	maxGraphOut   = 20_000 // members in an answer
)

type graph struct {
	s     string
	i     int
	parts map[string][]selection
	left  int
}

func letter(c byte) bool {
	return c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

// next gives a name or a sign.
func (g *graph) next() string {
	for g.i < len(g.s) {
		switch c := g.s[g.i]; {
		case c == ' ' || c == '\n' || c == '\t' || c == '\r' || c == ',':
			g.i++
		case c == '#':
			n := strings.IndexByte(g.s[g.i:], '\n')
			if n < 0 {
				g.i = len(g.s)
			} else {
				g.i += n
			}
		case letter(c):
			from := g.i
			for g.i < len(g.s) && letter(g.s[g.i]) {
				g.i++
			}
			return g.s[from:g.i]
		case strings.HasPrefix(g.s[g.i:], "..."):
			g.i += 3
			return "..."
		case c == '"':
			from := g.i
			for g.i++; g.i < len(g.s) && g.s[g.i] != '"'; g.i++ {
				if g.s[g.i] == '\\' {
					g.i++
				}
			}
			g.i = min(g.i+1, len(g.s))
			return g.s[from:g.i]
		default:
			g.i++
			return string(c)
		}
	}
	return ""
}

func (g *graph) peek() string {
	at := g.i
	t := g.next()
	g.i = at
	return t
}

// skip passes over what is in parentheses, and directives.
func (g *graph) skip() {
	for {
		switch g.peek() {
		case "(":
			for depth := 0; ; {
				switch g.next() {
				case "(":
					depth++
				case ")":
					depth--
				case "":
					return
				}
				if depth == 0 {
					break
				}
			}
		case "@":
			g.next()
			g.next()
		default:
			return
		}
	}
}

// set reads what is between braces.
func (g *graph) set(depth int) (l []selection, ok bool) {
	if g.next() != "{" || depth > maxGraphDepth {
		return nil, false
	}
	for {
		t := g.next()
		switch {
		case t == "}":
			return l, true
		case t == "...":
			f := selection{spread: true}
			if t = g.peek(); t == "on" {
				g.next()
				g.next()
			} else if t != "{" && t != "@" {
				f.name = g.next()
			}
			g.skip()
			if g.peek() == "{" {
				if f.sub, ok = g.set(depth + 1); !ok {
					return nil, false
				}
			}
			l = append(l, f)
		case t == "" || !letter(t[0]):
			return nil, false
		default:
			f := selection{alias: t, name: t}
			if g.peek() == ":" {
				g.next()
				f.name = g.next()
			}
			g.skip()
			if g.peek() == "{" {
				if f.sub, ok = g.set(depth + 1); !ok {
					return nil, false
				}
			}
			l = append(l, f)
		}
	}
}

// chosen answers the question ask from data. ok is whether it could be read.
func chosen(ask string, data O) (out O, ok bool) {
	if len(ask) > maxGraph {
		return nil, false
	}
	g := &graph{s: ask, parts: map[string][]selection{}, left: maxGraphOut}
	var first []selection
	for {
		switch t := g.next(); t {
		case "":
			if first == nil {
				return nil, false
			}
			return g.take(first, data, 0), true
		case "fragment":
			name := g.next()
			for t := g.peek(); t != "{" && t != ""; t = g.peek() {
				g.next()
			}
			if g.parts[name], ok = g.set(0); !ok {
				return nil, false
			}
		case "query", "mutation", "subscription", "{":
			if t == "{" {
				g.i--
			}
			for t := g.peek(); t != "{" && t != ""; t = g.peek() {
				if g.skip(); g.peek() == t {
					g.next()
				}
			}
			l, ok := g.set(0)
			if !ok {
				return nil, false
			}
			if first == nil {
				first = l
			}
		default:
			return nil, false
		}
	}
}

func (g *graph) take(l []selection, data O, depth int) O {
	out := O{}
	for _, f := range l {
		if g.left--; g.left < 0 || depth > maxGraphDepth {
			return out
		}
		if f.spread {
			sub := f.sub
			if f.name != "" {
				sub = g.parts[f.name]
			}
			for i, x := 0, g.take(sub, data, depth+1); i+1 < len(x); i += 2 {
				if k, _ := x[i].(string); !has(out, k) {
					out = append(out, k, x[i+1])
				}
			}
			continue
		}
		out = append(out, f.alias, g.part(f, data.Get(f.name), depth))
	}
	return out
}

func (g *graph) part(f selection, v any, depth int) any {
	switch x := v.(type) {
	case O:
		return g.take(f.sub, x, depth+1)
	case A:
		if f.sub == nil {
			return x
		}
		l := A{}
		for _, y := range x {
			l = append(l, g.part(f, y, depth))
		}
		return l
	}
	return v
}

func has(o O, k string) bool {
	for i := 0; i+1 < len(o); i += 2 {
		if o[i] == k {
			return true
		}
	}
	return false
}
