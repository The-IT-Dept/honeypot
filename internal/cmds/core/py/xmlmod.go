package py

import (
	"encoding/binary"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// This file is pyexpat, with a parser of XML that finds the same mistakes at the same places as expat does. It never
// opens what a document refers to.

// The numbers of expat's errors, and their texts.
var xmlErrors = strings.Split("|out of memory|syntax error|no element found|not well-formed (invalid token)|unclosed token|partial character|mismatched tag|duplicate attribute|junk after document element|illegal parameter entity reference|undefined entity|recursive entity reference|asynchronous entity|reference to invalid character number|reference to binary entity|reference to external entity in attribute|XML or text declaration not at start of entity|unknown encoding|encoding specified in XML declaration is incorrect|unclosed CDATA section|error in processing external entity reference|document is not standalone|unexpected parser state - please send a bug report|entity declared in parameter entity|requested feature requires XML_DTD support in Expat|cannot change setting once parsing has begun|unbound prefix|must not undeclare prefix|incomplete markup in parameter entity|XML declaration not well-formed|text declaration not well-formed|illegal character(s) in public id|parser suspended|parser not suspended|parsing aborted|parsing finished|cannot suspend in external parameter entity|reserved prefix (xml) must not be undeclared or bound to another namespace name|reserved prefix (xmlns) must not be declared or undeclared|prefix must not be bound to one of the reserved namespace names|invalid argument|a successful prior call to function XML_GetBuffer is required|limit on input amplification factor (from DTD and entities) breached", "|")

const xmlNames = "NO_MEMORY SYNTAX NO_ELEMENTS INVALID_TOKEN UNCLOSED_TOKEN PARTIAL_CHAR TAG_MISMATCH DUPLICATE_ATTRIBUTE JUNK_AFTER_DOC_ELEMENT PARAM_ENTITY_REF UNDEFINED_ENTITY RECURSIVE_ENTITY_REF ASYNC_ENTITY BAD_CHAR_REF BINARY_ENTITY_REF ATTRIBUTE_EXTERNAL_ENTITY_REF MISPLACED_XML_PI UNKNOWN_ENCODING INCORRECT_ENCODING UNCLOSED_CDATA_SECTION EXTERNAL_ENTITY_HANDLING NOT_STANDALONE UNEXPECTED_STATE ENTITY_DECLARED_IN_PE FEATURE_REQUIRES_XML_DTD CANT_CHANGE_FEATURE_ONCE_PARSING UNBOUND_PREFIX UNDECLARING_PREFIX INCOMPLETE_PE XML_DECL TEXT_DECL PUBLICID SUSPENDED NOT_SUSPENDED ABORTED FINISHED SUSPEND_PE RESERVED_PREFIX_XML RESERVED_PREFIX_XMLNS RESERVED_NAMESPACE_URI INVALID_ARGUMENT NO_BUFFER AMPLIFICATION_LIMIT_BREACH"

type xmlParser struct {
	sep      Value // between a namespace and a name, or nil
	attrs    *Dict // the handlers and settings
	raw      []byte
	s        string // what is not read yet
	at       int
	line     int // of at
	start    int // of that line, relative to s
	begun    bool
	coded    bool
	final    bool
	stack    []string
	spaces   []map[string]string
	root     bool
	entities map[string]string
	grown    int
	text     string
	code     int
	err      [2]int
}

type xmlError struct{ code, at int }

var (
	xmlT      = newType("pyexpat.xmlparser")
	expatErrT = excType("xml.parsers.expat.ExpatError", ExceptionT)
)

func (*xmlParser) pyType() *Type { return xmlT }
func (p *xmlParser) weight(w *weigher) int {
	w.add(p.attrs)
	n := len(p.s) + cap(p.raw) + len(p.text) + 512 + 200*(len(p.stack)+len(p.entities))
	for _, s := range p.entities {
		n += len(s)
	}
	return n
}

func (p *xmlParser) call(t *Thread, name string, a ...Value) bool {
	if name != "CharacterData" {
		p.flush(t)
	}
	f, ok := p.attrs.Str(t.cat(name, "Handler"))
	if !ok || f == None {
		return false
	}
	t.call(f, a, nil)
	return true
}

func (p *xmlParser) flush(t *Thread) {
	if s := p.text; s != "" {
		p.text = ""
		p.call(t, "CharacterData", s)
	}
}

func (p *xmlParser) chars(t *Thread, s string) {
	if s == "" {
		return
	}
	if b, ok := p.attrs.Str("buffer_text"); ok && t.truth(b) {
		if p.text = t.cat(p.text, s); len(p.text) > 8192 {
			p.flush(t)
		}
		return
	}
	for s != "" { // as expat hands it over
		n := strings.IndexByte(s, '\n')
		switch n {
		case -1:
			n = len(s)
		case 0:
			n = 1
		}
		if !p.call(t, "CharacterData", s[:n]) {
			p.rest(t, s[:n])
		}
		s = s[n:]
	}
}

// rest is for what no handler took.
func (p *xmlParser) rest(t *Thread, s string) {
	if !p.call(t, "DefaultExpand", s) {
		p.call(t, "Default", s)
	}
}

func (p *xmlParser) fail(code, at int) { panic(xmlError{code, at}) }

func xmlName(s string) int {
	for i, r := range s {
		if r == '_' || r == ':' || unicode.IsLetter(r) || i > 0 && (r == '-' || r == '.' || r == 0xb7 || unicode.IsDigit(r) || unicode.IsMark(r)) {
			continue
		}
		return i
	}
	return len(s)
}

func xmlSpace(s string) int { return len(s) - len(strings.TrimLeft(s, " \t\r\n")) }

// expand replaces the references in s, which is at the place at of the document, or of an entity.
func (p *xmlParser) expand(t *Thread, s string, at int, attr bool, inside []string) string {
	b := t.text()
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == '&':
			j := strings.IndexByte(s[i:], ';')
			n := 0
			if strings.HasPrefix(s[i:], "&#") {
				for n = 2; i+n < len(s) && (s[i+n] == 'x' && n == 2 || strings.IndexByte("0123456789abcdefABCDEF", s[i+n]) >= 0); n++ {
				}
			} else {
				n = 1 + xmlName(s[i+1:])
			}
			if n != j || n == 1 {
				p.fail(4, at+i+n)
			}
			name := s[i+1 : i+j]
			if name[0] == '#' {
				base, num := 10, name[1:]
				if strings.HasPrefix(num, "x") {
					base, num = 16, num[1:]
				}
				r, err := strconv.ParseUint(num, base, 32)
				if err != nil || r > 0x10ffff || r >= 0xd800 && r < 0xe000 || r < 32 && r != 9 && r != 10 && r != 13 || r&0xfffe == 0xfffe {
					p.fail(14, at+i)
				}
				b.char(rune(r))
			} else {
				v, ok := map[string]string{"lt": "<", "gt": ">", "amp": "&", "quot": `"`, "apos": "'"}[name]
				if !ok {
					if v, ok = p.entities[name]; !ok {
						p.fail(11, at+i)
					}
					for _, o := range inside {
						if o == name {
							p.fail(12, at+i)
						}
					}
					if p.grown += len(v); p.grown > 1<<20 || len(inside) > 100 { // a billion laughs
						p.fail(43, at+i)
					}
					v = p.expand(t, v, at+i-len(v), attr, push(t, inside[:len(inside):len(inside)], name))
				}
				b.add(v)
			}
			i += j + 1
		case attr && c == '<':
			p.fail(4, at+i)
		case attr && (c == '\n' || c == '\t'):
			b.put(' ')
			i++
		default:
			b.put(c)
			i++
		}
	}
	return b.String()
}

func (p *xmlParser) bad(t *Thread, s string, at int) {
	for s := range t.chunks(s) {
		for i, r := range s {
			if r < 32 && r != '\t' && r != '\n' && r != '\r' || r == 0xfffe || r == 0xffff || r == utf8.RuneError && !strings.HasPrefix(s[i:], "\ufffd") {
				p.fail(4, at+i)
			}
		}
		at += len(s)
	}
}

// named gives a name its namespace.
func (p *xmlParser) named(t *Thread, name string, attr bool, at int) string {
	if p.sep == nil {
		return name
	}
	pre, local, ok := strings.Cut(name, ":")
	if !ok {
		if attr {
			return name
		}
		pre, local = "", name
	}
	if pre == "xml" {
		return t.cat("http://www.w3.org/XML/1998/namespace", p.sep.(string), local)
	}
	for i := len(p.spaces) - 1; i >= 0; i-- {
		if u, ok := p.spaces[i][pre]; ok {
			if u == "" {
				return local
			}
			return t.cat(u, p.sep.(string), local)
		}
	}
	if pre != "" {
		p.fail(27, at)
	}
	return local
}

// tag reads a start tag, whose text is s without the brackets.
func (p *xmlParser) tag(t *Thread, s string, at int) {
	empty := strings.HasSuffix(s, "/")
	full := s
	s = strings.TrimSuffix(s, "/")
	n := xmlName(s)
	if n == 0 {
		p.fail(4, at+1)
	}
	name := s[:n]
	var keys, vals []string
	seen := map[string]bool{}
	for i := n; i < len(s); {
		w := xmlSpace(s[i:])
		if i += w; i == len(s) {
			break
		}
		k := xmlName(s[i:])
		if w == 0 || k == 0 {
			p.fail(4, at+1+i)
		}
		key := s[i : i+k]
		from := i
		i += k
		i += xmlSpace(s[i:])
		if i >= len(s) || s[i] != '=' {
			p.fail(4, at+1+i)
		}
		i++
		i += xmlSpace(s[i:])
		if i >= len(s) || s[i] != '"' && s[i] != '\'' {
			p.fail(4, at+1+i)
		}
		e := strings.IndexByte(s[i+1:], s[i])
		if e < 0 {
			p.fail(4, at+1+len(full))
		}
		if seen[key] {
			p.fail(8, at+1+from)
		}
		t.charge(60)
		seen[key] = true
		keys, vals = push(t, keys, key), push(t, vals, p.expand(t, s[i+1:i+1+e], at+2+i, true, nil))
		i += e + 2
	}
	space := map[string]string{}
	var fresh []string
	list := &List{}
	d := NewDict()
	if p.sep != nil {
		for i, k := range keys {
			if pre, ok := strings.CutPrefix(k, "xmlns"); ok && (pre == "" || pre[0] == ':') {
				pre = strings.TrimPrefix(pre, ":")
				if vals[i] == "" && pre != "" {
					p.fail(28, at)
				}
				space[pre] = vals[i]
				fresh = push(t, fresh, pre)
			}
		}
	}
	p.spaces = append(p.spaces, space)
	for i, k := range keys {
		if p.sep != nil && (k == "xmlns" || strings.HasPrefix(k, "xmlns:")) {
			continue
		}
		k = p.named(t, k, true, at)
		list.l = t.push(list.l, k, vals[i])
		d.SetStr(k, vals[i])
	}
	for _, pre := range fresh {
		p.call(t, "StartNamespaceDecl", orStr(pre), orStr(space[pre]))
	}
	full = p.named(t, name, false, at)
	arg := Value(d)
	if o, ok := p.attrs.Str("ordered_attributes"); ok && t.truth(o) {
		arg = list
	}
	p.stack = append(p.stack, name)
	p.root = true
	if !p.call(t, "StartElement", full, arg) {
		p.rest(t, t.cat("<", s, ">"))
	}
	if empty {
		p.end(t, name, at)
	}
}

func orStr(s string) Value {
	if s == "" {
		return None
	}
	return s
}

func (p *xmlParser) end(t *Thread, name string, at int) {
	if len(p.stack) == 0 || p.stack[len(p.stack)-1] != name {
		p.fail(7, at+2)
	}
	full := p.named(t, name, false, at)
	if !p.call(t, "EndElement", full) {
		p.rest(t, t.cat("</", name, ">"))
	}
	for k := range p.spaces[len(p.spaces)-1] {
		p.call(t, "EndNamespaceDecl", orStr(k))
	}
	p.stack, p.spaces = p.stack[:len(p.stack)-1], p.spaces[:len(p.spaces)-1]
}

// tagEnd is where a tag that begins at the start of s ends, or -1.
func tagEnd(s string) int {
	q := byte(0)
	for i := 1; i < len(s); i++ {
		switch c := s[i]; {
		case q != 0:
			switch c {
			case q:
				q = 0
			case '<':
				return i
			}
		case c == '"' || c == '\'':
			q = c
		case c == '>':
			return i
		case c == '<':
			return i
		}
	}
	return -1
}

// step reads one thing at p.at, and reports whether there was all of it.
func (p *xmlParser) step(t *Thread) bool {
	s, at := p.s[p.at:], p.at
	until := func(end string, from int) (int, bool) {
		i := strings.Index(s[min(from, len(s)):], end)
		if i < 0 {
			if p.final {
				p.bad(t, s, at)
				p.fail(map[bool]int{true: 20, false: 5}[end == "]]>"], at)
			}
			return 0, false
		}
		p.bad(t, s[:from+i], at)
		return from + i, true
	}
	starts := func(x string) (is, wait bool) {
		return strings.HasPrefix(s, x), !p.final && len(s) < len(x) && strings.HasPrefix(x, s)
	}
	if s[0] != '<' {
		i := strings.IndexByte(s, '<')
		if i < 0 {
			i = len(s)
			if !p.final {
				if j := strings.LastIndexByte(s, '&'); j >= 0 && !strings.Contains(s[j:], ";") {
					i = j
				} else if strings.HasSuffix(s, "]") {
					i -= 2
				}
				if i <= 0 {
					return false
				}
			}
		}
		s = s[:i]
		if len(p.stack) == 0 {
			if w := xmlSpace(s); w < len(s) {
				p.bad(t, s[w:], at+w)
				p.fail(map[bool]int{true: 9, false: 2}[p.root], at+w)
			}
			p.rest(t, s)
			p.at += i
			return true
		}
		p.bad(t, s, at)
		if j := strings.Index(s, "]]>"); j >= 0 {
			p.fail(4, at+j+2)
		}
		x := p.expand(t, s, at, false, nil)
		p.at += i
		p.chars(t, x)
		return true
	}
	for _, x := range []string{"<!--", "<![CDATA[", "<!DOCTYPE", "<?", "</"} {
		is, wait := starts(x)
		if wait {
			return false
		}
		if !is {
			continue
		}
		switch x {
		case "<!--":
			i, ok := until("--", 4)
			if !ok {
				return false
			}
			if len(s) < i+3 {
				if p.final {
					p.fail(5, at)
				}
				return false
			}
			if s[i+2] != '>' {
				p.fail(4, at+i+2)
			}
			p.at += i + 3
			if !p.call(t, "Comment", s[4:i]) {
				p.rest(t, s[:i+3])
			}
		case "<![CDATA[":
			if len(p.stack) == 0 {
				p.fail(map[bool]int{true: 9, false: 2}[p.root], at)
			}
			i, ok := until("]]>", 9)
			if !ok {
				return false
			}
			p.call(t, "StartCdataSection")
			p.at += i + 3
			p.chars(t, s[9:i])
			p.call(t, "EndCdataSection")
		case "<!DOCTYPE":
			if p.root {
				p.fail(9, at)
			}
			return p.doctype(t, s, at)
		case "<?":
			i, ok := until("?>", 2)
			if !ok {
				return false
			}
			n := xmlName(s[2:i])
			if n == 0 {
				p.fail(4, at+2)
			}
			target, data := s[2:2+n], strings.TrimLeft(s[2+n:i], " \t\r\n")
			if strings.EqualFold(target, "xml") {
				if at != 0 || p.begun {
					p.fail(17, at)
				}
				p.declared(t, data, at)
			} else if !p.call(t, "ProcessingInstruction", target, data) {
				p.rest(t, s[:i+2])
			}
			p.at += i + 2
		case "</":
			if len(p.stack) == 0 {
				p.fail(4, at+1)
			}
			i, ok := until(">", 2)
			if !ok {
				return false
			}
			n := xmlName(s[2:i])
			if n == 0 || xmlSpace(s[2+n:i]) != i-2-n {
				p.fail(4, at+2+n)
			}
			p.at += i + 1
			p.end(t, s[2:2+n], at)
		}
		p.begun = true
		return true
	}
	if len(s) == 1 && !p.final {
		return false
	}
	if len(s) > 1 && s[1] != '!' {
		if r, _ := utf8.DecodeRuneInString(s[1:]); r != '_' && r != ':' && !unicode.IsLetter(r) {
			p.fail(4, at+1)
		}
	}
	i := tagEnd(s)
	if i < 0 {
		if !p.final {
			return false
		}
		p.bad(t, s, at)
		p.fail(5, at)
	}
	if s[i] == '<' {
		p.fail(4, at+i)
	}
	p.bad(t, s[:i], at)
	if len(p.stack) == 0 && p.root {
		p.fail(9, at)
	}
	if len(p.stack) > 5000 {
		p.fail(1, at)
	}
	p.at += i + 1
	p.begun = true
	p.tag(t, s[1:i], at)
	return true
}

// declared reads <?xml …?>.
func (p *xmlParser) declared(t *Thread, s string, at int) {
	v := map[string]Value{"version": None, "encoding": None, "standalone": None}
	for s = strings.TrimSpace(s); s != ""; {
		k, rest, ok := strings.Cut(s, "=")
		k, rest = strings.TrimSpace(k), strings.TrimLeft(rest, " \t\r\n")
		if _, known := v[k]; !ok || !known || rest == "" || rest[0] != '"' && rest[0] != '\'' {
			p.fail(30, at+6)
		}
		e := strings.IndexByte(rest[1:], rest[0])
		if e < 0 {
			p.fail(30, at+6)
		}
		v[k], s = rest[1:1+e], strings.TrimSpace(rest[e+2:])
	}
	if v["version"] == None {
		p.fail(30, at+6)
	}
	alone := int64(-1)
	if s, ok := v["standalone"].(string); ok {
		alone = map[bool]int64{true: 1, false: 0}[s == "yes"]
	}
	p.call(t, "XmlDecl", v["version"], v["encoding"], alone)
}

// doctype reads the document type with the entities it declares.
func (p *xmlParser) doctype(t *Thread, s string, at int) bool {
	depth, end, q, open := 0, -1, byte(0), -1
	for i := 2; i < len(s) && end < 0; i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case strings.HasPrefix(s[i:], "<!--"):
			j := strings.Index(s[i+4:], "-->")
			if j < 0 {
				i = len(s)
				break
			}
			i += j + 6
		case c == '"' || c == '\'':
			q = c
		case c == '[' && open < 0:
			open = i
			depth++
		case c == ']':
			depth--
		case c == '>' && depth == 0:
			end = i
		}
	}
	if end < 0 {
		if p.final {
			p.fail(5, at)
		}
		return false
	}
	head := s[9:end]
	body := ""
	if open > 0 {
		head = s[9:open]
		body = s[open+1 : strings.LastIndexByte(s[:end], ']')]
	}
	f := t.fields(head)
	if len(f) == 0 || xmlSpace(head) == 0 {
		p.fail(4, at+9)
	}
	quoted := func(s string) []string {
		var l []string
		for {
			i := strings.IndexAny(s, `"'`)
			if i < 0 {
				return l
			}
			j := strings.IndexByte(s[i+1:], s[i])
			if j < 0 {
				return l
			}
			l, s = push(t, l, s[i+1:i+1+j]), s[i+j+2:]
		}
	}
	ids := func(s string) (sys, pub Value) {
		l := quoted(s)
		switch {
		case strings.Contains(s, "PUBLIC") && len(l) > 1:
			return l[1], l[0]
		case strings.Contains(s, "SYSTEM") && len(l) > 0:
			return l[0], None
		}
		return None, None
	}
	sys, pub := ids(head)
	p.call(t, "StartDoctypeDecl", f[0], sys, pub, map[bool]int64{true: 1, false: 0}[open > 0])
	for {
		i := strings.Index(body, "<!ENTITY")
		if i < 0 {
			break
		}
		body = body[i+8:]
		w := strings.TrimLeft(body, " \t\r\n")
		param := strings.HasPrefix(w, "%")
		w = strings.TrimLeft(strings.TrimPrefix(w, "%"), " \t\r\n")
		n := xmlName(w)
		if n == 0 {
			break
		}
		e := tagEnd(t.cat("<", w))
		if e < 0 {
			break
		}
		name, def := w[:n], w[n:max(n, e-1)]
		sys, pub := ids(def)
		l := quoted(def)
		note := None
		if _, x, ok := strings.Cut(def, "NDATA"); ok {
			note = strings.TrimSpace(x)
		}
		val := None
		if sys == None && len(l) > 0 {
			val = l[0]
			if _, old := p.entities[name]; !param && !old && len(p.entities) < 1000 {
				p.entities[t.own(name)] = t.own(l[0])
			}
		} else if note != None && p.call(t, "UnparsedEntityDecl", name, None, sys, pub, note) {
			continue
		}
		p.call(t, "EntityDecl", name, param, val, None, sys, pub, note)
	}
	p.call(t, "EndDoctypeDecl")
	p.at += end + 1
	p.begun = true
	return true
}

// decode makes text of what came, in the encoding that the document says it has.
func (p *xmlParser) decode(t *Thread) {
	b := p.raw
	if len(b) < 4 && !p.final {
		return
	}
	if !p.coded {
		p.coded = true
		if len(b) > 1 && (b[0] == 0xff && b[1] == 0xfe || b[0] == 0xfe && b[1] == 0xff) {
			p.final = p.final || false
			var o binary.ByteOrder = binary.LittleEndian
			if b[0] == 0xfe {
				o = binary.BigEndian
			}
			u := some[uint16](t, len(b)/2)[:0]
			for i := 2; i+1 < len(b); i += 2 {
				u = push(t, u, o.Uint16(b[i:]))
			}
			p.s, p.raw = t.textOf(utf16.Decode(u)), nil
			return
		}
		b = t.octets(strings.TrimPrefix(t.copied(b), "\ufeff"))
		if i := strings.Index(t.copied(b[:min(len(b), 200)]), "?>"); i > 0 && strings.HasPrefix(t.copied(b), "<?xml") {
			if _, e, ok := strings.Cut(t.copied(b[:i]), "encoding="); ok && len(e) > 2 {
				e = t.changed(strings.Trim(t.fields(e)[0], `"'`), strings.ToLower)
				if e != "utf-8" && e != "utf8" && e != "us-ascii" {
					o := t.catch(func() { p.s = t.cat(p.s, t.str(t.method(Bytes(t.copied(b)), "decode", e))) }, LookupError, UnicodeError)
					if o != nil {
						p.fail(18, 30)
					}
					p.raw = nil
					return
				}
			}
		}
	}
	n := len(b)
	for i := 1; i <= 3 && i <= n && !p.final; i++ { // half a character waits for the rest
		if c := b[n-i]; c >= 0xc0 {
			if !utf8.FullRune(b[n-i:]) {
				n -= i
			}
			break
		}
	}
	p.s = t.cat(p.s, t.copied(b[:n]))
	p.raw = b[n:]
}

func (p *xmlParser) parse(t *Thread, b []byte, final bool) {
	if p.final {
		p.fail(36, p.at)
	}
	t.sized(len(p.s) + len(b))
	p.s, p.start = p.s[p.at:], p.start-p.at
	p.at = 0
	p.final = final
	p.raw = push(t, p.raw, b...)
	p.decode(t)
	if strings.Contains(p.s, "\r") {
		p.s = t.replaced(t.replaced(p.s, "\r\n", "\n", -1), "\r", "\n", -1)
	}
	for p.at < len(p.s) {
		t.step(20)
		from := p.at
		ok := p.step(t)
		if n := strings.Count(p.s[from:p.at], "\n"); n > 0 {
			p.line += n
			p.start = from + strings.LastIndexByte(p.s[from:p.at], '\n') + 1
		}
		if !ok {
			break
		}
	}
	if final {
		p.flush(t)
		if !p.root || len(p.stack) > 0 {
			p.fail(3, len(p.s))
		}
	}
}

func (p *xmlParser) place(at int) (line, col int) {
	line, start := p.line, p.start
	if at < p.at {
		line, start = p.line-strings.Count(p.s[max(0, at):p.at], "\n"), strings.LastIndexByte(p.s[:max(0, at)], '\n')+1
		if p.start < 0 && !strings.Contains(p.s[:max(0, at)], "\n") {
			start = p.start
		}
	} else if i := strings.LastIndexByte(p.s[p.at:min(at, len(p.s))], '\n'); i >= 0 {
		line, start = line+strings.Count(p.s[p.at:at], "\n"), p.at+i+1
	}
	if start < 0 {
		return line, at - start
	}
	return line, utf8.RuneCountInString(p.s[start:min(max(at, start), len(p.s))])
}

func init() {
	m := library("pyexpat", nil)
	m.set("EXPAT_VERSION", "expat_2.6.1")
	m.set("version_info", NewTuple(int64(2), int64(6), int64(1)))
	m.set("native_encoding", "UTF-8")
	m.set("features", NewList(NewTuple("sizeof(XML_Char)", int64(1)), NewTuple("sizeof(XML_LChar)", int64(1)), NewTuple("XML_DTD", int64(0)), NewTuple("XML_CONTEXT_BYTES", int64(1024)), NewTuple("XML_NS", int64(0)), NewTuple("XML_GE", int64(0))))
	m.set("XMLParserType", xmlT)
	m.set("ExpatError", expatErrT)
	m.set("error", expatErrT)
	m.fn("ErrorString", "code, /", func(t *Thread, a []Value) Value {
		if n := t.index(a[0]); n > 0 && n < int64(len(xmlErrors)) {
			return xmlErrors[n]
		}
		return None
	})
	sub := NewDict()
	codes, messages := NewDict(), NewDict()
	for i, s := range strings.Fields(xmlNames) {
		sub.SetStr("XML_ERROR_"+s, xmlErrors[i+1])
		codes.SetStr(xmlErrors[i+1], int64(i+1))
		messages.put(int64(i+1), int64(i+1), xmlErrors[i+1])
	}
	sub.SetStr("codes", codes)
	sub.SetStr("messages", messages)
	sub.SetStr("__name__", "pyexpat.errors")
	m.set("errors", &Module{d: sub})
	model := &native{d: NewDict()}
	model.constants("pyexpat.model")
	model.set("__name__", "pyexpat.model")
	m.set("model", &Module{d: model.d})

	m.fn("ParserCreate", "encoding=, namespace_separator=, intern=", func(t *Thread, a []Value) Value {
		p := &xmlParser{line: 1, attrs: NewDict(), entities: map[string]string{}}
		if a[1] != nil && a[1] != None {
			s, ok := a[1].(string)
			if !ok || len(s) > 1 {
				t.raise(ValueError, "namespace_separator must be at most one character, omitted, or None")
			}
			p.sep = s
		}
		p.attrs.SetStr("intern", NewDict())
		return p
	})
	c := xmlT
	of := func(v Value) *xmlParser { return v.(*xmlParser) }
	parse := func(t *Thread, p *xmlParser, b []byte, final bool) Value {
		defer func() {
			switch e := recover().(type) {
			case nil:
			case xmlError:
				line, col := p.place(e.at)
				o := newExc(expatErrT, t.cat(xmlErrors[e.code], t.sprintf(": line %d, column %d", line, col)))
				p.code, p.err = e.code, [2]int{line, col}
				o.dict.SetStr("code", int64(e.code))
				o.dict.SetStr("offset", int64(col))
				o.dict.SetStr("lineno", int64(line))
				t.throw(o)
			default:
				panic(e)
			}
		}()
		p.parse(t, b, final)
		return int64(1)
	}
	c.def("Parse", "data, isfinal=, /", func(t *Thread, a []Value) Value {
		b, ok := []byte(nil), false
		if s, is := base(a[1]).(string); is {
			b, ok = t.octets(s), true
			of(a[0]).coded = true
		}
		if !ok {
			b = t.bytesOf(a[1])
		}
		return parse(t, of(a[0]), b, a[2] != nil && t.truth(a[2]))
	})
	c.def("ParseFile", "file, /", func(t *Thread, a []Value) Value {
		for {
			b := t.bytesOf(t.method(a[1], "read", int64(2048)))
			if len(b) == 0 {
				return parse(t, of(a[0]), nil, true)
			}
			parse(t, of(a[0]), b, false)
		}
	})
	for _, s := range []string{"SetBase", "GetBase", "UseForeignDTD", "SetParamEntityParsing", "SetReparseDeferralEnabled", "GetInputContext", "ExternalEntityParserCreate"} {
		c.def(s, "*args", func(*Thread, []Value) Value { return None })
	}
	c.def("GetReparseDeferralEnabled", "", func(*Thread, []Value) Value { return false })
	for _, s := range []string{"StartElement", "EndElement", "ProcessingInstruction", "CharacterData", "UnparsedEntityDecl", "NotationDecl", "StartNamespaceDecl", "EndNamespaceDecl", "Comment", "StartCdataSection", "EndCdataSection", "Default", "DefaultExpand", "NotStandalone", "ExternalEntityRef", "StartDoctypeDecl", "EndDoctypeDecl", "EntityDecl", "XmlDecl", "ElementDecl", "AttlistDecl", "SkippedEntity"} {
		key := s + "Handler"
		name := key
		if s == "DefaultExpand" {
			name = "DefaultHandlerExpand"
		}
		c.attr(name, func(_ *Thread, v Value) Value {
			if f, ok := of(v).attrs.Str(key); ok {
				return f
			}
			return None
		}).set = func(_ *Thread, v, f Value) { of(v).attrs.SetStr(key, f) }
	}
	for s, d := range map[string]Value{"buffer_text": false, "ordered_attributes": false, "specified_attributes": false, "namespace_prefixes": false, "buffer_size": int64(8192), "intern": None, "buffer_used": int64(0)} {
		c.attr(s, func(_ *Thread, v Value) Value {
			if f, ok := of(v).attrs.Str(s); ok {
				return f
			}
			return d
		}).set = func(_ *Thread, v, f Value) { of(v).attrs.SetStr(s, f) }
	}
	for s, f := range map[string]func(p *xmlParser) int{
		"CurrentLineNumber":   func(p *xmlParser) int { l, _ := p.place(p.at); return l },
		"CurrentColumnNumber": func(p *xmlParser) int { _, c := p.place(p.at); return c },
		"CurrentByteIndex":    func(p *xmlParser) int { return p.at },
		"ErrorCode":           func(p *xmlParser) int { return p.code },
		"ErrorLineNumber":     func(p *xmlParser) int { return p.err[0] },
		"ErrorColumnNumber":   func(p *xmlParser) int { return p.err[1] },
		"ErrorByteIndex":      func(p *xmlParser) int { return p.at },
	} {
		c.attr(s, func(_ *Thread, v Value) Value { return int64(f(of(v))) })
	}
}
