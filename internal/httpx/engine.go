package httpx

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Fault is what a server finds wrong with a request.
type Fault struct {
	Code          int
	Words         string // of the parser, if it has any
	Before, After string // the line the mistake is in, up to it and from there on
}

// Engine is how one of the programs that products are built on reads the head of a request, as far as a client can
// tell: what it refuses, how soon, and with which answer. testdata/engines-golden.txt has what the real ones said.
type Engine struct {
	// part judges the start of the first line before its end has come, line all of it, field one that follows, and end
	// the whole head. Each is nil where the program waits for more.
	part  func(b []byte) *Fault
	line  func(l []byte, crlf bool) *Fault
	field func(l []byte, crlf bool, h *head) *Fault
	end   func(h *head) *Fault
	blank int  // how many empty lines before a request are passed over
	most  int  // the largest head
	whole bool // an absolute URL is a path to it
	// Refuse is the whole answer to a request that is refused: "" to hang up without a word. {date} is the time.
	Refuse func(Fault) string
	// Late lets the handler answer a request whose body cannot be read, as Go does, which reads it when it is asked to.
	Late bool
	// Star leaves "PRI *" to the handler where net/http does, as Caddy has no ServeMux that would refuse it.
	Star bool
	// Two is a server that takes HTTP/2.0 on a request line, and answers in kind if Same is set. Any takes whatever is
	// not HTTP/1.0 for HTTP/1.1.
	Two, Same, Any bool
}

// With returns the engine with its answer.
func (e Engine) With(refuse func(Fault) string) *Engine { e.Refuse = refuse; return &e }

var (
	// Go is net/http, which leaves most to http.ReadRequest: it is the same code here.
	Go = Engine{most: 1 << 20, end: goEnd, Late: true}
	// LLHTTP is the parser of Node.js, aiohttp and uvicorn with httptools.
	LLHTTP = Engine{most: 4 * maxHead, part: llhttpMethod, line: llhttpLine, field: llhttpField, end: uvicornEnd, blank: 100, Two: true}
	// Node wants a host, and has no use for CONNECT.
	Node = Engine{most: 16 << 10, part: llhttpMethod, line: llhttpLine, field: llhttpField, end: nodeEnd, blank: 100, Two: true}
	// Aiohttp is short of patience with long lines.
	Aiohttp = Engine{most: 2 * maxHead, part: llhttpMethod, line: func(l []byte, crlf bool) *Fault {
		if f, _, _ := bytes.Cut(l[min(len(l), bytes.IndexByte(l, ' ')+1):], []byte(" ")); len(f) > 8190 {
			return &Fault{Code: http.StatusRequestURITooLong, Words: "Status line is too long", Before: string(f)}
		}
		return llhttpLine(l, crlf)
	}, field: func(l []byte, crlf bool, h *head) *Fault {
		if _, v, _ := bytes.Cut(l, []byte(":")); len(bytes.TrimSpace(v)) > 8190 {
			return &Fault{Code: http.StatusRequestURITooLong, Words: "Header value is too long", Before: string(bytes.TrimSpace(v))}
		}
		return llhttpField(l, crlf, h)
	}, end: llhttpEnd, blank: 100, Two: true, Same: true}
	// H11 is uvicorn without httptools.
	H11 = Engine{most: 2 * maxHead, whole: true, part: h11Part, end: h11End, Two: true, Any: true}
	// Tornado is Jupyter's server.
	Tornado = Engine{most: maxHead, whole: true, end: tornadoEnd, blank: 1}
)

// read takes in a head as far as the engine goes on reading.
func (e *Engine) read(br *bufio.Reader) *head {
	h, empty := &head{star: e.Star}, 0
	for first := true; ; {
		if first && e.part != nil {
			_, _ = br.Peek(1)
			b, _ := br.Peek(br.Buffered())
			if h.fault = e.part(bytes.TrimLeft(b, "\r\n")); h.fault != nil && len(bytes.TrimLeft(b, "\r\n")) > 0 {
				h.raw = append(h.raw, b...)
				return h
			}
			h.fault = nil
		}
		start := len(h.raw)
		for {
			l, err := br.ReadSlice('\n')
			h.raw = append(h.raw, l...)
			if err == nil {
				break
			}
			if len(h.raw) > e.most {
				h.fault = e.tooLong(h.raw[start:], first)
				return h
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				h.gone = true
				if e.Late {
					h.short(err, first)
				}
				return h
			}
		}
		l, crlf := bytes.CutSuffix(h.raw[start:], []byte("\r\n"))
		l = bytes.TrimSuffix(l, []byte("\n"))
		switch {
		case len(h.raw) > e.most:
			h.fault = e.tooLong(l, first)
		case first && len(l) == 0 && empty < e.blank:
			empty++
			continue
		case first:
			first, h.first = false, string(l)
			if len(l) == 0 && !e.Late {
				h.fault = bad("", "", "")
			} else if e.line != nil {
				if h.fault = e.line(l, crlf); h.fault != nil && !crlf {
					more, _ := br.Peek(br.Buffered())
					more, _, _ = bytes.Cut(more, []byte("\r\n"))
					h.fault.After += string(more)
				}
			} else if b := bytes.Split(l, []byte(" ")); e.Late && (len(b) < 3 || !bytes.HasPrefix(b[len(b)-1], []byte("HTTP/"))) {
				h.fault = &Fault{Code: http.StatusBadRequest}
			}
		case len(l) == 0:
			h.line = true
			if e.end != nil {
				h.fault = e.end(h)
			}
			if h.fault == nil && !e.Late {
				h.text = e.readable(h)
			}
			return h
		default:
			if e.field != nil {
				h.fault = e.field(l, crlf, h)
			}
			name, v, ok := strings.Cut(string(l), ":")
			if !ok || l[0] == ' ' || l[0] == '\t' {
				name = "\x00" + string(l) // no header, which end judges
			}
			h.fields = append(h.fields, [2]string{strings.ToLower(name), strings.Trim(v, " \t")})
		}
		if h.fault != nil {
			return h
		}
	}
}

// short is a head that ends too soon, as net/http takes it: what there is of the first line is a line to it, and is
// judged at once. The rest is a bad request of a client that has left, and no request at all of one that is slow.
func (h *head) short(err error, first bool) {
	b := bytes.TrimSuffix(h.raw, []byte("\r"))
	f := bytes.Split(b, []byte(" "))
	slow := net.Error(nil)
	switch {
	case len(b) == 0:
	case first && (len(f) < 3 || !bytes.HasPrefix(f[len(f)-1], []byte("HTTP/"))), !errors.As(err, &slow):
		h.gone, h.cut, h.fault = false, true, bad("", "", "")
	}
}

func (e *Engine) tooLong(l []byte, first bool) *Fault {
	f := &Fault{Code: http.StatusRequestHeaderFieldsTooLarge, Words: "Header value is too long", Before: string(l)}
	if e.Late { // it does not say which
		f.Words = ""
	} else if first {
		f.Words = "Status line is too long"
	}
	return f
}

// readable is a head that the engine takes as net/http takes one, which is stricter: about escapes in the target, a
// second host, and how a body may be coded.
func (e *Engine) readable(h *head) []byte {
	f := strings.Fields(h.first)
	if len(f) != 3 {
		return nil
	}
	if f[0] != http.MethodConnect && f[1] != "*" {
		f[1] = badEscape.ReplaceAllStringFunc(f[1], func(s string) string {
			if len(s) == 1 {
				return "%25"
			}
			return s
		})
		if f[1][0] != '/' && (e.whole || !strings.Contains(f[1], "://")) {
			f[1] = "/" + f[1]
		}
	}
	b, hosts := []byte(strings.Join(f, " ")), 0
	for _, x := range h.fields {
		switch {
		case x[0][0] == 0: // the rest of the one before
			b = append(b, x[0][1:]...)
			continue
		case x[0] == "host":
			if hosts++; hosts > 1 {
				continue
			}
		case x[0] == "transfer-encoding":
			x[1] = "chunked"
		}
		b = append(b, "\r\n"+x[0]+": "+x[1]...)
	}
	return append(b, "\r\n\r\n"...)
}

var badEscape = regexp.MustCompile(`%([0-9a-fA-F]{2})?`)

func bad(words, before, after string) *Fault {
	return &Fault{Code: http.StatusBadRequest, Words: words, Before: before, After: after}
}

func (h *head) values(name string) (l []string) {
	for _, f := range h.fields {
		if f[0] == name {
			l = append(l, f[1])
		}
	}
	return l
}

// goHost is what net/http allows in a Host header.
var goHost = regexp.MustCompile(`^[-!$%&'()*+,.0-9:;=A-Z\[\]_a-z~]*$`)

func goEnd(h *head) *Fault {
	f := strings.Split(h.first, " ")
	if len(f) != 3 {
		return bad("", "", "")
	}
	hosts := h.values("host")
	for _, x := range h.fields {
		if n := x[0]; n == "" || n[0] == 0 && !strings.HasPrefix(n, "\x00 ") && !strings.HasPrefix(n, "\x00\t") {
			return bad("", "", "")
		}
	}
	if h.first == "PRI * HTTP/2.0" {
		if len(hosts) == 1 && h.star { // no preface, but a request with an odd method
			h.text = bytes.Replace(h.raw, []byte("2.0"), []byte("1.1"), 1)
			return nil
		}
		return bad("preface", "", "")
	}
	major, minor, ok := http.ParseHTTPVersion(f[2])
	switch {
	case !ok || len(hosts) > 1:
		return bad("", "", "")
	case major != 1:
		return &Fault{Code: http.StatusHTTPVersionNotSupported, Words: "unsupported protocol version"}
	}
	if _, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(h.raw))); err != nil {
		if strings.HasPrefix(err.Error(), "unsupported transfer encoding") {
			return &Fault{Code: http.StatusNotImplemented, Words: "Unsupported transfer encoding"}
		}
		return bad("", "", "")
	}
	switch {
	case len(hosts) == 0 && major == 1 && minor > 0 && f[0] != http.MethodConnect:
		return bad("missing required Host header", "", "")
	case len(hosts) == 1 && !goHost.MatchString(hosts[0]):
		return bad("malformed Host header", "", "")
	}
	for _, x := range h.fields {
		if x[0][0] != 0 && !token(x[0]) {
			return bad("invalid header name", "", "")
		}
	}
	return nil
}

// token reports whether s is one, as RFC 9110 has it.
func token(s string) bool {
	return s != "" && !strings.ContainsFunc(s, func(c rune) bool {
		return !strings.ContainsRune("!#$%&'*+-.^_`|~0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ", c)
	})
}

// llhttpMethods are those it knows, RTSP's among them.
var llhttpMethods = strings.Fields("DELETE GET HEAD POST PUT CONNECT OPTIONS TRACE COPY LOCK MKCOL MOVE PROPFIND PROPPATCH SEARCH UNLOCK BIND REBIND UNBIND ACL REPORT MKACTIVITY CHECKOUT MERGE M-SEARCH NOTIFY SUBSCRIBE UNSUBSCRIBE PATCH PURGE MKCALENDAR LINK UNLINK SOURCE QUERY DESCRIBE ANNOUNCE SETUP PLAY PAUSE TEARDOWN GET_PARAMETER SET_PARAMETER REDIRECT RECORD FLUSH PRI")

// llhttpMethod reads the method, letter by letter.
func llhttpMethod(b []byte) *Fault {
	l, _, _ := strings.Cut(string(b), "\n")
	m, _, ended := strings.Cut(l, " ")
	same := 0
	for _, x := range llhttpMethods {
		n := 0
		for n < len(m) && n < len(x) && m[n] == x[n] {
			n++
		}
		if n == len(m) && (!ended || n == len(x)) && !strings.HasSuffix(m, "\r") {
			return nil
		}
		same = max(same, n)
	}
	words := "Invalid method encountered"
	if slices.Contains(llhttpMethods, m[:same]) {
		words = "Expected space after method"
	}
	return bad(words, l[:same], strings.TrimSuffix(l[same:], "\r"))
}

func llhttpLine(b []byte, crlf bool) *Fault {
	if f := llhttpMethod(append(slices.Clone(b), '\n')); f != nil {
		return f
	}
	l := string(b)
	method, rest, _ := strings.Cut(l, " ")
	url := len(l) - len(strings.TrimLeft(rest, " "))
	at := func(words string, i int) *Fault { return bad(words, l[:i], l[i:]) }
	end := url
	for end < len(l) && l[end] != ' ' {
		if l[end] <= 0x20 || l[end] >= 0x7f {
			return at("Invalid char in url path", end)
		}
		end++
	}
	target := l[url:end]
	switch {
	case target == "":
		return at("Invalid characters in url", end)
	case method == "CONNECT":
	case target[0] == '/' || target[0] == '*' || strings.Contains(target, "://"):
	default:
		return at("Invalid characters in url", min(end+1, len(l)))
	}
	if end == len(l) { // HTTP/0.9
		return nil
	}
	for end < len(l) && l[end] == ' ' {
		end++
	}
	v := l[end:]
	for _, p := range []string{"HTTP/", "RTSP/", "ICE/"} {
		if strings.HasPrefix(v, p) {
			end += len(p)
			v = v[len(p):]
			break
		}
	}
	switch {
	case v == l[end:] && !strings.HasSuffix(l[:end], "/"), len(v) == 0:
		n := 0
		for n < len(v) && n < 5 && v[n] == "HTTP/"[n] {
			n++
		}
		return at("Expected HTTP/, RTSP/ or ICE/", end+n)
	case !digit(v[0]):
		return at("Invalid major version", end)
	case len(v) < 2 || v[1] != '.':
		return at("Expected dot", end+1)
	case len(v) < 3 || !digit(v[2]):
		return at("Invalid minor version", end+2)
	case !slices.Contains([]string{"0.9", "1.0", "1.1", "2.0"}, v[:3]):
		return at("Invalid HTTP version", end+3)
	case len(v) > 3:
		return at("Expected CRLF after version", end+3)
	case !crlf:
		return bad("Expected CRLF after version", l+"\n", "") // with what has come after it
	}
	if method == "PRI" {
		return bad("Pause on PRI/Upgrade", "", "")
	}
	return nil
}

func llhttpField(b []byte, _ bool, h *head) *Fault {
	l := string(b)
	at := func(words string, i int) *Fault { return bad(words, l[:i], l[i:]) }
	if l[0] == ' ' || l[0] == '\t' {
		if len(h.fields) == 0 {
			return at("Unexpected space after start line", 1)
		}
		return at("Unexpected whitespace after header value", 0)
	}
	colon := strings.IndexByte(l, ':')
	for i := 0; i < len(l) && i != colon; i++ {
		if !token(l[i : i+1]) {
			return at("Invalid header token", i)
		}
	}
	if colon <= 0 {
		return at("Invalid header token", max(colon, len(l)*btoi(colon < 0)))
	}
	name, v := strings.ToLower(l[:colon]), strings.TrimSpace(l[colon+1:])
	from := len(l) - len(strings.TrimLeft(l[colon+1:], " \t"))
	switch name {
	case "content-length":
		if len(h.values(name)) > 0 {
			return at("Duplicate Content-Length", from)
		}
		if len(h.values("transfer-encoding")) > 0 {
			return at("Content-Length can't be present with Transfer-Encoding", colon+1)
		}
		n := uint64(0)
		for i := range v {
			d := uint64(v[i] - '0')
			if !digit(v[i]) {
				return at("Invalid character in Content-Length", from+i)
			}
			if n > (1<<64-1)/10 || n*10+d < d {
				return at("Content-Length overflow", from+i+1)
			}
			n = n*10 + d
		}
	case "transfer-encoding":
		if len(h.values("content-length")) > 0 {
			return at("Transfer-Encoding can't be present with Content-Length", colon+1)
		}
	}
	for i := colon + 1; i < len(l); i++ {
		if l[i] < 0x20 && l[i] != '\t' || l[i] == 0x7f {
			return at("Invalid header value char", i)
		}
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

func llhttpEnd(h *head) *Fault {
	if te := h.values("transfer-encoding"); len(te) > 0 && !strings.HasSuffix(strings.ToLower(te[len(te)-1]), "chunked") {
		return bad("Request has invalid `Transfer-Encoding`", "", "")
	}
	return nil
}

func uvicornEnd(h *head) *Fault {
	if f := strings.Fields(h.first); f[0] == http.MethodConnect || len(f[1]) >= maxHead {
		return bad("", "", "")
	}
	return llhttpEnd(h)
}

func nodeEnd(h *head) *Fault {
	switch {
	case strings.HasPrefix(h.first, "CONNECT "):
		return bad("hang up", "", "")
	case len(h.values("host")) == 0 && strings.HasSuffix(h.first, "HTTP/1.1"):
		return bad("no host", "", "")
	}
	return nil
}

// h11Part sees at once that a line cannot be a request, by its first byte.
func h11Part(b []byte) *Fault {
	if len(b) > 0 && b[0] < 0x21 {
		return bad("", "", "")
	}
	return nil
}

var (
	h11Line     = regexp.MustCompile(`^[-!#$%&'*+.^_` + "`" + `|~0-9a-zA-Z]+ [\x21-\x7e]+ HTTP/([0-9]\.[0-9])$`)
	tornadoLine = regexp.MustCompile(`^[-!#$%&'*+.^_` + "`" + `|~0-9a-zA-Z]+ [^\x00-\x20\x7f]+ HTTP/(1\.[0-9])$`)
	tornadoHost = regexp.MustCompile(`^(?:[-A-Za-z0-9._~!$&'()*+,;=%]*|\[[0-9a-fA-F:.]*\])(?::[0-9]*)?$`)
	digits      = regexp.MustCompile(`^[0-9]{1,20}$`)
)

// fieldsFine judges the names and values, and how the length of the body is given.
func (h *head) fieldsFine(folds bool) bool {
	for i, f := range h.fields {
		if folded, ok := strings.CutPrefix(f[0], "\x00"); ok {
			if folds && i > 0 && (folded[0] == ' ' || folded[0] == '\t') {
				continue
			}
			return false
		}
		if !token(f[0]) || strings.ContainsAny(f[1], "\x00\r\n") {
			return false
		}
	}
	for _, v := range h.values("content-length") {
		if !digits.MatchString(v) || v != h.values("content-length")[0] {
			return false
		}
	}
	te := h.values("transfer-encoding")
	return len(te) == 0 || len(te) == 1 && strings.EqualFold(te[0], "chunked")
}

func h11End(h *head) *Fault {
	m, hosts := h11Line.FindStringSubmatch(h.first), h.values("host")
	if m == nil || !h.fieldsFine(true) || len(hosts) > 1 || len(hosts) == 0 && m[1] == "1.1" {
		return bad("", "", "")
	}
	return nil
}

func tornadoEnd(h *head) *Fault {
	m, hosts := tornadoLine.FindStringSubmatch(h.first), h.values("host")
	switch {
	case m == nil, !h.fieldsFine(false), len(hosts) > 1, len(hosts) == 0 && m[1] != "1.0", len(hosts) == 1 && !tornadoHost.MatchString(hosts[0]):
		return bad("", "", "")
	case len(h.values("transfer-encoding")) > 0 && len(h.values("content-length")) > 0:
		return bad("", "", "")
	}
	return nil
}

// PyFault is a fault as Python shows it: the words, the line as bytes, and an arrow at the mistake.
func PyFault(f Fault) string {
	before, _, cut := strings.Cut(f.Before, "\x00")
	after := ""
	if !cut {
		after, _, _ = strings.Cut(f.After, "\x00") // it is a string of C
	}
	return f.Words + ":\n\n  " + PyBytes(before+after) + "\n  " + strings.Repeat(" ", len(PyBytes(before))-1) + "^"
}

// PyBytes writes s as Python writes bytes.
func PyBytes(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = '"'
	}
	b := []byte{'b', q}
	for i := range len(s) {
		switch c := s[i]; {
		case c == q || c == '\\':
			b = append(b, '\\', c)
		case c == '\n':
			b = append(b, `\n`...)
		case c == '\r':
			b = append(b, `\r`...)
		case c == '\t':
			b = append(b, `\t`...)
		case c < 0x20 || c >= 0x7f:
			b = append(b, `\x`...)
			b = append(b, strconv.FormatUint(uint64(c)|0x100, 16)[1:]...)
		default:
			b = append(b, c)
		}
	}
	return string(append(b, q))
}
