package httpx

import (
	"bufio"
	"bytes"
	"errors"
	"net/http"
	"strings"
)

// head is the start of a request.
type head struct {
	raw  []byte   // as it came
	text []byte   // what net/http is to make of it, if that is not raw
	odd  []string // header lines that nginx passes over
	code int      // the status it is refused with, or 0
	gone bool     // the client left before the end of it
	cut  bool     // so it did, but is told that it was a bad request
	bare bool     // HTTP/0.9
	line bool     // the first line was read, so the request can be recorded

	first  string      // the first line, for an Engine, and the rest
	fields [][2]string // with names in lower case
	fault  *Fault
	two    bool // HTTP/2.0 on it is fine
	any    bool // and so is any other
	star   bool // as Engine.Star

	hosts   int  // how many Host headers there are, for readLoose
	badHost bool // and that is why it is refused
}

// request parses the head. It returns nil without an error when there is too little to parse.
func (h *head) request() (*http.Request, error) {
	b := h.text
	if b == nil {
		b = h.raw
	}
	if h.cut || h.gone && h.code == 0 && h.text == nil {
		return nil, errors.New("unexpected EOF")
	}
	if len(b) == 0 || h.code != 0 && !h.line {
		return nil, nil
	}
	r, err := http.ReadRequest(bufio.NewReader(bytes.NewReader(b)))
	if err != nil {
		return nil, err
	}
	if r.ProtoMajor != 1 && h.code == 0 && !h.two {
		h.code = http.StatusHTTPVersionNotSupported
	}
	if h.any && (r.ProtoMajor != 1 || r.ProtoMinor != 0) {
		r.ProtoMajor, r.ProtoMinor = 1, 1
	}
	return r, nil
}

// maxHead is the largest request head taken from a client of a server that is not nginx.
const maxHead = 64 << 10

// readLoose reads a head line by line, stopping at the first that cannot be HTTP.
func readLoose(br *bufio.Reader) *head {
	h := &head{}
	for {
		start := len(h.raw)
		for {
			l, err := br.ReadSlice('\n')
			h.raw = append(h.raw, l...)
			if err == nil {
				break
			}
			if len(h.raw) > maxHead {
				h.code = http.StatusBadRequest
				return h
			}
			if !errors.Is(err, bufio.ErrBufferFull) {
				h.gone = true
				return h
			}
		}
		l := bytes.TrimRight(h.raw[start:], "\r\n")
		switch {
		case len(h.raw) > maxHead:
			h.code = http.StatusBadRequest
			return h
		case start == 0:
			f := bytes.Split(l, []byte(" "))
			if len(f) < 3 || !bytes.HasPrefix(f[len(f)-1], []byte("HTTP/")) {
				h.code = http.StatusBadRequest
				return h
			}
		case len(l) == 0:
			h.line = true
			return h
		case l[0] != ' ' && l[0] != '\t' && bytes.IndexByte(l, ':') <= 0:
			h.code = http.StatusBadRequest
			return h
		case len(l) >= 5 && bytes.EqualFold(l[:5], []byte("host:")):
			h.hosts++
		}
	}
}

// nginx's client_header_buffer_size, and large_client_header_buffers: how many and how big.
const (
	firstBuffer = 1 << 10
	bigBuffer   = 8 << 10
	bigBuffers  = 4
)

// readStrict reads a head as nginx 1.24 does. It judges each byte as it comes, so rubbish is refused before the client
// has ended a line, and it runs out of room where nginx's buffers do.
func readStrict(br *bufio.Reader) *head {
	h := &head{}
	p := &strict{h: h, room: firstBuffer}
	for h.code == 0 && !p.done {
		c, err := br.ReadByte()
		if err != nil {
			h.gone = true
			return h
		}
		h.raw = append(h.raw, c)
		p.take(c)
	}
	if h.code == 0 {
		h.code = p.judge()
	}
	if h.line && !h.gone {
		h.text = p.rebuilt()
	}
	return h
}

// strict is nginx's request parser: ngx_http_parse_request_line and ngx_http_parse_header_line, and the checks made of
// what they find.
type strict struct {
	h     *head
	state int
	done  bool
	room  int // in the buffer in use
	used  int
	bufs  int

	method, target []byte
	major, minor   int

	name, value []byte
	bad         bool // the header has a name that nginx passes over
	fields      [][2]string
	hdr         int // the state within a header line
}

// The states of a request line.
const (
	inStart = iota
	inMethod
	beforeURI
	inScheme
	schemeSlash
	schemeSlashes
	hostStart
	inHost
	inIPv6
	afterHost
	inPort
	inURI
	afterURI
	wantT1
	wantT2
	wantP
	wantSlash
	majorFirst
	inMajor
	minorFirst
	inMinor
	afterVersion
	lineEnd
	inHeaders
)

func (p *strict) take(c byte) {
	p.used++
	if p.state != inStart && p.used > p.room { // the line so far moves to another buffer
		line := p.lineLength()
		if p.bufs++; p.bufs > bigBuffers || line > bigBuffer {
			if p.state < inHeaders {
				p.h.code = http.StatusRequestURITooLong
			} else {
				p.h.code = headerTooLarge
			}
			return
		}
		p.room, p.used = bigBuffer, line
	}
	if p.state == inHeaders {
		p.header(c)
		return
	}
	p.requestLine(c)
}

// lineLength is how much of the current line has been read, with the byte in hand.
func (p *strict) lineLength() int {
	raw := p.h.raw[:len(p.h.raw)-1]
	return len(raw) - bytes.LastIndexByte(raw, '\n')
}

func lower(c byte) byte {
	if c >= 'A' && c <= 'Z' {
		return c | 0x20
	}
	return c
}

func letter(c byte) bool { return lower(c) >= 'a' && lower(c) <= 'z' }
func digit(c byte) bool  { return c >= '0' && c <= '9' }

func (p *strict) refuse() { p.h.code = http.StatusBadRequest }

// want moves to next if c is the byte that must come now.
func (p *strict) want(c, b byte, next int) {
	if c != b {
		p.refuse()
		return
	}
	p.state = next
}

func (p *strict) requestLine(c byte) {
	switch p.state {
	case inStart:
		if c == '\r' || c == '\n' {
			p.used = 0
			p.h.raw = p.h.raw[:0]
			return
		}
		p.state = inMethod
		fallthrough
	case inMethod:
		switch {
		case c == ' ' && len(p.method) > 0:
			p.state = beforeURI
		case c >= 'A' && c <= 'Z' || c == '_' || c == '-':
			p.method = append(p.method, c)
		default:
			p.refuse()
		}
	case beforeURI:
		switch {
		case c == '/':
			p.target, p.state = append(p.target, c), inURI
		case letter(c):
			p.target, p.state = append(p.target, c), inScheme
		case c != ' ':
			p.refuse()
		}
	case inScheme:
		switch {
		case c == ':':
			p.state = schemeSlash
		case !letter(c) && !digit(c) && c != '+' && c != '-' && c != '.':
			p.refuse()
			return
		}
		p.target = append(p.target, c)
	case schemeSlash, schemeSlashes:
		p.target = append(p.target, c)
		p.want(c, '/', p.state+1)
	case hostStart, inHost, inIPv6, afterHost, inPort:
		p.authority(c)
	case inURI:
		switch {
		case c == ' ':
			p.state = afterURI
		case c == '\r' || c == '\n':
			p.old(c)
		case c < 0x20 || c == 0x7f:
			p.refuse()
		default:
			p.target = append(p.target, c)
		}
	case afterURI:
		switch c {
		case ' ':
		case '\r', '\n':
			p.old(c)
		default:
			p.want(c, 'H', wantT1)
		}
	case wantT1, wantT2:
		p.want(c, 'T', p.state+1)
	case wantP:
		p.want(c, 'P', wantSlash)
	case wantSlash:
		p.want(c, '/', majorFirst)
	default:
		p.version(c)
	}
}

// authority is the host and port of an absolute URL.
func (p *strict) authority(c byte) {
	switch p.state {
	case hostStart:
		if c == '[' {
			p.target, p.state = append(p.target, c), inIPv6
			return
		}
		p.state = inHost
		fallthrough
	case inHost:
		if letter(c) || digit(c) || c == '.' || c == '-' {
			p.target = append(p.target, c)
			return
		}
		p.state = afterHost
		fallthrough
	case afterHost, inPort:
		switch {
		case c == ':' && p.state == afterHost:
			p.state = inPort
		case digit(c) && p.state == inPort:
		case c == '/' || c == '?':
			p.state = inURI
		case c == ' ':
			p.state = afterURI
			return
		default:
			p.refuse()
			return
		}
		p.target = append(p.target, c)
	case inIPv6:
		p.target = append(p.target, c)
		switch {
		case c == ']':
			p.state = afterHost
		case !letter(c) && !digit(c) && !strings.ContainsRune(":.-_~!$&'()*+,;=", rune(c)):
			p.refuse()
		}
	}
}

// old is the end of a line without a version: HTTP/0.9, which knows only GET.
func (p *strict) old(c byte) {
	p.h.bare = true
	if c == '\r' {
		p.state = lineEnd
		return
	}
	p.endLine()
}

func (p *strict) version(c byte) {
	switch p.state {
	case majorFirst:
		if c < '1' || c > '9' {
			p.refuse()
			return
		}
		p.major, p.state = int(c-'0'), inMajor
		p.newer()
	case inMajor:
		switch {
		case c == '.':
			p.state = minorFirst
		case digit(c):
			p.major = p.major*10 + int(c-'0')
			p.newer()
		default:
			p.refuse()
		}
	case minorFirst:
		if !digit(c) {
			p.refuse()
			return
		}
		p.minor, p.state = int(c-'0'), inMinor
	case inMinor, afterVersion:
		switch {
		case c == '\r':
			p.state = lineEnd
		case c == '\n':
			p.endLine()
		case c == ' ':
			p.state = afterVersion
		case digit(c) && p.state == inMinor && p.minor <= 99:
			p.minor = p.minor*10 + int(c-'0')
		default:
			p.refuse()
		}
	case lineEnd:
		if c != '\n' {
			p.refuse()
			return
		}
		p.endLine()
	}
}

func (p *strict) newer() {
	if p.major > 1 {
		p.h.code, p.h.line = http.StatusHTTPVersionNotSupported, true
	}
}

func (p *strict) endLine() {
	p.h.line = true
	if !p.h.bare {
		p.state = inHeaders
		return
	}
	p.done = true
	if string(p.method) != http.MethodGet {
		p.refuse()
	}
}

// The states of a header line.
const (
	atName = iota
	inName
	beforeValue
	inValue
	valueEnd
	headEnd
)

func (p *strict) header(c byte) {
	switch p.hdr {
	case atName:
		p.name, p.value, p.bad = nil, nil, false
		if c == '\r' {
			p.hdr = headEnd
			return
		}
		if c == '\n' {
			p.done = true
			return
		}
		p.hdr = inName
		if c == ':' {
			p.refuse()
			return
		}
		fallthrough
	case inName:
		switch {
		case letter(c) || digit(c) || c == '-':
			p.name = append(p.name, c)
		case c == ':':
			p.hdr = beforeValue
		case c == '\r':
			p.hdr = valueEnd
		case c == '\n':
			p.endHeader()
		case c <= 0x20 || c == 0x7f:
			p.refuse()
		default: // an underscore, or something stranger: not an error, but the header is passed over
			p.name, p.bad = append(p.name, c), true
		}
	case beforeValue, inValue:
		switch {
		case c == ' ' && p.hdr == beforeValue:
		case c == 0:
			p.refuse()
		case c == '\r':
			p.hdr = valueEnd
		case c == '\n':
			p.endHeader()
		default:
			p.hdr = inValue
			p.value = append(p.value, c)
		}
	case valueEnd:
		if c != '\n' {
			p.refuse()
			return
		}
		p.endHeader()
	case headEnd:
		if c != '\n' {
			p.refuse()
			return
		}
		p.done = true
	}
}

// once are the headers that nginx takes only one of.
var once = map[string]bool{"host": true, "if-modified-since": true, "if-unmodified-since": true, "if-match": true, "if-none-match": true, "if-range": true,
	"content-length": true, "content-range": true, "transfer-encoding": true, "expect": true, "authorization": true}

func (p *strict) endHeader() {
	p.hdr = atName
	name, value := string(p.name), strings.TrimRight(string(p.value), " ")
	if p.bad {
		p.h.odd = append(p.h.odd, name+": "+value)
		return
	}
	k := strings.ToLower(name)
	for _, f := range p.fields {
		if once[k] && strings.EqualFold(f[0], k) {
			p.refuse()
			return
		}
	}
	if k == "host" && !validHost(value) {
		p.refuse()
		return
	}
	p.fields = append(p.fields, [2]string{name, value})
}

func validHost(s string) bool {
	return s != "" && !strings.Contains(s, "..") && !strings.HasPrefix(s, ":") &&
		!strings.ContainsFunc(s, func(r rune) bool { return r <= 0x20 || r == 0x7f || r == '/' })
}

func (p *strict) field(name string) (string, bool) {
	for _, f := range p.fields {
		if strings.EqualFold(f[0], name) {
			return f[1], true
		}
	}
	return "", false
}

// judge is ngx_http_process_request_header, once all the headers are there.
func (p *strict) judge() int {
	if p.h.bare {
		return 0
	}
	_, host := p.field("Host")
	te, coded := p.field("Transfer-Encoding")
	n, sized := p.field("Content-Length")
	switch {
	case !host && p.minor > 0:
		return http.StatusBadRequest
	case sized && (n == "" || len(n) > 18 || strings.Trim(n, "0123456789") != ""):
		return http.StatusBadRequest
	case coded && p.minor == 0:
		return http.StatusBadRequest
	case coded && !strings.EqualFold(te, "chunked"):
		return http.StatusNotImplemented
	case coded && sized:
		return http.StatusBadRequest
	case string(p.method) == http.MethodTrace || string(p.method) == http.MethodConnect:
		return http.StatusMethodNotAllowed
	}
	return 0
}

// rebuilt is the head without what nginx passes over and net/http would refuse.
func (p *strict) rebuilt() []byte {
	var b bytes.Buffer
	b.Write(p.method)
	b.WriteByte(' ')
	target, fragment, cut := bytes.Cut(p.target, []byte("#"))
	b.Write(target)
	if cut { // browsers never send one; nginx ignores it
		p.h.odd = append(p.h.odd, "#"+string(fragment))
	}
	if p.minor == 0 {
		b.WriteString(" HTTP/1.0\r\n")
	} else {
		b.WriteString(" HTTP/1.1\r\n")
	}
	for _, f := range p.fields {
		b.WriteString(f[0] + ": " + strings.Map(func(r rune) rune {
			if r < 0x20 && r != '\t' || r == 0x7f {
				return -1
			}
			return r
		}, f[1]) + "\r\n")
	}
	b.WriteString("\r\n")
	return b.Bytes()
}
