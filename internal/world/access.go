package world

import (
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// CaddyLog is Caddy's access log.
const CaddyLog = "/var/log/caddy/access.log"

// Request is one that Caddy answered, as its log has it.
type Request struct {
	At                       time.Time // when it had answered
	From                     netip.AddrPort
	Port                     uint16 // that it came to
	Proto, Method, Host, URI string
	Header                   [][2]string
	TLS                      *Handshake
	Read                     int64 // of the body, by whoever answered
	Took                     time.Duration
	Answer
}

// Handshake is what the log tells of one.
type Handshake struct {
	Resumed         bool
	Version, Cipher uint16
	Proto, Name     string
}

// Line is the request in the log. Caddy has a logger for each block of its configuration, by the number of it.
func (q Request) Line() string {
	n := 0
	for _, p := range front(nil).webPorts() {
		if p < q.Port {
			n++
		}
	}
	var b strings.Builder
	b.WriteString(`{"level":"info","ts":` + number(float64(q.At.UnixNano())/1e9) + `,"logger":"http.log.access.log` + strconv.Itoa(n) + `","msg":"handled request","request":{"remote_ip":"` + q.From.Addr().String() + `","remote_port":"` + strconv.Itoa(int(q.From.Port())) +
		`","client_ip":"` + q.From.Addr().String() + `","proto":"` + q.Proto + `","method":` + quoted(q.Method) + `,"host":` + quoted(q.Host) + `,"uri":` + quoted(q.URI) + `,"headers":` + fields(q.Header, true))
	if t := q.TLS; t != nil {
		b.WriteString(`,"tls":{"resumed":` + strconv.FormatBool(t.Resumed) + `,"version":` + strconv.Itoa(int(t.Version)) + `,"cipher_suite":` + strconv.Itoa(int(t.Cipher)) + `,"proto":` + quoted(t.Proto) + `,"server_name":` + quoted(t.Name) + `,"ech":false}`)
	}
	b.WriteString(`},"bytes_read":` + strconv.FormatInt(q.Read, 10) + `,"user_id":"","duration":` + number(q.Took.Seconds()) + `,"size":` + strconv.Itoa(q.Size) + `,"status":` + strconv.Itoa(q.Status) + `,"resp_headers":` + fields(q.Fields, false) + "}\n")
	return b.String()
}

// number is one as zap writes it: no digit more than it needs, so that none ends in a zero.
func number(f float64) string { return strconv.FormatFloat(f, 'f', -1, 64) }

// quoted is a string as zap writes it, which leaves alone what encoding/json would escape for HTML.
func quoted(s string) string {
	const hex = "0123456789abcdef"
	b := []byte{'"'}
	for i := 0; i < len(s); {
		c, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case c == '"' || c == '\\':
			b = append(b, '\\', byte(c))
		case c == '\n':
			b = append(b, `\n`...)
		case c == '\r':
			b = append(b, `\r`...)
		case c == '\t':
			b = append(b, `\t`...)
		case c < 0x20:
			b = append(b, `\u00`...)
			b = append(b, hex[c>>4], hex[c&15])
		case c == utf8.RuneError && n == 1:
			b = append(b, `\ufffd`...)
		default:
			b = append(b, s[i:i+n]...)
		}
		i += n
	}
	return string(append(b, '"'))
}

// fields are headers. Caddy keeps what lets people in out of its log.
func fields(l [][2]string, asked bool) string {
	var names []string
	all := map[string][]string{}
	for _, f := range l {
		k, v := http.CanonicalHeaderKey(f[0]), f[1]
		if all[k] == nil {
			names = append(names, k)
		}
		switch k {
		case "Cookie", "Set-Cookie", "Authorization", "Proxy-Authorization":
			if all[k] != nil {
				continue
			}
			v = "REDACTED"
		}
		all[k] = append(all[k], quoted(v))
	}
	var b strings.Builder
	for _, k := range names {
		if asked && k == "Host" {
			continue
		}
		if b.Len() > 0 {
			b.WriteByte(',')
		}
		b.WriteString(quoted(k) + ":[" + strings.Join(all[k], ",") + "]")
	}
	return "{" + b.String() + "}"
}

// LoggedAt is when a line of the log was written.
func LoggedAt(line string) time.Time {
	_, l, _ := strings.Cut(line, `"ts":`)
	l, _, _ = strings.Cut(l, ",")
	ts, err := strconv.ParseFloat(l, 64)
	if err != nil {
		return time.Time{}
	}
	return time.Unix(0, int64(ts*1e9)).UTC()
}

// Logged is a line of a log.
type Logged struct {
	At   time.Time
	Line string
}

var inLog kept[logOf, []Logged]

type logOf struct {
	which
	from, to int64
	public   netip.Addr
	ports    *Ports
}

// Handled are the lines of Caddy's log after since, up to now: the same visits that nginx would have had. Nobody rotates
// the file, but what is older than twenty days is left out.
func Handled(m *identity.Machine, since, now time.Time) []Logged {
	from, to := midnight(m.Boot), now.Truncate(time.Hour).Add(time.Hour)
	if n := midnight(now).AddDate(0, 0, -20); n.After(from) {
		from = n
	}
	// They are written once an hour, not again for each visitor whose own requests go in between.
	l := inLog.of(logOf{whichOf(m), from.Unix(), to.Unix(), m.PublicIP, exposed.Load()}, func() []Logged { return handled(m, from, to) })
	i := sort.Search(len(l), func(i int) bool { return l[i].At.After(since) })
	n := sort.Search(len(l), func(i int) bool { return l[i].At.After(now) })
	return l[i:max(i, n):max(i, n)]
}

func handled(m *identity.Machine, from, to time.Time) []Logged {
	var l []Request
	host := m.FQDN()
	if m.PublicIP.IsValid() {
		host = m.PublicIP.String()
	}
	ports, site, front := serving(m, nil), siteOf(m), map[uint16]Answer{}
	web := ports.webPorts()
	if len(web) == 0 {
		return nil
	}
	for v := range callers(m, from, to) {
		at := v.at.Add(time.Duration(v.more*7919%1_000_000_000) * time.Nanosecond)
		f := strings.Fields(v.what[0])
		q := Request{At: at, From: netip.AddrPortFrom(v.from, uint16(1024+v.more%64000)), Port: web[v.more/7%len(web)], Proto: f[2], Method: f[0], Host: host, URI: f[1], //nolint:gosec // below 65024
			Took: time.Duration(41000 + v.more%700000), Header: callerHeader(v.what[2], f[2]), Answer: Answer{Status: http.StatusNotFound, Fields: [][2]string{{"Server", "Caddy"}}}}
		if q.Proto == "HTTP/1.0" {
			q.Host = ""
		}
		if ports.TCP[q.Port] == "https" {
			q.TLS = &Handshake{Version: 772, Cipher: 4865}
			if v.more%3 > 0 {
				q.TLS.Proto = "http/1.1"
			}
		}
		if v.what[1] == "200" { // the front page
			a, ok := front[q.Port]
			if !ok {
				a = site.Front(q.Port)
				front[q.Port] = a
			}
			q.Answer = a
			q.Took *= 3
			q.Fields = nil
			for _, x := range a.Fields {
				if x[0] == "Date" {
					x[1] = at.UTC().Format(http.TimeFormat)
				}
				q.Fields = append(q.Fields, x)
			}
		}
		if q.Method == http.MethodHead {
			q.Size = 0
		}
		l = append(l, q)
	}
	slices.SortStableFunc(l, func(a, b Request) int { return a.At.Compare(b.At) })
	out := make([]Logged, len(l))
	for i, q := range l {
		out[i] = Logged{q.At, q.Line()}
	}
	return out
}

// callerHeader is what a client sends besides its name.
func callerHeader(agent, proto string) [][2]string {
	if agent == "-" {
		return pick(proto == "HTTP/1.0", nil, [][2]string{{"Accept", "*/*"}})
	}
	l := [][2]string{{"User-Agent", agent}}
	switch {
	case strings.HasPrefix(agent, "Go-http"):
		return append(l, [2]string{"Accept-Encoding", "gzip"})
	case strings.HasPrefix(agent, "python"):
		return append(l, [2]string{"Accept-Encoding", "gzip, deflate"}, [2]string{"Accept", "*/*"}, [2]string{"Connection", "keep-alive"})
	case strings.Contains(agent, "Chrome"):
		return append(l, [2]string{"Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"}, [2]string{"Accept-Encoding", "gzip, deflate"})
	}
	return append(l, [2]string{"Accept", "*/*"})
}
