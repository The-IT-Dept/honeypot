// Package event defines what the honeypot records and how records reach their sinks.
package event

import (
	"crypto/rand"
	"encoding/hex"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

// Kind names what happened. Dotted, lower case, stable: reports and dashboards group by it.
type Kind string

// The kinds every service shares. A service may add its own ("redis.config_set") for something a report should count.
const (
	ConnOpen    Kind = "conn.open"
	ConnClose   Kind = "conn.close"
	Login       Kind = "login"         // a credential was offered: User, Password or Key, and Data["accepted"]
	Command     Kind = "command"       // a shell command or a protocol command, in Command
	HTTPRequest Kind = "http.request"  // Method, Host, Path, UserAgent, Data["headers"], Data["body"]
	DNSQuery    Kind = "dns.query"     // Host is the name, Data["qtype"]
	FileUpload  Kind = "file.upload"   // File, SHA256, Size
	Download    Kind = "file.download" // the attacker asked us to fetch URL; Data["outcome"]
	Forward     Kind = "forward"       // the attacker asked for a tunnel to Data["target"]; never made
	Payload     Kind = "payload"       // bytes that did not parse as the service's protocol, in Data["raw"]
	Prompt      Kind = "prompt"        // text sent to a fake model, in Command
	CertIssued  Kind = "cert.issued"
	Internal    Kind = "internal" // the honeypot's own notices, such as a recovered panic
)

// Event is one record. Every string field may hold attacker-controlled text: show it only through Safe (terminals)
// or escaped HTML.
type Event struct {
	Time      time.Time      `json:"@timestamp"`
	ID        string         `json:"id"`
	Kind      Kind           `json:"event"`
	Sensor    string         `json:"sensor,omitempty"`
	Service   string         `json:"service,omitempty"`
	Persona   string         `json:"persona,omitempty"`
	Session   string         `json:"session,omitempty"`
	SrcIP     netip.Addr     `json:"src_ip,omitzero"`
	SrcPort   uint16         `json:"src_port,omitempty"`
	DstPort   uint16         `json:"dst_port,omitempty"`
	User      string         `json:"user,omitempty"`
	Password  string         `json:"password,omitempty"`
	Key       string         `json:"key,omitempty"` // public key fingerprint
	Client    string         `json:"client,omitempty"`
	Command   string         `json:"command,omitempty"`
	Method    string         `json:"method,omitempty"`
	Host      string         `json:"host,omitempty"`
	Path      string         `json:"path,omitempty"`
	URL       string         `json:"url,omitempty"`
	UserAgent string         `json:"user_agent,omitempty"`
	File      string         `json:"file,omitempty"`
	SHA256    string         `json:"sha256,omitempty"`
	Size      int64          `json:"size,omitempty"`
	Duration  float64        `json:"duration_s,omitempty"`
	Tags      []string       `json:"tags,omitempty"`
	Data      map[string]any `json:"data,omitempty"`
}

// MaxField is the longest string an event keeps. Longer values are cut and marked with "…[cut]".
const MaxField = 8 << 10

// Normalize fills the defaults and bounds every string, so one event cannot be used to fill the disk.
func (e *Event) Normalize() {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.ID == "" {
		e.ID = NewID()
	}
	for _, p := range []*string{&e.User, &e.Password, &e.Key, &e.Client, &e.Command, &e.Method, &e.Host, &e.Path,
		&e.URL, &e.UserAgent, &e.File} {
		*p = Cut(*p, MaxField)
	}
	budget := 32 << 10
	for k, v := range e.Data {
		e.Data[k] = bound(v, &budget, 0)
	}
}

func bound(v any, budget *int, depth int) any {
	if depth > 6 || *budget <= 0 {
		return "…[cut]"
	}
	switch t := v.(type) {
	case string:
		s := Cut(t, min(MaxField, *budget))
		*budget -= len(s)
		return s
	case []byte:
		s := Cut(Printable(t), min(MaxField, *budget))
		*budget -= len(s)
		return s
	case []string:
		out := make([]string, 0, min(len(t), 256))
		for i, s := range t {
			if i == 256 || *budget <= 0 {
				break
			}
			s = Cut(s, min(MaxField, *budget))
			*budget -= len(s) + 8
			out = append(out, s)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(t))
		for k, s := range t {
			if *budget <= 0 {
				break
			}
			k, s = Cut(k, 256), Cut(s, min(MaxField, *budget))
			*budget -= len(k) + len(s) + 8
			out[k] = s
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(t))
		for k, x := range t {
			if *budget <= 0 {
				break
			}
			*budget -= len(k) + 8
			out[Cut(k, 256)] = bound(x, budget, depth+1)
		}
		return out
	case []any:
		out := make([]any, 0, min(len(t), 256))
		for i, x := range t {
			if i == 256 || *budget <= 0 {
				break
			}
			*budget -= 8
			out = append(out, bound(x, budget, depth+1))
		}
		return out
	default:
		return v
	}
}

// Cut shortens s to at most n bytes on a rune boundary, marking the cut, and replaces invalid UTF-8.
func Cut(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
	const mark = "…[cut]"
	if n = max(n-len(mark), 0); n > 0 {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
	}
	return s[:n] + mark
}

// Printable renders raw bytes readably: printable ASCII as it is, the rest as \xNN.
func Printable(b []byte) string {
	const hexd = "0123456789abcdef"
	var sb strings.Builder
	for _, c := range b {
		switch {
		case c == '\n':
			sb.WriteString(`\n`)
		case c == '\r':
			sb.WriteString(`\r`)
		case c == '\t':
			sb.WriteString(`\t`)
		case c == '\\':
			sb.WriteString(`\\`)
		case c < 0x20 || c > 0x7e:
			sb.WriteString(`\x`)
			sb.WriteByte(hexd[c>>4])
			sb.WriteByte(hexd[c&15])
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// Safe makes attacker text safe to print on an operator's terminal: control characters (C0, C1, DEL) and Unicode
// format characters, which include the bidirectional overrides, become visible escapes.
func Safe(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if !strings.ContainsFunc(s, unsafeRune) {
		return s
	}
	var sb strings.Builder
	for _, r := range s {
		switch {
		case r == '\n':
			sb.WriteString(`\n`)
		case r == '\t':
			sb.WriteString(`\t`)
		case unsafeRune(r):
			sb.WriteString(`\u{`)
			sb.WriteString(strings.ToLower(hexRune(r)))
			sb.WriteByte('}')
		default:
			sb.WriteRune(r)
		}
	}
	return sb.String()
}

func unsafeRune(r rune) bool {
	return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == 0x2028 || r == 0x2029
}

func hexRune(r rune) string {
	b := []byte{byte(r >> 16), byte(r >> 8), byte(r)}
	return strings.TrimLeft(hex.EncodeToString(b), "0")
}

// NewID returns a random 16-hex-digit identifier.
func NewID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// Sink receives every event, one at a time, on the bus's goroutine.
type Sink interface{ Write(Event) }

// Bus fans events out to its sinks without ever blocking a service: when its queue is full an event is dropped and
// counted.
type Bus struct {
	q       chan Event
	sinks   []Sink
	dropped atomic.Uint64
	seen    atomic.Uint64
	mu      sync.RWMutex // guards q against a send after close
	closed  bool
	done    chan struct{}
	Sensor  string
}

// NewBus starts a bus over sinks.
func NewBus(sensor string, sinks ...Sink) *Bus {
	b := &Bus{q: make(chan Event, 8192), sinks: sinks, done: make(chan struct{}), Sensor: sensor}
	go func() {
		defer close(b.done)
		for e := range b.q {
			for _, s := range b.sinks {
				s.Write(e)
			}
		}
	}()
	return b
}

// Emit normalizes and queues e.
func (b *Bus) Emit(e Event) {
	if e.Sensor == "" {
		e.Sensor = b.Sensor
	}
	e.Normalize()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return
	}
	b.seen.Add(1)
	select {
	case b.q <- e:
	default:
		b.dropped.Add(1)
	}
}

// Counts returns how many events were offered and how many of them were dropped.
func (b *Bus) Counts() (seen, dropped uint64) { return b.seen.Load(), b.dropped.Load() }

// Close drains the queue and stops the bus.
func (b *Bus) Close() {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return
	}
	b.closed = true
	close(b.q)
	b.mu.Unlock()
	<-b.done
}

// Memory is a Sink for tests.
type Memory struct {
	mu sync.Mutex
	ev []Event
}

// Write implements Sink.
func (m *Memory) Write(e Event) { m.mu.Lock(); m.ev = append(m.ev, e); m.mu.Unlock() }

// Events returns a copy of what was written, optionally only of the given kinds.
func (m *Memory) Events(kinds ...Kind) []Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []Event
	for _, e := range m.ev {
		if len(kinds) == 0 {
			out = append(out, e)
			continue
		}
		for _, k := range kinds {
			if e.Kind == k {
				out = append(out, e)
				break
			}
		}
	}
	return out
}
