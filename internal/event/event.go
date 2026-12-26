// Package event defines what the honeypot records and how records reach their sinks.
package event

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"sync"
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
	ConnRefused Kind = "conn.refused"  // there was no place for Data["count"] connections since the last of these
	Login       Kind = "login"         // a credential was offered: User, Password or Key, and Data["accepted"]
	Command     Kind = "command"       // a shell command or a protocol command, in Command
	HTTPRequest Kind = "http.request"  // Method, Host, Path, UserAgent, Data["headers"], Data["body"], Data["status"] of the answer
	DNSQuery    Kind = "dns.query"     // Host is the name, Data["qtype"]
	FileUpload  Kind = "file.upload"   // File, SHA256, Size
	Download    Kind = "file.download" // the attacker asked us to fetch URL; Data["outcome"]
	FileSent    Kind = "file.sent"     // a command of the visitor was to send a file to a server of theirs, and only seemed to: File, Size, Host, URL
	LootSent    Kind = "loot.sent"     // something was to go to a chat, a paste site, a mailbox or a server of the visitor's, and only seemed to: Host, URL, SHA256, and in Data whose place it is
	CheckIn     Kind = "check.in"      // a command of the visitor told somebody that it ran, and nothing else: Host, URL, and in Data whose place it is
	FileTaken   Kind = "file.taken"    // a file goes to the visitor: File, Size, and in Data how much of it, how, and whether that is all
	Forward     Kind = "forward"       // the attacker asked for a tunnel to Data["target"]; never made
	Payload     Kind = "payload"       // bytes that did not parse as the service's protocol, in Data["raw"]
	Prompt      Kind = "prompt"        // text sent to a fake model, in Command
	Listen      Kind = "port.open"     // a program that a visitor started listens: Command, Data["port"], Data["address"], and Data["public"] if the network reaches it
	CertIssued  Kind = "cert.issued"
	KeySeen     Kind = "source.key"    // a source has the private half of a key that Data["planted_by"] put in authorized_keys
	Linked      Kind = "source.linked" // a source showed a credential that only Data["to"] can have made: they are one party
	BaitTaken   Kind = "bait.taken"    // a pretend credential was in what a source was sent: Data["baits"], and Data["where"]
	BaitUsed    Kind = "bait.used"     // one came back, from whomever: Data["bait"], who took it, and how long before
	AgentSaid   Kind = "agent.said"    // a note asked automated assistants who they are, and one answered: Data["model"], ["tool"], ["task"], ["for"], ["place"]
	RansomNote  Kind = "ransom.note"   // a demand for money: Data["text"], and the table or file it is in as Data["where"]
	Theft       Kind = "funds.theft"   // coins of the pretend wallets were sent away: Data["to"], ["amount"], ["asset"], ["chain"], ["from"], ["via"]
	Mining      Kind = "mining.login"  // a miner said whom it works for: User, Password, and in Data the pool, the coin, the algorithm, the wallet, the worker and the agent
	Shares      Kind = "mining.shares" // what the pool that it only seemed to reach took from it: Data["accepted"] and ["rejected"]
	Internal    Kind = "internal"      // the honeypot's own notices, such as a recovered panic
)

// Event is one record. Every string field may hold attacker-controlled text: show it only through Safe (terminals)
// or escaped HTML.
type Event struct {
	Time    time.Time `json:"@timestamp"`
	ID      string    `json:"id"`
	Kind    Kind      `json:"event"`
	Sensor  string    `json:"sensor,omitempty"`
	Service string    `json:"service,omitempty"`
	// Machine is where it happened when that was not on the machine that visitors reach first, but on another of its site.
	Machine string     `json:"machine,omitempty"`
	Persona string     `json:"persona,omitempty"`
	Session string     `json:"session,omitempty"`
	SrcIP   netip.Addr `json:"src_ip,omitzero"`
	SrcPort uint16     `json:"src_port,omitempty"`
	DstPort uint16     `json:"dst_port,omitempty"`
	// Proto is "udp" for what came in a datagram. Unverified means that nothing shows the datagram came from SrcIP: whoever
	// sent it may have written any address there, so it is no evidence against that address.
	Proto      string         `json:"proto,omitempty"`
	Unverified bool           `json:"unverified,omitempty"`
	User       string         `json:"user,omitempty"`
	Password   string         `json:"password,omitempty"`
	Key        string         `json:"key,omitempty"` // public key fingerprint
	Client     string         `json:"client,omitempty"`
	Command    string         `json:"command,omitempty"`
	Method     string         `json:"method,omitempty"`
	Host       string         `json:"host,omitempty"`
	Path       string         `json:"path,omitempty"`
	URL        string         `json:"url,omitempty"`
	UserAgent  string         `json:"user_agent,omitempty"`
	File       string         `json:"file,omitempty"`
	SHA256     string         `json:"sha256,omitempty"`
	Size       int64          `json:"size,omitempty"`
	Duration   float64        `json:"duration_s,omitempty"`
	Tags       []string       `json:"tags,omitempty"`
	Data       map[string]any `json:"data,omitempty"`
	// Whole is JSON that is too long for an event: the log of prompts writes it as Data["request"], and nothing else does.
	Whole json.RawMessage `json:"-"`
	// Within is what the visitor was running on a machine of ours when this came of it. It is empty for what came from
	// outside, and is not written: it tells a credential that a program read from a file here from one that he brought.
	Within string `json:"-"`
}

// MaxWhole is the most that Whole may hold.
const MaxWhole = 1 << 20

// maxHeader is the longest header of a request that an event keeps.
const maxHeader = 2 << 10

// MaxField is the longest string an event keeps. Longer values are cut and marked with "…[cut]".
const MaxField = 8 << 10

// Weighty reports whether an event of this kind is one that nobody would want to lose for the sake of others: somebody
// got in, left a file, asked for one, or made sure of coming back.
func (k Kind) Weighty() bool {
	switch k {
	case Login, Forward, CertIssued, Linked, BaitTaken, BaitUsed, AgentSaid, RansomNote, Theft, LootSent, CheckIn, Mining, Internal, "script.run", "shell.script":
		return true
	}
	return strings.HasPrefix(string(k), "file.") || strings.HasPrefix(string(k), "malware.") || strings.HasPrefix(string(k), "persistence.")
}

// Noise reports whether an event says no more than that somebody was there: a question to the name server, a connection
// and its end, a page that was only looked at. There are far more of those than of all others, so the log keeps them
// apart. What a visitor's own command asked is no noise, nor is a request that brought something, nor the end of a
// session that earned a tag.
func (e *Event) Noise() bool {
	switch e.Kind {
	case ConnOpen:
		return e.Data["from_session"] == nil // one that a visitor opened from a machine of ours is a part of what he did
	case ConnRefused:
		return true
	case DNSQuery:
		return e.Data["tool"] == nil
	case HTTPRequest:
		return slices.Contains(looks, e.Method) && e.SHA256 == "" && e.User == "" && e.Password == "" && e.Data["body"] == nil &&
			len(e.Path) < 300 && dull(e.Tags)
	case ConnClose:
		return dull(e.Tags)
	}
	return strings.HasPrefix(string(e.Kind), "tls.")
}

// looks are the methods of requests that bring nothing.
var looks = []string{"GET", "HEAD", "OPTIONS"}

// dull tags are those that every other scan has.
func dull(tags []string) bool {
	for _, t := range tags {
		if t != "scanner" && t != "flood" {
			return false
		}
	}
	return true
}

// Normalize fills the defaults and bounds every string, so one event cannot be used to fill the disk.
func (e *Event) Normalize() { e.bound(MaxField, 32<<10) }

// Short returns e with at most n bytes in a text and in Data.
func (e Event) Short(n int) Event { e.bound(n, n); return e }

// bound is Normalize with limits for one string and for all of Data. It returns about how many bytes the event holds.
func (e *Event) bound(field, budget int) int {
	if e.Time.IsZero() {
		e.Time = time.Now().UTC()
	}
	if e.ID == "" {
		e.ID = NewID()
	}
	if len(e.Whole) > MaxWhole {
		e.Whole = nil
	}
	size := 256 + len(e.Whole)
	for _, p := range []*string{&e.User, &e.Password, &e.Key, &e.Client, &e.Command, &e.Method, &e.Host, &e.Path,
		&e.URL, &e.UserAgent, &e.File} {
		*p = note(*p, field)
		size += len(*p)
	}
	left := budget
	if e.Data != nil {
		d := make(map[string]any, len(e.Data)) // the caller may still have the old one
		for k, v := range e.Data {
			most := field
			if k == "headers" { // long ones are noise more often than not, and there may be a hundred of them
				most = min(field, maxHeader)
			}
			d[k] = bound(v, most, &left, 0)
		}
		e.Data = d
	}
	return size + budget - left
}

func bound(v any, field int, budget *int, depth int) any {
	if depth > 6 || *budget <= 0 {
		return "…[cut]"
	}
	switch t := v.(type) {
	case string:
		s := note(t, min(field, *budget))
		*budget -= len(s)
		return s
	case []byte:
		s := note(Printable(t), min(field, *budget))
		*budget -= len(s)
		return s
	case []string:
		out := make([]string, 0, min(len(t), 256))
		for i, s := range t {
			if i == 256 || *budget <= 0 {
				break
			}
			s = note(s, min(field, *budget))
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
			k, s = note(k, 256), note(s, min(field, *budget))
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
			out[note(k, 256)] = bound(x, field, budget, depth+1)
		}
		return out
	case []any:
		out := make([]any, 0, min(len(t), 256))
		for i, x := range t {
			if i == 256 || *budget <= 0 {
				break
			}
			*budget -= 8
			out = append(out, bound(x, field, budget, depth+1))
		}
		return out
	default:
		return v
	}
}

// Cut shortens s to at most n bytes on a rune boundary, with an ellipsis where it was cut, and replaces invalid UTF-8.
// What it returns may be shown to a visitor.
func Cut(s string, n int) string { return cut(s, n, "…") }

// note is Cut for the record, whose reader is told plainly. Nobody else may see the mark: it leads to this source.
func note(s string, n int) string { return cut(s, n, "…[cut]") }

func cut(s string, n int, mark string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	if len(s) <= n {
		return s
	}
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
