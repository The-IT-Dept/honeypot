// Package mail holds the pretend mail servers: SMTP that takes every message and delivers none, but keeps those for
// its own users, and a mailbox with a few made-up messages behind POP3 and IMAP.
package mail

import (
	"cmp"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"mime"
	netmail "net/mail"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	svc.Register("smtp", NewSMTP)
	svc.Register("pop3", NewPOP3)
	svc.Register("imap", NewIMAP)
}

// options are the same for all three: "tls" set to "implicit" starts TLS at once, as their TLS ports always do.
func options(d svc.Deps, name string) error {
	if _, err := wire.Choice(d, name, "tls", "auto", "implicit"); err != nil {
		return err
	}
	return wire.Options(d, name, "tls")
}

// message is one in a mailbox. Its text never changes; what does is guarded by the post office.
type message struct {
	uid     int
	at      time.Time
	subject string
	from    [2]string // name, address
	to      string
	head    string // with the empty line that ends it
	body    string
	flags   []string
	bait    int // which of the made-up ones it is, from 1
}

func (m *message) text() string { return m.head + m.body }

func (m *message) has(flag string) bool {
	return slices.ContainsFunc(m.flags, func(f string) bool { return strings.EqualFold(f, flag) })
}

// flag sets a flag, or takes it away.
func (m *message) flag(f string, on bool) {
	if m.has(f) == on || on && len(m.flags) >= 16 {
		return
	}
	if on {
		m.flags = append(slices.Clip(m.flags), f)
		return
	}
	m.flags = slices.DeleteFunc(slices.Clone(m.flags), func(o string) bool { return strings.EqualFold(o, f) })
}

// header is the value of a header, without its folds.
func (m *message) header(name string) string {
	v, _ := field(m.head, name)
	return v
}

func field(head, name string) (string, bool) {
	keep, out := false, []string(nil)
	for l := range strings.SplitSeq(head, "\n") {
		if l = strings.TrimSuffix(l, "\r"); keep && strings.TrimLeft(l, " \t") != l {
			out = append(out, strings.TrimSpace(l))
			continue
		} else if keep {
			break
		}
		k, v, ok := strings.Cut(l, ":")
		if keep = ok && strings.EqualFold(strings.TrimSpace(k), name); keep {
			out = append(out, strings.TrimSpace(v))
		}
	}
	return strings.Join(out, " "), out != nil
}

// parse makes a message of text that a client sent.
func parse(text string, at time.Time) *message {
	m := &message{at: at, body: text}
	if i := strings.Index(text, "\r\n\r\n"); i >= 0 {
		m.head, m.body = text[:i+4], text[i+4:]
	} else if k, _, ok := strings.Cut(text, ":"); ok && !strings.ContainsAny(k, " \r\n") {
		m.head, m.body = text, ""
	}
	dec := mime.WordDecoder{CharsetReader: func(_ string, r io.Reader) (io.Reader, error) { return r, nil }}
	word := func(name string) string {
		v := m.header(name)
		if d, err := dec.DecodeHeader(v); err == nil {
			return d
		}
		return v
	}
	m.subject, m.to = word("Subject"), word("To")
	m.from[1] = word("From")
	if a, err := netmail.ParseAddress(m.header("From")); err == nil {
		m.from = [2]string{a.Name, a.Address}
	}
	return m
}

const (
	maxUsers    = 64
	maxFolders  = 64
	maxMessages = 2000 // in one folder
	overhead    = 256  // of a message or a folder
)

// post is the mail of every user, as one source sees it. SMTP brings it, and POP3 and IMAP show it.
type post struct {
	m     *identity.Machine
	q     *wire.Quota
	mu    sync.Mutex
	users map[string]*box
}

type box struct {
	folders []*folder
	wrote   bool
	loose   bool // one user too many: what is put here is not kept
}

type folder struct {
	name  string
	valid int64 // its UIDVALIDITY
	next  int   // the UID of the next message
	l     []*message
}

func offices(d svc.Deps) *wire.Sources[*post] {
	return wire.SourcesOf(d, "mail", func(q *wire.Quota) *post { return &post{m: d.Machine, q: q, users: map[string]*box{}} })
}

// local is the part of an address that names a user, if there can be such a one.
func local(user string) string {
	l, _, _ := strings.Cut(wire.OneLine(user, 64), "@")
	return strings.Map(func(r rune) rune {
		if strings.ContainsRune("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-", r) {
			return r
		}
		return -1
	}, l)
}

// box returns a user's folders. Everybody has a mailbox here. The caller holds mu.
func (p *post) box(user string) *box {
	l := cmp.Or(local(user), "root")
	key := strings.ToLower(l)
	if b := p.users[key]; b != nil {
		return b
	}
	b := &box{}
	for _, n := range folders {
		b.folders = append(b.folders, &folder{name: n, valid: p.m.Installed.Unix(), next: 1})
	}
	b.folders[0].l = mailbox(p.m, l)
	b.folders[0].next = b.folders[0].l[len(b.folders[0].l)-1].uid + 1
	if b.loose = len(p.users) >= maxUsers; !b.loose {
		p.users[key] = b
	}
	return b
}

// find returns a folder, or nil. INBOX goes by any case.
func (b *box) find(name string) *folder {
	i := slices.IndexFunc(b.folders, func(f *folder) bool { return f.name == name || f.name == "INBOX" && strings.EqualFold(name, "INBOX") })
	if i < 0 {
		return nil
	}
	return b.folders[i]
}

// add puts a message in a folder, and reports false when there is no room. The caller holds mu.
func (p *post) add(b *box, f *folder, m *message) bool {
	if b.loose {
		return true
	}
	if len(f.l) >= maxMessages || !p.q.Add(len(m.head)+len(m.body)+overhead) {
		return false
	}
	m.uid = f.next
	f.next++
	f.l = append(f.l, m)
	b.wrote = true
	return true
}

// drop takes messages out of a folder. The caller holds mu.
func (p *post) drop(b *box, f *folder, gone func(*message) bool) {
	f.l = slices.DeleteFunc(slices.Clone(f.l), func(m *message) bool {
		if !gone(m) {
			return false
		}
		p.touch(b)
		if m.bait == 0 && !b.loose {
			p.q.Add(-len(m.head) - len(m.body) - overhead)
		}
		return true
	})
}

// touch has a change that takes no room saved.
func (p *post) touch(b *box) { b.wrote = true; p.q.Add(0) }

// deliver puts a message in the inboxes of those it is for who are here.
func (p *post) deliver(users []string, head, text string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, u := range users {
		b := p.box(u)
		p.add(b, b.find("INBOX"), parse(strings.ReplaceAll(head, "\x00", local(u)+"@"+p.m.Domain)+text, at))
	}
}

// What is saved.
type (
	savedMessage struct {
		UID   int
		Bait  int        `json:",omitempty"` // one of those made up, whose text is known
		At    int64      `json:",omitempty"`
		Flags []wire.Raw `json:",omitempty"`
		Text  wire.Raw   `json:",omitempty"`
	}
	savedFolder struct {
		Name     wire.Raw
		Valid    int64
		Next     int
		Messages []savedMessage
	}
)

// Save implements wire.Kept.
func (p *post) Save() []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	o := map[string][]savedFolder{}
	for u, b := range p.users {
		if !b.wrote {
			continue
		}
		var l []savedFolder
		for _, f := range b.folders {
			x := savedFolder{Name: wire.Raw(f.name), Valid: f.valid, Next: f.next}
			for _, m := range f.l {
				y := savedMessage{UID: m.uid, Bait: m.bait}
				for _, g := range m.flags {
					y.Flags = append(y.Flags, wire.Raw(g))
				}
				if m.bait == 0 {
					y.At, y.Text = m.at.Unix(), wire.Raw(m.text())
				}
				x.Messages = append(x.Messages, y)
			}
			l = append(l, x)
		}
		o[u] = l
	}
	b, _ := json.Marshal(o)
	return b
}

// Load implements wire.Kept.
func (p *post) Load(data []byte) {
	var o map[string][]savedFolder
	if json.Unmarshal(data, &o) != nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for u, l := range o {
		if u != strings.ToLower(local(u)) || u == "" || len(p.users) >= maxUsers || len(l) == 0 || len(l) > maxFolders || !strings.EqualFold(string(l[0].Name), "INBOX") {
			continue
		}
		b, bait := &box{wrote: true}, mailbox(p.m, u)
		for _, x := range l {
			if !named(string(x.Name)) || b.find(string(x.Name)) != nil || x.Next < 1 || x.Next > math.MaxInt32 || !p.q.Add(overhead) {
				continue
			}
			f := &folder{name: string(x.Name), valid: x.Valid & math.MaxUint32, next: x.Next}
			for _, y := range x.Messages {
				var m *message
				if y.Bait >= 1 && y.Bait <= len(bait) {
					c := *bait[y.Bait-1]
					m = &c
				} else if m = parse(string(y.Text), time.Unix(y.At, 0)); !p.q.Add(len(y.Text) + overhead) {
					continue
				}
				if y.UID < 1 || y.UID >= f.next || len(f.l) >= maxMessages || len(f.l) > 0 && y.UID <= f.l[len(f.l)-1].uid {
					continue
				}
				m.uid = y.UID
				for _, g := range y.Flags {
					if flagged(string(g)) {
						m.flag(string(g), true)
					}
				}
				f.l = append(f.l, m)
			}
			b.folders = append(b.folders, f)
		}
		if b.find("INBOX") != nil {
			p.users[u] = b
		}
	}
}

// named reports whether a folder can have this name.
func named(s string) bool {
	return s != "" && len(s) <= 200 && !strings.ContainsFunc(s, func(r rune) bool { return r < 0x20 || r >= 0x7f || r == '*' || r == '%' }) &&
		s[0] != '/' && s[len(s)-1] != '/' && !strings.Contains(s, "//")
}

// flagged reports whether a message can have this flag.
func flagged(s string) bool {
	return len(s) > 0 && len(s) <= 64 && !strings.ContainsFunc(s[1:], func(r rune) bool { return r <= 0x20 || r >= 0x7f || strings.ContainsRune(`(){}%*"]\\`, r) }) && !strings.ContainsAny(s[:1], "(){}%*\"] ")
}

// mailbox makes the messages waiting for user, the same ones every time.
func mailbox(m *identity.Machine, user string) []*message {
	local := cmp.Or(local(user), "root")
	to := local + "@" + m.Domain
	b, people := world.Bait(m), world.Staff(m)
	gpu := m.GPUs[m.Seed.Int("mail/gpu", len(m.GPUs))]
	host := func(name string) string { return name + "." + m.Domain }
	day := 24 * time.Hour
	out := []*message{
		{from: [2]string{"Alertmanager", "alertmanager@" + host(m.Story.Host("monitor"))}, at: m.Boot.Add(9*day + 3*time.Hour), subject: fmt.Sprintf("[RESOLVED] GPU temperature high on %s", m.Hostname),
			body: fmt.Sprintf("Resolved: DCGM_FI_DEV_GPU_TEMP above 78 C for 5m\r\n\r\n  instance = %s:9400\r\n  gpu      = %d\r\n  UUID     = %s\r\n  model    = %s\r\n\r\nSilence it at http://%s:9093/\r\n", m.PrivateIP, gpu.Index, gpu.UUID, m.GPUName, host(m.Story.Host("monitor")))},
		{from: [2]string{people[0], people[0] + "@" + m.Domain}, at: m.Boot.Add(12*day + 5*time.Hour), subject: "Re: access to " + m.Hostname,
			body: fmt.Sprintf("Hi,\r\n\r\nThe box is up again and serving %s. Until the vault is back you need these:\r\n\r\n  postgres   gateway / %s  (%s:5432, db inference)\r\n  registry   ci / %s\r\n  BMC        https://%s/  admin / %s\r\n\r\nPlease do not put them in the wiki this time.\r\n\r\n%s\r\n", world.Served(m), b.DBPassword, m.PrivateIP, b.Registry, world.BMC(m), b.IPMI, people[0])},
		{from: [2]string{"GitLab", "gitlab@" + m.Domain}, at: m.Boot.Add(16*day + 40*time.Minute), subject: "Your personal access token will expire in 7 days",
			body: fmt.Sprintf("Hi %s,\r\n\r\nOne of your personal access tokens will expire in 7 days:\r\n\r\n  deploy-%s (scopes: api, write_registry)\r\n\r\nYou can make a new one at https://%s/-/user_settings/personal_access_tokens\r\n", local, strings.SplitN(m.Hostname, "-", 2)[0], host("gitlab"))},
	}
	for i, x := range out {
		x.uid, x.to, x.bait = 40+m.Seed.Int("mail/uid", 60)+i*3, to, i+1
		id := strings.ToUpper(m.Seed.Hex(fmt.Sprint("mail/id/", i), 11))
		stamp := x.at.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700")
		x.head = fmt.Sprintf("Return-Path: <%s>\r\nDelivered-To: %s\r\nReceived: from %s (%s [%s])\r\n\tby %s (Postfix) with ESMTP id %s\r\n\tfor <%s>; %s (UTC)\r\nFrom: %s <%s>\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%s@%s>\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=us-ascii\r\n\r\n",
			x.from[1], to, host(m.Story.Host("monitor")), host(m.Story.Host("monitor")), world.Peers(m)[len(world.Peers(m))-3].IP, m.FQDN(), id, to, stamp, x.from[0], x.from[1], to, x.subject, stamp, m.Seed.UUID(fmt.Sprint("mail/mid/", i)), m.Domain)
	}
	return out
}
