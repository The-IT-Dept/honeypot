package mail

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

type imap struct{ d svc.Deps }

// NewIMAP makes the IMAP service, posing as Dovecot.
func NewIMAP(d svc.Deps) (any, error) { return &imap{d}, options(d, "imap") }

const (
	preLogin   = "IMAP4rev1 SASL-IR LOGIN-REFERRALS ID ENABLE IDLE LITERAL+"
	postLogin  = preLogin + " SORT SORT=DISPLAY THREAD=REFERENCES THREAD=REFS THREAD=ORDEREDSUBJECT MULTIAPPEND URL-PARTIAL CATENATE UNSELECT CHILDREN NAMESPACE UIDPLUS LIST-EXTENDED I18NLEVEL=1 CONDSTORE QRESYNC ESEARCH ESORT SEARCHRES WITHIN CONTEXT=SEARCH LIST-STATUS BINARY MOVE SNIPPET=FUZZY PREVIEW=FUZZY PREVIEW STATUS=SIZE SAVEDATE LITERAL+ NOTIFY SPECIAL-USE"
	maxCommand = 64 << 10
	maxLiteral = 1 << 20
	maxTokens  = 512
)

var folders = []string{"INBOX", "Drafts", "Sent", "Trash"}

type imapConn struct {
	*imap
	c        *svc.Conn
	r        *wire.Reader
	secured  bool
	in       bool
	readOnly bool
	selected string
	box      []*message // of INBOX
	out      strings.Builder
}

func (s *imap) Serve(ctx context.Context, c *svc.Conn) {
	x := &imapConn{imap: s, c: c, r: wire.NewReader(c)}
	defer func() { x.r.Release() }()
	if wire.Implicit(s.d, c, 993) && !x.secure(ctx) {
		return
	}
	x.line("* OK [CAPABILITY %s] Dovecot (Ubuntu) ready.", x.capability())
	for bad := 0; ctx.Err() == nil && x.flush(); {
		x.r.Release()
		raw, tok, err := x.read()
		if err != nil {
			wire.Payload(c.Sess, []byte(raw), "not a command")
			if errors.Is(err, wire.ErrTooBig) {
				x.line("* BYE Too long command.")
				x.flush()
			}
			return
		}
		if len(tok) < 2 {
			tag := "*"
			if len(tok) == 1 {
				tag = tok[0].s
			}
			wire.Payload(c.Sess, []byte(raw), "not a command")
			x.line("%s BAD Error in IMAP command received by server.", wire.OneLine(tag, 64))
			bad++
		} else if n := x.command(ctx, raw, wire.OneLine(tok[0].s, 64), strings.ToUpper(tok[1].s), tok[2:]); n < 0 {
			x.flush()
			return
		} else {
			bad += n
		}
		if bad >= maxErrors || bad >= 3 && !x.in {
			x.line("* BYE Too many invalid IMAP commands.")
			x.flush()
			return
		}
	}
}

func (x *imapConn) capability() string {
	if x.in {
		return postLogin
	}
	if x.secured {
		return preLogin + " AUTH=PLAIN AUTH=LOGIN"
	}
	return preLogin + " STARTTLS AUTH=PLAIN AUTH=LOGIN"
}

func (x *imapConn) secure(ctx context.Context) bool {
	c, r, err := wire.StartTLS(ctx, x.c, x.r, x.d)
	if err != nil {
		return false
	}
	x.r.Release()
	x.c, x.r, x.secured = c, r, true
	return true
}

func (x *imapConn) line(f string, a ...any) { fmt.Fprintf(&x.out, f+"\r\n", a...) }

func (x *imapConn) flush() bool {
	_, err := io.WriteString(x.c, x.out.String())
	x.out.Reset()
	return err == nil
}

// token is one word of a command. A bracket stands by itself; text that was quoted or counted is marked, as it is never a
// bracket or a keyword.
type token struct {
	s    string
	text bool
}

// read reads a command, with the literals in it.
func (x *imapConn) read() (raw string, tok []token, err error) {
	total := 0
	for {
		l, err := x.r.Line(maxCommand)
		if err != nil {
			return l, nil, err
		}
		n, wait, ok := literal(l)
		if ok {
			l = l[:strings.LastIndexByte(l, '{')]
		}
		if raw += l; len(raw) > maxCommand {
			return raw, nil, wire.ErrTooBig
		}
		if tok = tokens(tok, l); !ok {
			return raw, tok, nil
		}
		if total += n; n > maxLiteral || total > maxLiteral || len(tok) > maxTokens {
			return raw, nil, wire.ErrTooBig
		}
		if wait {
			if _, err := io.WriteString(x.c, "+ OK\r\n"); err != nil {
				return raw, nil, err
			}
		}
		b, err := x.r.Next(n, maxLiteral)
		if err != nil {
			return raw + string(b), nil, err
		}
		tok = append(tok, token{string(b), true})
		raw += string(b[:min(n, 1024)])
	}
}

// literal finds the {n} or {n+} that ends a line and says that n bytes follow it.
func literal(l string) (n int, wait, ok bool) {
	i := strings.LastIndexByte(l, '{')
	if i < 0 || !strings.HasSuffix(l, "}") {
		return 0, false, false
	}
	v, plus := strings.CutSuffix(l[i+1:len(l)-1], "+")
	u, err := strconv.ParseUint(v, 10, 31)
	return int(u), !plus, err == nil
}

// tokens splits a line into words, after those there are.
func tokens(tok []token, l string) []token {
	for i := 0; i < len(l) && len(tok) < maxTokens; {
		switch c := l[i]; c {
		case ' ', '\t':
			i++
		case '(', ')':
			tok = append(tok, token{string(c), false})
			i++
		case '"':
			var b []byte
			for i++; i < len(l) && l[i] != '"'; i++ {
				if l[i] == '\\' && i+1 < len(l) {
					i++
				}
				b = append(b, l[i])
			}
			i++
			tok = append(tok, token{string(b), true})
		default: // BODY[HEADER.FIELDS (TO)] is one word
			from, in := i, 0
			for ; i < len(l) && (in > 0 || !strings.ContainsRune(" \t()\"", rune(l[i]))); i++ {
				switch l[i] {
				case '[':
					in++
				case ']':
					in--
				}
			}
			tok = append(tok, token{l[from:i], false})
		}
	}
	return tok
}

// command carries one out. It returns 1 for a bad one, and -1 to hang up.
func (x *imapConn) command(ctx context.Context, raw, tag, verb string, a []token) int {
	arg := func(i int) string {
		if i < len(a) {
			return a[i].s
		}
		return ""
	}
	if verb != "LOGIN" && verb != "AUTHENTICATE" {
		wire.Command(x.c.Sess, raw)
	}
	done := func(what string) { x.line("%s OK %s completed (0.001 + 0.000 secs).", tag, what) }
	switch verb {
	case "CAPABILITY":
		x.line("* CAPABILITY %s", x.capability())
		if x.in {
			done("Capability")
		} else {
			x.line("%s OK Pre-login capabilities listed, post-login capabilities have more.", tag)
		}
		return 0
	case "NOOP":
		done("NOOP")
		return 0
	case "LOGOUT":
		x.line("* BYE Logging out")
		done("Logout")
		return -1
	case "ID":
		x.line("* ID (\"name\" \"Dovecot\")")
		done("ID")
		return 0
	}
	if !x.in {
		switch verb {
		case "STARTTLS":
			if x.secured {
				x.line("%s BAD TLS is already active.", tag)
				return 1
			}
			x.line("%s OK Begin TLS negotiation now.", tag)
			if !x.flush() || !x.secure(ctx) {
				return -1
			}
			return 0
		case "LOGIN":
			if len(a) != 2 {
				x.line("%s BAD Error in IMAP command LOGIN: Missing arguments (0.001 + 0.000 secs).", tag)
				return 1
			}
			wire.Login(x.c.Sess, arg(0), arg(1), true, "method", "LOGIN")
			x.open(tag, arg(0))
			return 0
		case "AUTHENTICATE":
			user, err := sasl(x.c.Sess, x.d.Machine.FQDN(), arg(0), arg(1), func(ch string) (string, error) {
				x.line("+ %s", ch)
				if !x.flush() {
					return "", io.ErrClosedPipe
				}
				return x.r.Line(8192)
			})
			switch {
			case err == nil:
				x.open(tag, user)
				return 0
			case errors.Is(err, errMethod):
				x.line("%s NO [CANNOT] Unsupported authentication mechanism.", tag)
			case errors.Is(err, errAborted):
				x.line("%s BAD Authentication aborted by client.", tag)
			case errors.Is(err, errBase64):
				x.line("%s NO [AUTHENTICATIONFAILED] Authentication failed.", tag)
			default:
				return -1
			}
			return 1
		}
		x.line("%s BAD Error in IMAP command received by server.", tag)
		return 1
	}
	folder := func(s string) (string, bool) {
		if strings.EqualFold(s, "INBOX") {
			return "INBOX", true
		}
		return s, slices.Contains(folders, s)
	}
	uid := verb == "UID"
	if uid {
		verb = strings.ToUpper(arg(0))
		a = a[min(1, len(a)):]
	}
	switch verb {
	case "LIST", "LSUB", "XLIST":
		pattern := strings.ToLower(arg(1))
		if pattern == "" {
			x.line(`* LIST (\Noselect) "/" ""`)
		}
		for _, f := range folders {
			if m := strings.TrimRight(pattern, "*%"); m == strings.ToLower(f) || m != pattern && strings.HasPrefix(strings.ToLower(f), m) {
				use := map[string]string{"Drafts": ` \Drafts`, "Sent": ` \Sent`, "Trash": ` \Trash`}[f]
				x.line(`* %s (\HasNoChildren%s) "/" %s`, verb, use, f)
			}
		}
		done("List")
	case "NAMESPACE":
		x.line(`* NAMESPACE (("" "/")) NIL NIL`)
		done("Namespace")
	case "ENABLE":
		x.line("* ENABLED")
		x.line("%s OK Enabled (0.001 + 0.000 secs).", tag)
	case "SELECT", "EXAMINE":
		f, ok := folder(arg(0))
		if !ok {
			x.selected = ""
			x.line("%s NO [NONEXISTENT] Mailbox doesn't exist: %s (0.001 + 0.000 secs).", tag, wire.OneLine(f, 200))
			break
		}
		x.selected, x.readOnly = f, verb == "EXAMINE"
		l := x.messages()
		perm := `(\Answered \Flagged \Deleted \Seen \Draft \*)] Flags permitted.`
		if x.readOnly {
			perm = "()] Read-only mailbox."
		}
		x.line(`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`)
		x.line("* OK [PERMANENTFLAGS %s", perm)
		x.line("* %d EXISTS", len(l))
		x.line("* 0 RECENT")
		next := 1
		for i, m := range l {
			if !m.seen {
				x.line("* OK [UNSEEN %d] First unseen.", i+1)
				break
			}
		}
		if len(l) > 0 {
			next = l[len(l)-1].uid + 1
		}
		x.line("* OK [UIDVALIDITY %d] UIDs valid", x.d.Machine.Installed.Unix())
		x.line("* OK [UIDNEXT %d] Predicted next UID", next)
		x.line("%s OK [%s] %s completed (0.002 + 0.000 + 0.001 secs).", tag, map[bool]string{false: "READ-WRITE", true: "READ-ONLY"}[x.readOnly], map[bool]string{false: "Select", true: "Examine"}[x.readOnly])
	case "STATUS":
		f, ok := folder(arg(0))
		if !ok {
			x.line("%s NO [NONEXISTENT] Mailbox doesn't exist: %s (0.001 + 0.000 secs).", tag, wire.OneLine(f, 200))
			break
		}
		l, unseen, next := []*message(nil), 0, 1
		if f == "INBOX" {
			l = x.box
		}
		for _, m := range l {
			if !m.seen {
				unseen++
			}
			next = m.uid + 1
		}
		var v []string
		for _, t := range a[1:] {
			k := strings.ToUpper(t.s)
			if n, ok := map[string]int{"MESSAGES": len(l), "RECENT": 0, "UNSEEN": unseen, "UIDNEXT": next, "UIDVALIDITY": int(x.d.Machine.Installed.Unix())}[k]; ok && len(v) < 8 {
				v = append(v, k+" "+strconv.Itoa(n))
			}
		}
		x.line("* STATUS %s (%s)", f, strings.Join(v, " "))
		done("Status")
	case "CREATE", "DELETE", "RENAME", "SUBSCRIBE", "UNSUBSCRIBE", "SETACL", "SETMETADATA":
		if _, ok := folder(arg(0)); ok && verb == "CREATE" {
			x.line("%s NO [ALREADYEXISTS] Mailbox already exists (0.001 + 0.000 secs).", tag)
			break
		}
		x.line("%s NO [NOPERM] Permission denied (0.001 + 0.000 secs).", tag)
	case "APPEND":
		if len(a) < 2 || !a[len(a)-1].text {
			x.line("%s BAD Error in IMAP command APPEND: Invalid arguments (0.001 + 0.000 secs).", tag)
			return 1
		}
		msg := a[len(a)-1].s
		sum, saved := x.d.Quarantine.Put([]byte(msg))
		wire.Note(x.c.Sess, "mail.append", "folder", arg(0), "sha256", sum, "saved", saved, "size", len(msg), "text", msg[:min(len(msg), 4096)])
		x.line("%s OK [APPENDUID %d %d] Append completed (0.002 + 0.000 + 0.001 secs).", tag, x.d.Machine.Installed.Unix(), 1+len(x.box))
	case "IDLE":
		x.line("+ idling")
		if !x.flush() {
			return -1
		}
		if _, err := x.r.Line(1024); err != nil {
			return -1
		}
		done("Idle")
	default:
		return x.inFolder(tag, verb, a, uid, done)
	}
	return 0
}

func (x *imapConn) open(tag, user string) {
	x.in, x.box = true, mailbox(x.d.Machine, user)
	x.line("* CAPABILITY %s", postLogin)
	x.line("%s OK Logged in", tag)
}

// messages lists the open folder. Only the inbox has anything in it.
func (x *imapConn) messages() []*message {
	if x.selected == "INBOX" {
		return x.box
	}
	return nil
}

// inFolder carries out the commands that need an open folder.
func (x *imapConn) inFolder(tag, verb string, a []token, uid bool, done func(string)) int {
	if !slices.Contains([]string{"FETCH", "SEARCH", "SORT", "THREAD", "STORE", "COPY", "MOVE", "EXPUNGE", "CLOSE", "UNSELECT", "CHECK"}, verb) {
		x.line("%s BAD Error in IMAP command received by server.", tag)
		return 1
	}
	if x.selected == "" {
		x.line("%s BAD No mailbox selected (0.001 + 0.000 secs).", tag)
		return 1
	}
	l := x.messages()
	hit := make([]bool, len(l))
	if len(a) > 0 {
		hit = inSet(a[0].s, l, uid)
	}
	switch verb {
	case "FETCH":
		if len(a) < 2 {
			x.line("%s BAD Error in IMAP command FETCH: Missing arguments (0.001 + 0.000 secs).", tag)
			return 1
		}
		var items []string
		for _, t := range a[1:] {
			if t.s != "(" && t.s != ")" && len(items) < 32 {
				items = append(items, macros(strings.ToUpper(t.s))...)
			}
		}
		if uid && !slices.Contains(items, "UID") {
			items = append([]string{"UID"}, items...)
		}
		for i, m := range l {
			if hit[i] {
				x.fetch(i+1, m, items)
				if x.out.Len() > 256<<10 && !x.flush() {
					return -1
				}
			}
		}
		done("Fetch")
	case "SEARCH", "SORT", "THREAD":
		var n []string
		for i, m := range l {
			if x.found(m, i, a, uid) {
				if uid {
					i = m.uid - 1
				}
				n = append(n, strconv.Itoa(i+1))
			}
		}
		x.line("%s", strings.TrimSpace("* "+verb+" "+strings.Join(n, " ")))
		done("Search")
	case "STORE":
		set := false
		for _, t := range a[min(1, len(a)):] {
			set = set || strings.HasPrefix(t.s, "+") || strings.EqualFold(t.s, "FLAGS")
			for i, m := range l {
				if hit[i] && !x.readOnly {
					switch strings.ToLower(t.s) {
					case `\deleted`:
						m.deleted = set
					case `\seen`:
						m.seen = set
					}
				}
			}
		}
		for i, m := range l {
			if hit[i] {
				x.line("* %d FETCH (FLAGS (%s))", i+1, m.flags())
			}
		}
		done("Store")
	case "COPY", "MOVE":
		x.line("%s NO [NOPERM] Permission denied (0.001 + 0.000 secs).", tag)
	case "EXPUNGE", "CLOSE", "UNSELECT", "CHECK":
		if verb == "EXPUNGE" || verb == "CLOSE" && !x.readOnly {
			kept := make([]*message, 0, len(l))
			for _, m := range l {
				if !m.deleted {
					kept = append(kept, m)
				} else if verb == "EXPUNGE" {
					x.line("* %d EXPUNGE", len(kept)+1)
				}
			}
			if x.selected == "INBOX" {
				x.box = kept
			}
		}
		if verb == "CLOSE" || verb == "UNSELECT" {
			x.selected = ""
		}
		done(verb[:1] + strings.ToLower(verb[1:]))
	}
	return 0
}

func (m *message) flags() string {
	var f []string
	if m.deleted {
		f = append(f, `\Deleted`)
	}
	if m.seen {
		f = append(f, `\Seen`)
	}
	return strings.Join(f, " ")
}

// inSet marks the messages a set such as 1,3:* names.
func inSet(set string, l []*message, uid bool) []bool {
	hit := make([]bool, len(l))
	last := len(l)
	if uid && last > 0 {
		last = l[last-1].uid
	}
	num := func(s string) int {
		if s == "*" {
			return last
		}
		n, _ := strconv.Atoi(s)
		return n
	}
	for i, part := range strings.SplitN(set, ",", 1000) {
		if i == 999 {
			break
		}
		from, to, ranged := strings.Cut(part, ":")
		lo := num(from)
		hi := lo
		if ranged {
			hi = num(to)
		}
		if lo > hi {
			lo, hi = hi, lo
		}
		for i, m := range l {
			n := i + 1
			if uid {
				n = m.uid
			}
			hit[i] = hit[i] || n >= lo && n <= hi && lo > 0
		}
	}
	return hit
}

// found applies the search keys that people use; the others match everything.
func (x *imapConn) found(m *message, i int, a []token, uid bool) bool {
	arg := func(k int) string {
		if k < len(a) {
			return strings.ToLower(a[k].s)
		}
		return ""
	}
	for k := 0; k < len(a); k++ {
		ok := true
		switch key := strings.ToUpper(a[k].s); key {
		case "SEEN":
			ok = m.seen
		case "UNSEEN", "NEW":
			ok = !m.seen
		case "DELETED":
			ok = m.deleted
		case "UNDELETED", "UNDRAFT":
			ok = !m.deleted
		case "FLAGGED", "ANSWERED", "DRAFT", "OLD":
			ok = false
		case "TEXT", "BODY":
			k++
			ok = strings.Contains(strings.ToLower(m.text()), arg(k))
		case "SUBJECT":
			k++
			ok = strings.Contains(strings.ToLower(m.subject), arg(k))
		case "FROM":
			k++
			ok = strings.Contains(strings.ToLower(m.from[0]+" "+m.from[1]), arg(k))
		case "TO", "CC", "BCC":
			k++
			ok = key == "TO" && strings.Contains(strings.ToLower(m.to), arg(k))
		case "SINCE", "SENTSINCE", "BEFORE", "SENTBEFORE", "ON", "SENTON":
			k++
			day, err := time.Parse("2-Jan-2006", textproto.TrimString(arg(k)))
			ok = err == nil && (strings.HasSuffix(key, "SINCE") && !m.at.Before(day) || strings.HasSuffix(key, "BEFORE") && m.at.Before(day) || strings.HasSuffix(key, "ON") && m.at.Truncate(24*time.Hour).Equal(day))
		case "HEADER":
			k += 2
			ok = strings.Contains(strings.ToLower(m.head), arg(k-1)+": ") && strings.Contains(strings.ToLower(m.head), arg(k))
		case "UID":
			k++
			ok = inSet(arg(k), []*message{m}, true)[0]
		case "CHARSET", "LARGER", "SMALLER", "KEYWORD", "UNKEYWORD":
			k++
		default:
			if key != "" && strings.Trim(key, "0123456789:*,") == "" {
				ok = inSet(key, x.messages(), false)[i]
			}
		}
		if !ok {
			return false
		}
	}
	return true
}

func macros(k string) []string {
	switch k {
	case "ALL":
		return []string{"FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE"}
	case "FAST":
		return []string{"FLAGS", "INTERNALDATE", "RFC822.SIZE"}
	case "FULL":
		return []string{"FLAGS", "INTERNALDATE", "RFC822.SIZE", "ENVELOPE", "BODY"}
	}
	return []string{k}
}

func quote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

func (x *imapConn) fetch(n int, m *message, items []string) {
	var out []string
	person := func(name, addr string) string {
		box, host, _ := strings.Cut(addr, "@")
		if name == "" {
			name = "NIL"
		} else {
			name = quote(name)
		}
		return fmt.Sprintf("((%s NIL %s %s))", name, quote(box), quote(host))
	}
	structure := fmt.Sprintf(`("text" "plain" ("charset" "us-ascii") NIL NIL "7bit" %d %d`, len(m.body), strings.Count(m.body, "\n"))
	for _, k := range items {
		switch k {
		case "UID":
			out = append(out, fmt.Sprintf("UID %d", m.uid))
		case "FLAGS":
			out = append(out, "FLAGS ("+m.flags()+")")
		case "INTERNALDATE":
			out = append(out, "INTERNALDATE "+quote(m.at.UTC().Format("02-Jan-2006 15:04:05 -0700")))
		case "RFC822.SIZE":
			out = append(out, fmt.Sprintf("RFC822.SIZE %d", len(m.text())))
		case "ENVELOPE":
			from := person(m.from[0], m.from[1])
			id, _, _ := strings.Cut(m.head[strings.Index(m.head, "Message-ID: ")+12:], "\r\n")
			out = append(out, fmt.Sprintf("ENVELOPE (%s %s %s %s %s %s NIL NIL NIL %s)", quote(m.at.UTC().Format("Mon, 02 Jan 2006 15:04:05 -0700")), quote(m.subject), from, from, from, person("", m.to), quote(id)))
		case "BODYSTRUCTURE":
			out = append(out, "BODYSTRUCTURE "+structure+" NIL NIL NIL NIL)")
		case "BODY":
			out = append(out, "BODY "+structure+")")
		case "RFC822":
			out = append(out, literally("RFC822", m.text()))
			m.seen = m.seen || !x.readOnly
		case "RFC822.HEADER":
			out = append(out, literally("RFC822.HEADER", m.head))
		case "RFC822.TEXT":
			out = append(out, literally("RFC822.TEXT", m.body))
		default:
			sec, ok := strings.CutPrefix(k, "BODY.PEEK[")
			if !ok {
				if sec, ok = strings.CutPrefix(k, "BODY["); !ok {
					continue
				}
				m.seen = m.seen || !x.readOnly
			}
			sec, partial, _ := strings.Cut(sec, "]")
			v := section(m, sec)
			name := "BODY[" + sec + "]"
			var from, size int
			if n, _ := fmt.Sscanf(partial, "<%d.%d>", &from, &size); n == 2 && from >= 0 && size > 0 {
				v = v[min(from, len(v)):]
				v = v[:min(size, len(v))]
				name += fmt.Sprintf("<%d>", from)
			}
			out = append(out, literally(name, v))
		}
	}
	x.line("* %d FETCH (%s)", n, strings.Join(out, " "))
}

func literally(name, v string) string { return fmt.Sprintf("%s {%d}\r\n%s", name, len(v), v) }

func section(m *message, sec string) string {
	name, fields, _ := strings.Cut(sec, " ")
	switch name {
	case "":
		return m.text()
	case "HEADER":
		return m.head
	case "TEXT", "1":
		return m.body
	case "HEADER.FIELDS", "HEADER.FIELDS.NOT":
		want := strings.Fields(strings.Trim(fields, "()"))
		var b strings.Builder
		keep := false
		for l := range strings.SplitAfterSeq(strings.TrimSuffix(m.head, "\r\n"), "\r\n") {
			if !strings.HasPrefix(l, "\t") {
				k, _, _ := strings.Cut(l, ":")
				keep = slices.Contains(want, strings.ToUpper(k)) == (name == "HEADER.FIELDS")
			}
			if keep {
				b.WriteString(l)
			}
		}
		return b.String() + "\r\n"
	}
	return ""
}
