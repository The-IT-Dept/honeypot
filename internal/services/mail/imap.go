package mail

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"mime"
	netmail "net/mail"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/svc"
)

type imap struct {
	d     svc.Deps
	posts *wire.Sources[*post]
}

// NewIMAP makes the IMAP service, posing as Dovecot.
func NewIMAP(d svc.Deps) (any, error) { return &imap{d, offices(d)}, options(d, "imap") }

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
	user     string
	readOnly bool
	post     *post
	box      *box
	selected *folder
	view     []*message // what is in it, as far as the client has been told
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
			if login(x.d, x.c.Sess, arg(0), arg(1), "LOGIN") != nil {
				refuse(ctx)
				x.line("%s NO [AUTHENTICATIONFAILED] Authentication failed.", tag)
				return 0
			}
			x.open(tag, arg(0))
			return 0
		case "AUTHENTICATE":
			user, err := sasl(x.d, x.c.Sess, x.d.Machine.FQDN(), arg(0), arg(1), func(ch string) (string, error) {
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
			case errors.Is(err, errBase64), errors.Is(err, errDenied):
				refuse(ctx)
				x.line("%s NO [AUTHENTICATIONFAILED] Authentication failed.", tag)
			default:
				return -1
			}
			return 1
		}
		x.line("%s BAD Error in IMAP command received by server.", tag)
		return 1
	}
	if verb == "IDLE" {
		x.line("+ idling")
		if !x.flush() {
			return -1
		}
		if _, err := x.r.Line(1024); err != nil {
			return -1
		}
	}
	x.post.mu.Lock()
	defer func() {
		moved := x.box.moved && !x.box.loose
		if x.post.mu.Unlock(); moved {
			x.post.spool(wire.FS(x.d, x.c.Sess), x.user)
		}
	}()
	missing := func(code, name string) {
		x.line("%s NO [%s] Mailbox doesn't exist: %s (0.001 + 0.000 secs).", tag, code, wire.OneLine(name, 200))
	}
	uid := verb == "UID"
	if uid {
		verb = strings.ToUpper(arg(0))
		a = a[min(1, len(a)):]
	}
	switch verb {
	case "LIST", "LSUB", "XLIST":
		if arg(1) == "" {
			x.line(`* LIST (\Noselect) "/" ""`)
		}
		for _, f := range x.box.folders {
			if !like(arg(1), f.name) {
				continue
			}
			kids := `\HasNoChildren`
			if slices.ContainsFunc(x.box.folders, func(o *folder) bool { return strings.HasPrefix(o.name, f.name+"/") }) {
				kids = `\HasChildren`
			}
			x.line(`* %s (%s%s) "/" %s`, verb, kids, map[string]string{"Drafts": ` \Drafts`, "Sent": ` \Sent`, "Trash": ` \Trash`}[f.name], atom(f.name))
		}
		done("List")
	case "NAMESPACE":
		x.line(`* NAMESPACE (("" "/")) NIL NIL`)
		done("Namespace")
	case "ENABLE":
		x.line("* ENABLED")
		x.line("%s OK Enabled (0.001 + 0.000 secs).", tag)
	case "SELECT", "EXAMINE":
		x.selected, x.readOnly = x.box.find(arg(0)), verb == "EXAMINE"
		if x.selected == nil {
			missing("NONEXISTENT", arg(0))
			break
		}
		x.view = slices.Clone(x.selected.l)
		l := x.view
		perm := `(\Answered \Flagged \Deleted \Seen \Draft \*)] Flags permitted.`
		if x.readOnly {
			perm = "()] Read-only mailbox."
		}
		x.line(`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`)
		x.line("* OK [PERMANENTFLAGS %s", perm)
		x.line("* %d EXISTS", len(l))
		x.line("* 0 RECENT")
		for i, m := range l {
			if !m.has(`\Seen`) {
				x.line("* OK [UNSEEN %d] First unseen.", i+1)
				break
			}
		}
		x.line("* OK [UIDVALIDITY %d] UIDs valid", x.selected.valid)
		x.line("* OK [UIDNEXT %d] Predicted next UID", x.selected.next)
		x.line("%s OK [%s] %s completed (0.002 + 0.000 + 0.001 secs).", tag, map[bool]string{false: "READ-WRITE", true: "READ-ONLY"}[x.readOnly], map[bool]string{false: "Select", true: "Examine"}[x.readOnly])
	case "STATUS":
		f := x.box.find(arg(0))
		if f == nil {
			missing("NONEXISTENT", arg(0))
			break
		}
		unseen, size := 0, 0
		for _, m := range f.l {
			if size += len(m.head) + len(m.body); !m.has(`\Seen`) {
				unseen++
			}
		}
		var v []string
		for _, t := range a[1:] {
			k := strings.ToUpper(t.s)
			if n, ok := map[string]int{"MESSAGES": len(f.l), "RECENT": 0, "UNSEEN": unseen, "UIDNEXT": f.next, "UIDVALIDITY": int(f.valid), "SIZE": size}[k]; ok && len(v) < 8 {
				v = append(v, k+" "+strconv.Itoa(n))
			}
		}
		x.line("* STATUS %s (%s)", atom(f.name), strings.Join(v, " "))
		done("Status")
	case "CREATE", "DELETE", "RENAME":
		x.arrange(tag, verb, strings.TrimSuffix(arg(0), "/"), arg(1), missing, done)
	case "SUBSCRIBE", "UNSUBSCRIBE":
		if x.box.find(arg(0)) == nil && verb == "SUBSCRIBE" {
			missing("NONEXISTENT", arg(0))
			break
		}
		done(verb[:1] + strings.ToLower(verb[1:]))
	case "APPEND":
		if len(a) < 2 || !a[len(a)-1].text {
			x.line("%s BAD Error in IMAP command APPEND: Invalid arguments (0.001 + 0.000 secs).", tag)
			return 1
		}
		msg := a[len(a)-1].s
		sum, saved := x.d.Quarantine.Put([]byte(msg))
		wire.Note(x.c.Sess, "mail.append", "folder", arg(0), "sha256", sum, "saved", saved, "size", len(msg), "text", msg[:min(len(msg), 4096)])
		f := x.box.find(arg(0))
		if f == nil {
			missing("TRYCREATE", arg(0))
			break
		}
		m := parse(strings.Clone(msg), time.Now())
		for i, t := range a[1 : len(a)-1] {
			if at, err := time.Parse("_2-Jan-2006 15:04:05 -0700", t.s); err == nil && t.text {
				m.at = at
			} else if i > 0 && !t.text && t.s != ")" && flagged(t.s) {
				m.flag(t.s, true)
			}
		}
		if !x.post.add(x.box, f, m) {
			x.line("%s NO [OVERQUOTA] Quota exceeded (mailbox for user is full) (0.001 + 0.000 secs).", tag)
			break
		}
		x.sync()
		x.line("%s OK [APPENDUID %d %d] Append completed (0.002 + 0.000 + 0.001 secs).", tag, f.valid, f.next-1)
	case "IDLE", "CHECK":
		x.sync()
		done(verb[:1] + strings.ToLower(verb[1:]))
	default:
		return x.inFolder(tag, verb, a, uid, done)
	}
	return 0
}

func (x *imapConn) open(tag, user string) {
	x.in, x.user, x.post = true, strings.Clone(user), x.posts.For(x.c.Sess.Src.Addr())
	x.post.mu.Lock()
	x.box = x.post.box(user)
	x.post.mu.Unlock()
	x.line("* CAPABILITY %s", postLogin)
	x.line("%s OK Logged in", tag)
}

// sync tells the client what has gone from the open folder and what has come, which may be another session's doing.
func (x *imapConn) sync() {
	if x.selected == nil {
		return
	}
	now := x.selected.l
	there := make(map[*message]bool, len(now))
	for _, m := range now {
		there[m] = true
	}
	n := 0
	for _, m := range x.view {
		if there[m] {
			n++
		} else {
			x.line("* %d EXPUNGE", n+1)
		}
	}
	if x.view = slices.Clone(now); len(now) > n {
		x.line("* %d EXISTS", len(now))
		x.line("* %d RECENT", len(now)-n)
	}
}

// arrange makes, removes and renames folders.
func (x *imapConn) arrange(tag, verb, name, to string, missing func(code, name string), done func(string)) {
	f, inbox := x.box.find(name), strings.EqualFold(name, "INBOX")
	if verb == "CREATE" {
		to = name
	}
	taken := x.box.find(to) != nil
	switch {
	case verb != "CREATE" && f == nil:
		missing("NONEXISTENT", name)
		return
	case verb == "DELETE" && inbox:
		x.line("%s NO [CANNOT] INBOX can't be deleted. (0.001 + 0.000 secs).", tag)
		return
	case verb != "DELETE" && taken:
		x.line("%s NO [ALREADYEXISTS] Mailbox already exists (0.001 + 0.000 secs).", tag)
		return
	case verb != "DELETE" && !named(to):
		x.line("%s NO [CANNOT] Invalid mailbox name (0.001 + 0.000 secs).", tag)
		return
	}
	switch verb {
	case "CREATE":
		if !x.box.loose && (len(x.box.folders) >= maxFolders || !x.post.q.Add(overhead)) {
			x.line("%s NO [LIMIT] Too many mailboxes (0.001 + 0.000 secs).", tag)
			return
		}
		x.box.folders = append(x.box.folders, &folder{name: strings.Clone(to), valid: time.Now().Unix(), next: 1})
	case "DELETE":
		x.post.drop(x.box, f, func(*message) bool { return true })
		x.box.folders = slices.DeleteFunc(x.box.folders, func(o *folder) bool { return o == f })
	case "RENAME":
		if inbox { // its messages move, and it stays
			x.box.folders = append(x.box.folders, &folder{name: strings.Clone(to), valid: time.Now().Unix(), next: f.next, l: f.l})
			f.l = nil
			break
		}
		for _, o := range x.box.folders {
			if rest, ok := strings.CutPrefix(o.name, name+"/"); ok && named(to+"/"+rest) {
				o.name = to + "/" + rest
			}
		}
		f.name = strings.Clone(to)
	}
	x.post.touch(x.box)
	done(verb[:1] + strings.ToLower(verb[1:]))
}

// like reports whether a folder is what LIST asks for: * is any text, and % is any within one level.
func like(pattern, name string) bool {
	if strings.EqualFold(pattern, "INBOX") {
		return name == "INBOX"
	}
	if strings.Count(pattern, "*")+strings.Count(pattern, "%") > 8 {
		return true
	}
	for i := range len(pattern) {
		switch pattern[i] {
		case '*', '%':
			for k := 0; k <= len(name); k++ {
				if like(pattern[i+1:], name[k:]) {
					return true
				}
				if pattern[i] == '%' && k < len(name) && name[k] == '/' {
					return false
				}
			}
			return false
		}
		if name == "" || name[0] != pattern[i] {
			return false
		}
		name = name[1:]
	}
	return name == ""
}

// atom quotes a name that needs it.
func atom(s string) string {
	if strings.ContainsAny(s, ` "\(){}`) {
		return quote(s)
	}
	return s
}

// inFolder carries out the commands that need an open folder.
func (x *imapConn) inFolder(tag, verb string, a []token, uid bool, done func(string)) int {
	if !slices.Contains([]string{"FETCH", "SEARCH", "SORT", "THREAD", "STORE", "COPY", "MOVE", "EXPUNGE", "CLOSE", "UNSELECT"}, verb) {
		x.line("%s BAD Error in IMAP command received by server.", tag)
		return 1
	}
	if x.selected == nil {
		x.line("%s BAD No mailbox selected (0.001 + 0.000 secs).", tag)
		return 1
	}
	arg := func(i int) string {
		if i < len(a) {
			return a[i].s
		}
		return ""
	}
	l := x.view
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
				if x.out.Len() > 256<<10 { // the others need not wait for a slow client
					x.post.mu.Unlock()
					ok := x.flush()
					x.post.mu.Lock()
					if !ok {
						return -1
					}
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
		how := strings.ToUpper(arg(1))
		quiet := strings.HasSuffix(how, ".SILENT")
		for i, m := range l {
			if !hit[i] {
				continue
			}
			if !x.readOnly && slices.Contains(x.selected.l, m) {
				if how[:min(1, len(how))] == "F" {
					m.flags = nil
				}
				for _, t := range a[min(2, len(a)):] {
					if !t.text && t.s != "(" && t.s != ")" && flagged(t.s) {
						m.flag(t.s, how[0] != '-')
					}
				}
				x.post.touch(x.box)
			}
			if !quiet {
				x.line("* %d FETCH (%sFLAGS (%s))", i+1, map[bool]string{true: "UID " + strconv.Itoa(m.uid) + " "}[uid], strings.Join(m.flags, " "))
			}
		}
		done("Store")
	case "COPY", "MOVE":
		to := x.box.find(arg(1))
		if to == nil {
			x.line("%s NO [TRYCREATE] Mailbox doesn't exist: %s (0.001 + 0.000 secs).", tag, wire.OneLine(arg(1), 200))
			break
		}
		var from, made []string
		moved := map[*message]bool{}
		for i, m := range l {
			if !hit[i] {
				continue
			}
			c := *m
			if c.bait, c.flags = 0, slices.Clone(m.flags); !x.post.add(x.box, to, &c) {
				x.line("%s NO [OVERQUOTA] Quota exceeded (mailbox for user is full) (0.001 + 0.000 secs).", tag)
				return 0
			}
			from, made, moved[m] = append(from, strconv.Itoa(m.uid)), append(made, strconv.Itoa(c.uid)), verb == "MOVE"
		}
		if from == nil {
			x.line("%s OK No messages found (0.001 + 0.000 secs).", tag)
			break
		}
		uids := fmt.Sprintf("OK [COPYUID %d %s %s]", to.valid, strings.Join(from, ","), strings.Join(made, ","))
		if verb == "COPY" {
			x.sync()
			x.line("%s %s Copy completed (0.001 + 0.000 secs).", tag, uids)
			break
		}
		x.line("* %s Moved UIDs.", uids)
		x.post.drop(x.box, x.selected, func(m *message) bool { return moved[m] })
		x.sync()
		done("Move")
	case "EXPUNGE", "CLOSE", "UNSELECT":
		if verb != "UNSELECT" && !x.readOnly {
			x.post.drop(x.box, x.selected, func(m *message) bool {
				i := slices.Index(l, m)
				return i >= 0 && m.has(`\Deleted`) && (!uid || hit[i])
			})
		}
		if verb == "EXPUNGE" {
			x.sync()
		} else {
			x.selected, x.view = nil, nil
		}
		done(verb[:1] + strings.ToLower(verb[1:]))
	}
	return 0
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
			ok = m.has(`\Seen`)
		case "UNSEEN", "NEW":
			ok = !m.has(`\Seen`)
		case "DELETED":
			ok = m.has(`\Deleted`)
		case "UNDELETED":
			ok = !m.has(`\Deleted`)
		case "FLAGGED", "ANSWERED", "DRAFT":
			ok = m.has(`\` + key)
		case "UNFLAGGED", "UNANSWERED", "UNDRAFT":
			ok = !m.has(`\` + key[2:])
		case "OLD":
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
			v, has := field(m.head, arg(k-1))
			ok = has && strings.Contains(strings.ToLower(v), arg(k))
		case "UID":
			k++
			ok = inSet(arg(k), []*message{m}, true)[0]
		case "CHARSET", "LARGER", "SMALLER", "KEYWORD", "UNKEYWORD":
			k++
		default:
			if key != "" && strings.Trim(key, "0123456789:*,") == "" {
				ok = inSet(key, x.view, false)[i]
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
	for _, k := range items {
		switch k {
		case "UID":
			out = append(out, fmt.Sprintf("UID %d", m.uid))
		case "FLAGS":
			out = append(out, "FLAGS ("+strings.Join(m.flags, " ")+")")
		case "INTERNALDATE":
			out = append(out, "INTERNALDATE "+quote(m.at.UTC().Format("02-Jan-2006 15:04:05 -0700")))
		case "RFC822.SIZE":
			out = append(out, fmt.Sprintf("RFC822.SIZE %d", len(m.text())))
		case "ENVELOPE":
			from, to := person(m.from[0], m.from[1]), "NIL"
			if a, err := netmail.ParseAddress(m.to); err == nil {
				to = person(a.Name, a.Address)
			}
			out = append(out, fmt.Sprintf("ENVELOPE (%s %s %s %s %s %s NIL NIL %s %s)", maybe(m.header("Date")), maybe(m.header("Subject")), from, from, from, to, maybe(m.header("In-Reply-To")), maybe(m.header("Message-ID"))))
		case "BODYSTRUCTURE":
			out = append(out, "BODYSTRUCTURE "+split(m.text(), 0).describe(true))
		case "BODY":
			out = append(out, "BODY "+split(m.text(), 0).describe(false))
		case "RFC822":
			out = append(out, literally("RFC822", m.text()))
			x.look(m)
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
				x.look(m)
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

// look marks a message as read.
func (x *imapConn) look(m *message) {
	if !x.readOnly && !m.has(`\Seen`) {
		m.flag(`\Seen`, true)
		x.post.touch(x.box)
	}
}

func maybe(s string) string {
	if s == "" {
		return "NIL"
	}
	return quote(wire.OneLine(s, 2000))
}

// piece is a part of a message, by its MIME headers.
type piece struct {
	head, body string
	kind       string
	params     map[string]string
	parts      []*piece
}

// split takes a message, or a part of one, to pieces.
func split(text string, depth int) *piece {
	p := &piece{body: text}
	if head, body, ok := strings.Cut(text, "\r\n\r\n"); ok {
		p.head, p.body = head+"\r\n\r\n", body
	}
	if rest, ok := strings.CutPrefix(text, "\r\n"); ok { // no headers at all
		p.head, p.body = "\r\n", rest
	}
	v, _ := field(p.head, "Content-Type")
	var err error
	if p.kind, p.params, err = mime.ParseMediaType(v); err != nil || !strings.Contains(p.kind, "/") {
		p.kind, p.params = "text/plain", map[string]string{"charset": "us-ascii"}
	}
	b := p.params["boundary"]
	if !strings.HasPrefix(p.kind, "multipart/") || b == "" || depth >= maxDepth {
		return p
	}
	l := strings.Split("\r\n"+p.body, "\r\n--"+b)
	for i, s := range l[1:] {
		if strings.HasPrefix(s, "--") || i >= maxParts {
			break
		}
		_, s, _ = strings.Cut(s, "\r\n")
		p.parts = append(p.parts, split(s, depth+1))
	}
	return p
}

// describe is the BODYSTRUCTURE of a part, or with less detail its BODY.
func (p *piece) describe(full bool) string {
	kind, sub, _ := strings.Cut(p.kind, "/")
	params := func(m map[string]string) string {
		if len(m) == 0 {
			return "NIL"
		}
		var l []string
		for _, k := range slices.Sorted(maps.Keys(m)) {
			l = append(l, quote(k)+" "+maybe(m[k]))
		}
		return "(" + strings.Join(l, " ") + ")"
	}
	disposition := "NIL"
	if v, _ := field(p.head, "Content-Disposition"); v != "" {
		if d, m, err := mime.ParseMediaType(v); err == nil {
			disposition = "(" + quote(d) + " " + params(m) + ")"
		}
	}
	if p.parts != nil {
		var b strings.Builder
		for _, x := range p.parts {
			b.WriteString(x.describe(full))
		}
		if full {
			return "(" + b.String() + " " + quote(sub) + " " + params(p.params) + " " + disposition + " NIL NIL)"
		}
		return "(" + b.String() + " " + quote(sub) + ")"
	}
	id, _ := field(p.head, "Content-ID")
	about, _ := field(p.head, "Content-Description")
	enc, _ := field(p.head, "Content-Transfer-Encoding")
	s := fmt.Sprintf("(%s %s %s %s %s %s %d", quote(kind), quote(sub), params(p.params), maybe(id), maybe(about), quote(cmp.Or(wire.OneLine(strings.ToLower(enc), 100), "7bit")), len(p.body))
	if kind == "text" {
		s += fmt.Sprintf(" %d", strings.Count(p.body, "\n"))
	}
	if full {
		s += " NIL " + disposition + " NIL NIL"
	}
	return s + ")"
}

func literally(name, v string) string { return fmt.Sprintf("%s {%d}\r\n%s", name, len(v), v) }

func section(m *message, sec string) string {
	name, fields, _ := strings.Cut(sec, " ")
	if name != "" && name[0] >= '0' && name[0] <= '9' {
		p := split(m.text(), 0)
		for n := range strings.SplitSeq(name, ".") {
			switch i, err := strconv.Atoi(n); {
			case err != nil:
				return map[string]string{"MIME": p.head, "HEADER": p.head, "TEXT": p.body}[n]
			case i >= 1 && i <= len(p.parts):
				p = p.parts[i-1]
			case i != 1 || p.parts != nil:
				return ""
			}
		}
		return p.body
	}
	switch name {
	case "":
		return m.text()
	case "HEADER":
		return m.head
	case "TEXT":
		return m.body
	case "HEADER.FIELDS", "HEADER.FIELDS.NOT":
		want := strings.Fields(strings.Trim(fields, "()"))
		var b strings.Builder
		keep := false
		for l := range strings.SplitAfterSeq(strings.TrimSuffix(m.head, "\r\n"), "\r\n") {
			if !strings.HasPrefix(l, "\t") && !strings.HasPrefix(l, " ") {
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
