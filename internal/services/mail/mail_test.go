package mail

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"io"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/quarantine"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestSMTPSession(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	dir := t.TempDir()
	d.Quarantine = &quarantine.Store{Dir: dir}
	c := wiretest.Dial(t, wiretest.With(t, NewSMTP, d), "smtp")
	host := d.Machine.FQDN()
	c.Ask("EHLO bot\r\n", "220 "+host+" ESMTP Postfix (Ubuntu)\r\n250-"+host+"\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-VRFY\r\n250-ETRN\r\n250-STARTTLS\r\n250-AUTH PLAIN LOGIN CRAM-MD5\r\n250-ENHANCEDSTATUSCODES\r\n250-8BITMIME\r\n250-DSN\r\n250-SMTPUTF8\r\n250 CHUNKING\r\n")
	c.Ask("HELP\r\n", "500 5.5.2 Error: command not recognized\r\n")
	c.Ask("RCPT TO:<x@example.com>\r\n", "503 5.5.1 Error: need MAIL command\r\n")
	c.Ask("AUTH LOGIN\r\n", "334 VXNlcm5hbWU6\r\n")
	c.Ask(b64("info@example.com")+"\r\n", "334 UGFzc3dvcmQ6\r\n")
	c.Ask(b64("info123")+"\r\n", "235 2.7.0 Authentication successful\r\n")
	c.Ask("MAIL FROM:<a@example.com> SIZE=99\r\nRCPT TO:<b@example.net>\r\nRCPT TO: <c@example.net>\r\nDATA\r\n", "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n250 2.1.5 Ok\r\n354 End data with <CR><LF>.<CR><LF>\r\n")
	exe := "MZ\x90\x00 pretend"
	c.Send("Subject: =?utf-8?B?" + b64("Überweisung") + "?=\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n..dot\n.\nstill going\r\n--b\r\nContent-Type: application/octet-stream; name=\"invoice.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + b64(exe) + "\r\n--b--\r\n.\r\n")
	if got := c.Until("\r\n"); !strings.HasPrefix(got, "250 2.0.0 Ok: queued as ") {
		t.Fatalf("%q", got)
	}
	c.Ask("QUIT\r\n", "221 2.0.0 Bye\r\n")
	ev := c.End()
	wiretest.Login(t, ev, "info@example.com", "info123")
	m := wiretest.Find(t, ev, "mail.message", nil)
	if m.Data["subject"] != "Überweisung" || len(m.Data["to"].([]string)) != 2 || !strings.Contains(m.Data["body"].(string), `\r\n.dot\n.\nstill going`) {
		t.Errorf("%+v", m.Data)
	}
	wiretest.Find(t, ev, event.Forward, func(e event.Event) bool { return e.Data["target"] == "b@example.net, c@example.net" })
	up := wiretest.Find(t, ev, event.FileUpload, nil)
	if up.File != "invoice.exe" || int(up.Size) != len(exe) || up.Data["saved"] != true {
		t.Errorf("%+v", up)
	}
	found := false
	_ = filepath.Walk(dir, func(p string, _ os.FileInfo, _ error) error {
		found = found || strings.Contains(p, up.SHA256)
		return nil
	})
	if !found {
		t.Error("the attachment is not in the quarantine")
	}
}

func TestSMTPAuth(t *testing.T) {
	s := wiretest.Make(t, NewSMTP)
	c := wiretest.Dial(t, s, "smtp")
	c.Until("\r\n")
	c.Ask("AUTH PLAIN "+b64("\x00root\x00toor")+"\r\n", "235 2.7.0 Authentication successful\r\n")
	wiretest.Login(t, c.End(), "root", "toor")
	c = wiretest.Dial(t, s, "smtp")
	c.Until("\r\n")
	c.Ask("AUTH PLAIN !!!\r\n", "535 5.7.8 Error: authentication failed: Invalid base64 data\r\n")
	c.Ask("AUTH CRAM-MD5\r\n", "334 ")
	ch, _ := base64.StdEncoding.DecodeString(strings.TrimSpace(c.Until("\r\n")))
	h := hmac.New(md5.New, []byte("secret"))
	h.Write(ch)
	c.Ask(b64("bob "+hex.EncodeToString(h.Sum(nil)))+"\r\n", "235 2.7.0 Authentication successful\r\n")
	wiretest.Login(t, c.End(), "bob", "secret")
}

func TestStartTLS(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, NewSMTP), "smtp")
	c.Until("\r\n")
	c.Ask("STARTTLS\r\n", "220 2.0.0 Ready to start TLS\r\n")
	tc := tls.Client(c.Conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a test
	_, _ = io.WriteString(tc, "EHLO x\r\nQUIT\r\n")
	b, _ := io.ReadAll(tc)
	if !strings.HasSuffix(string(b), "221 2.0.0 Bye\r\n") || strings.Contains(string(b), "STARTTLS") {
		t.Errorf("%q", b)
	}
	c.End()
	c = wiretest.Dial(t, wiretest.Make(t, NewIMAP, "tls", "implicit"), "imap")
	tc = tls.Client(c.Conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // a test
	b = make([]byte, 5)
	if _, _ = io.ReadFull(tc, b); string(b) != "* OK " {
		t.Errorf("%q", b)
	}
	c.End()
}

func TestSMTPLimits(t *testing.T) {
	s := wiretest.Make(t, NewSMTP)
	c := wiretest.Dial(t, s, "smtp")
	c.Until("\r\n")
	c.Ask("MAIL FROM:<>\r\nRCPT TO:<x@example.com>\r\nDATA\r\n", "250 2.1.0 Ok\r\n250 2.1.5 Ok\r\n354 End data with <CR><LF>.<CR><LF>\r\n")
	big := strings.Repeat(strings.Repeat("x", 99998)+"\r\n", 110)
	c.Ask(big+".\r\n", "552 5.3.4 Message size exceeds fixed limit\r\n")
	c.Ask("NOOP\r\n", "250 2.0.0 Ok\r\n")
	c.End()
	c = wiretest.Dial(t, s, "smtp")
	c.Send(strings.Repeat("WHAT\r\n", 30))
	if got := c.All(); strings.Count(got, "\n") != 22 || !strings.Contains(got, "421 4.7.0 ") {
		t.Errorf("%q", got)
	}
	c.End()
	in := "MAIL FROM:<a>\r\nRCPT TO:<b>\r\n"
	wiretest.Junk(t, s, "AUTH PLAIN\r\n", in+"DATA\r\nx", in+"BDAT 99999999 LAST\r\n", in+"BDAT -1\r\n", in+"BDAT 9000000\r\nx", in+"DATA\r\nContent-Type: multipart/mixed; boundary=\"\"\r\n\r\n--\r\n.\r\n", "MAIL FROM:<", "RCPT\r\nMAIL\r\nBDAT\r\nAUTH\r\n")
}

// Hostile nesting ends, and a part that is not what it says does no harm.
func TestAttachments(t *testing.T) {
	msg := "x"
	for range 50 {
		msg = "Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n" + msg + "\r\n--b--\r\n"
	}
	msg = "Content-Type: multipart/mixed; boundary=b\r\n\r\n" + strings.Repeat("--b\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n!!\r\n", 100) + msg
	m, err := mail.ReadMessage(strings.NewReader(msg))
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	if got := attachments(m.Header.Get("Content-Type"), "", "", m.Body, 0, &n); len(got) > maxParts {
		t.Errorf("%d parts", len(got))
	}
}

func TestPOP3(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, NewPOP3), "pop3")
	c.Ask("CAPA\r\n", "+OK Dovecot (Ubuntu) ready.\r\n+OK\r\nCAPA\r\nTOP\r\nUIDL\r\nRESP-CODES\r\nPIPELINING\r\nAUTH-RESP-CODE\r\nSTLS\r\nUSER\r\nSASL PLAIN LOGIN\r\n.\r\n")
	c.Ask("STAT\r\n", "-ERR Unknown command.\r\n")
	c.Ask("USER mlops\r\nPASS a b\r\n", "+OK\r\n+OK Logged in.\r\n")
	c.Ask("STAT\r\n", "+OK 3 ")
	c.Until("\r\n")
	c.Send("RETR 2\r\n")
	got := c.Until("\r\n.\r\n")
	if !strings.Contains(got, "postgres   gateway / ") || !strings.Contains(got, "\r\nTo: mlops@") {
		t.Errorf("%q", got)
	}
	if m, err := mail.ReadMessage(strings.NewReader(got[strings.Index(got, "\r\n")+2:])); err != nil {
		t.Error(err)
	} else if at, err := m.Header.Date(); err != nil || at.After(testkit.Now) {
		t.Errorf("dated %v: %v", at, err)
	}
	c.Ask("DELE 1\r\nLIST 1\r\nTOP 2 0\r\n", "+OK Marked to be deleted.\r\n-ERR There's no message 1.\r\n+OK\r\n")
	c.Until("\r\n\r\n.\r\n")
	c.Ask("QUIT\r\n", "+OK Logging out.\r\n")
	wiretest.Login(t, c.End(), "mlops", "a b")
	wiretest.Junk(t, wiretest.Make(t, NewPOP3), "USER a\r\nPASS b\r\nRETR 99999999999999999999\r\nRETR -1\r\nTOP 1 -1\r\nTOP\r\nDELE\r\nUIDL 7\r\n", "AUTH PLAIN\r\n", "AUTH\r\nAUTH X\r\n")
}

func TestIMAP(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, NewIMAP), "imap")
	c.Until("ready.\r\n")
	c.Ask("a1 FETCH 1 ALL\r\n", "a1 BAD Error in IMAP command received by server.\r\n")
	c.Ask("a2 LOGIN {5}\r\n", "+ OK\r\n")
	c.Ask("admin \"pass \\\"word\"\r\n", "* CAPABILITY IMAP4rev1 ")
	c.Until("a2 OK Logged in\r\n")
	c.Ask("a3 LIST \"\" \"*\"\r\n", `* LIST (\HasNoChildren) "/" INBOX`+"\r\n")
	c.Until("a3 OK List completed (0.001 + 0.000 secs).\r\n")
	c.Ask("a4 SELECT inbox\r\n", `* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`+"\r\n")
	if got := c.Until("a4 OK [READ-WRITE] Select completed (0.002 + 0.000 + 0.001 secs).\r\n"); !strings.Contains(got, "* 3 EXISTS\r\n") {
		t.Errorf("%q", got)
	}
	c.Ask("a5 SEARCH BODY \"registry\"\r\n", "* SEARCH 2 3\r\na5 OK ")
	c.Until("\r\n")
	c.Send("a6 FETCH 2 (FLAGS BODY.PEEK[HEADER.FIELDS (SUBJECT)] BODY[TEXT]<0.2>)\r\n")
	if got := c.Until("a6 OK"); !strings.HasPrefix(got, "* 2 FETCH (FLAGS () BODY[HEADER.FIELDS (SUBJECT)] {") || !strings.Contains(got, "BODY[TEXT]<0> {2}\r\nHi)") {
		t.Errorf("%q", got)
	}
	c.Until("\r\n")
	c.Send("a7 UID FETCH 1:* (ENVELOPE BODYSTRUCTURE RFC822.SIZE)\r\n")
	if got := c.Until("a7 OK"); strings.Count(got, "UID ") != 3 || !strings.Contains(got, `(("Alertmanager" NIL "alertmanager" "mon01.`) {
		t.Errorf("%q", got)
	}
	c.Until("\r\n")
	c.Ask("a8 STORE 1 +FLAGS (\\Deleted)\r\na9 EXPUNGE\r\n", "* 1 FETCH (FLAGS (\\Deleted))\r\na8 OK Store completed (0.001 + 0.000 secs).\r\n* 1 EXPUNGE\r\n")
	c.Until("a9 OK Expunge completed (0.001 + 0.000 secs).\r\n")
	c.Ask("b1 LOGOUT\r\n", "* BYE Logging out\r\nb1 OK ")
	ev := c.End()
	wiretest.Login(t, ev, "admin", `pass "word`)
	in := "a LOGIN x y\r\na SELECT INBOX\r\n"
	wiretest.Junk(t, wiretest.Make(t, NewIMAP), "a LOGIN {99999999999}\r\n", "a LOGIN {2000000}\r\n", "a LOGIN {5+}\r\nab", in+"a FETCH 1:99999999999999999999 (BODY[]<9999999.9>)\r\n", in+"a STORE\r\na SEARCH\r\na UID\r\na FETCH\r\na STATUS\r\na SEARCH HEADER\r\na APPEND\r\n", in+"a SEARCH "+strings.Repeat("(", 5000)+"\r\n", in+"a FETCH 0 BODY["+strings.Repeat("[", 5000)+"\r\n", "a AUTHENTICATE PLAIN =\r\n", in+"a IDLE\r\n")
}

func fuzz(f *testing.F, make svc.Factory, seeds ...string) {
	f.Helper()
	for _, s := range seeds {
		f.Add([]byte(s))
	}
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := make(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}

func FuzzSMTP(f *testing.F) {
	fuzz(f, NewSMTP, "EHLO x\r\nMAIL FROM:<a@b>\r\nRCPT TO:<c@d>\r\nDATA\r\nSubject: x\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\nContent-Disposition: attachment; filename=x\r\n\r\ny\r\n--b--\r\n.\r\nQUIT\r\n",
		"AUTH PLAIN AGEAYg==\r\n", "AUTH LOGIN\r\nYQ==\r\nYg==\r\n", "AUTH CRAM-MD5\r\nYSBi\r\n", "MAIL FROM:<a>\r\nRCPT TO:<b>\r\nBDAT 3\r\nabcBDAT 0 LAST\r\n")
}

func FuzzPOP3(f *testing.F) {
	fuzz(f, NewPOP3, "USER a\r\nPASS b\r\nLIST\r\nUIDL 1\r\nTOP 1 2\r\nRETR 2\r\nDELE 3\r\nRSET\r\n", "AUTH PLAIN AGEAYg==\r\n")
}

func FuzzIMAP(f *testing.F) {
	in := "a LOGIN x y\r\na SELECT INBOX\r\n"
	fuzz(f, NewIMAP, in+"a FETCH 1:* (FULL BODY[1]<1.2> BODY.PEEK[HEADER.FIELDS.NOT (TO)])\r\n", in+"a UID SEARCH UID 1:* SINCE 1-Jan-2026 HEADER To x\r\na UID STORE 1:* FLAGS \\Seen\r\na CLOSE\r\n", "a LOGIN {1}\r\nx {1+}\r\ny\r\na STATUS INBOX (MESSAGES UIDNEXT)\r\na APPEND INBOX {3+}\r\nabc\r\n", in+"a IDLE\r\nDONE\r\na LIST \"\" %\r\n")
}
