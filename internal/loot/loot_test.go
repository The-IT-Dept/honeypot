package loot

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/accounts"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/world"
)

const token = "7012345678:" + "AAFabcdefghijklmnopqrstuvwxyz0123456"

// table is a visit whose state and log are the test's.
type table struct {
	*Visit
	log  []event.Event
	kept [][]byte
}

func visit(t testing.TB) *table {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	x, state := &table{}, map[string][]byte{}
	x.Visit = &Visit{IP: "203.0.113.10", Sleep: func(context.Context, time.Duration) bool { return true }, Visitor: &accounts.Visitor{M: d.Machine, Now: time.Unix(1_800_000_000, 0), Src: "198.51.100.7", Tool: "curl",
		Load: func(k string, v any) { _ = json.Unmarshal(state[k], v) },
		Save: func(k string, v any) { state[k], _ = json.Marshal(v) },
		Log:  func(e event.Event) { x.log = append(x.log, e) },
		Keep: func(b []byte) string { x.kept = append(x.kept, bytes.Clone(b)); return strings.Repeat("a", 64) }}}
	return x
}

func (x *table) ask(t testing.TB, method, raw, kind, body string) (int, string) {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	q := &http.Request{Method: method, URL: u, Host: u.Host, Header: http.Header{"Content-Type": {kind}}}
	a, ok := x.HTTP(context.Background(), u.Hostname(), u.Scheme == "https", q, []byte(body))
	if !ok {
		return 0, ""
	}
	return a.Code, string(a.Body)
}

func TestTelegram(t *testing.T) {
	const form = "application/x-www-form-urlencoded"
	for name, c := range map[string]struct {
		method, body string
		code         int
		want         string
	}{
		"getMe":            {"getMe", "", 200, `"id":7012345678,"is_bot":true`},
		"a message":        {"sendMessage", "chat_id=5&text=hello", 200, `"text":"hello"`},
		"a channel":        {"sendMessage", "chat_id=-1001234567890&text=x", 200, `"id":-1001234567890`},
		"nothing said":     {"sendMessage", "chat_id=5", 400, `"description":"Bad Request: message text is empty"`},
		"no chat":          {"sendMessage", "text=x", 400, `"description":"Bad Request: chat_id is empty"`},
		"updates":          {"getUpdates", "", 200, `{"ok":true,"result":[`},
		"no such method":   {"nothing", "", 404, `{"ok":false,"error_code":404,"description":"Not Found"}`},
		"small letters do": {"sendmessage", "chat_id=5&text=x", 200, `"ok":true`},
	} {
		x := visit(t)
		if code, s := x.ask(t, http.MethodPost, "https://api.telegram.org/bot"+token+"/"+c.method, form, c.body); code != c.code || !strings.Contains(s, c.want) || !json.Valid([]byte(s)) {
			t.Errorf("%s: %d %s", name, code, s)
		}
		for _, e := range x.log {
			if e.Data["place"] != "telegram bot 7012345678" || strings.Contains(fmt.Sprint(e), token[15:]) {
				t.Errorf("%s: in the log %v", name, e)
			}
		}
	}
	x := visit(t)
	if code, _ := x.ask(t, http.MethodGet, "https://api.telegram.org/bot123:abc/getMe", "", ""); code != 401 && code != 404 {
		t.Errorf("what is no token: %d", code)
	}
}

// Whatever ours is wrapped in, it is found.
func TestBaitInWrappings(t *testing.T) {
	x := visit(t)
	s := world.SendersOf(x.M)
	plain := "KEY=" + s.SendGrid + "\n"
	var gz, tgz bytes.Buffer
	z := gzip.NewWriter(&gz)
	_, _ = io.WriteString(z, plain)
	_ = z.Close()
	z = gzip.NewWriter(&tgz)
	w := tar.NewWriter(z)
	_ = w.WriteHeader(&tar.Header{Name: "a/.env", Mode: 0o600, Size: int64(len(plain))})
	_, _ = io.WriteString(w, plain)
	_ = w.Close()
	_ = z.Close()
	for name, b := range map[string]string{
		"plain": plain, "gzip": gz.String(), "tar": tgz.String(), "base64": base64.StdEncoding.EncodeToString([]byte(strings.Repeat("some words before it\n", 5) + plain)), "hex": hex.EncodeToString([]byte(plain)),
		"url": url.QueryEscape("a=" + plain), "base64 of tar": base64.StdEncoding.EncodeToString(tgz.Bytes()), "base64 in JSON": `{"d":"` + base64.StdEncoding.EncodeToString([]byte(plain)) + `"}`,
	} {
		if l := Baits(x.M, []byte(b)); len(l) != 1 || l[0] != "SendGrid key" {
			t.Errorf("%s: %v", name, l)
		}
	}
	if l := Baits(x.M, []byte("nothing of ours")); len(l) > 0 {
		t.Errorf("in nothing: %v", l)
	}
}

// A few kilobytes that unpack to a lot, in as many pieces as a form may have, are not all unpacked, and what is as it was
// is still found behind them.
func TestUnpackingIsBounded(t *testing.T) {
	x := visit(t)
	pack := func(b []byte) []byte {
		var o bytes.Buffer
		z := gzip.NewWriter(&o)
		_, _ = z.Write(b)
		_ = z.Close()
		return o.Bytes()
	}
	bomb := pack(pack(bytes.Repeat([]byte("QUFB"), 1<<20)))
	var b strings.Builder
	for range maxParts - 1 {
		b.WriteString("--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b\"\r\n\r\n" + string(bomb) + "\r\n")
	}
	b.WriteString("--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b\"\r\n\r\n" + world.SendersOf(x.M).SendGrid + "\r\n--x--")
	var was, is runtime.MemStats
	runtime.ReadMemStats(&was)
	x.ask(t, http.MethodPost, "https://webhook.site/11111111-2222-4333-8444-555555555555", "multipart/form-data; boundary=x", b.String())
	runtime.ReadMemStats(&is)
	if n := (is.TotalAlloc - was.TotalAlloc) >> 20; n > 100 {
		t.Errorf("%d MB for %d KB", n, b.Len()>>10)
	}
	if len(x.log) != 1 || fmt.Sprint(x.log[0].Data["baits"]) != "[SendGrid key]" {
		t.Errorf("in the log: %v", x.log)
	}
}

// What a visitor names is not kept at any length, and a secret so short that its sum would give it away has none.
func TestLittleIsKept(t *testing.T) {
	x := visit(t)
	if code, s := x.ask(t, http.MethodPost, "https://api.telegram.org/bot"+token+"/sendMessage", "application/x-www-form-urlencoded", "text=x&chat_id=@"+strings.Repeat("a", 1<<20)); code != 400 || len(s) > 200 {
		t.Errorf("%d and %d bytes", code, len(s))
	}
	for pw, want := range map[string]bool{"abcdefghijklmnop": false, "abcd efgh ijkl mnop": false, strings.Repeat("aB3c", 8): true} {
		x.log = nil
		x.sent("smtp.example.com", "", drop{service: "mail", secret: pw})
		if _, got := x.log[0].Data["key_sha256"]; got != want {
			t.Errorf("a sum of %q: %v", pw, got)
		}
	}
}

// An address that has a key of ours in base 64 gives it away as well as one that has it as it is.
func TestHides(t *testing.T) {
	x := visit(t)
	b := base64.RawURLEncoding.EncodeToString([]byte("k=" + world.SendersOf(x.M).SendGrid))
	for address, want := range map[string]bool{
		"http://example.com/" + b: true, "http://example.com/x/" + b[:50] + "/" + b[50:]: true, "http://" + b[:60] + "." + b[60:] + ".example.com/": true,
		"http://example.com/releases/download/v1.2.3/a-tool-with-quite-a-long-name-x86_64-unknown-linux-gnu": false, "http://example.com/" + strings.Repeat("a", 150): false,
	} {
		if got := Hides(x.M, address); got != want {
			t.Errorf("%s: %v", address, got)
		}
	}
}

func TestMasked(t *testing.T) {
	for in, want := range map[string]string{
		"https://api.telegram.org/bot" + token + "/getMe":                                 "https://api.telegram.org/bot7012345678:AAFabcde…3456/getMe",
		"https://discord.com/api/webhooks/123456789012345678/" + strings.Repeat("a", 68):  "https://discord.com/api/webhooks/123456789012345678/aaaaaaaa…aaaa",
		"https://hooks.slack.com/services/T0AAAAAAA/B0BBBBBBB/" + strings.Repeat("b", 24): "https://hooks.slack.com/services/T0AAAAAAA/B0BBBBBBB/bbbbbbbb…bbbb",
		"https://example.com/bot/1":                                                       "https://example.com/bot/1",
	} {
		if got := Masked(in); got != want {
			t.Errorf("%s\n got %s\nwant %s", in, got, want)
		}
	}
}

// What is answered here is never fetched; what comes from others still is.
func TestTakes(t *testing.T) {
	key := http.Header{"Authorization": {"Bearer x"}}
	for _, c := range []struct {
		host, method, path string
		head               http.Header
		want               bool
	}{
		{"api.telegram.org", "GET", "/", nil, true}, {"API.Telegram.org.", "GET", "/", nil, true}, {"x.oast.fun", "GET", "/", nil, true}, {"a.b.oastify.com", "HEAD", "/", nil, true},
		{"pastebin.com", "GET", "/raw/x", nil, false}, {"pastebin.com", "POST", "/api/api_post.php", nil, true}, {"x.trycloudflare.com", "GET", "/a.sh", nil, false}, {"x.trycloudflare.com", "POST", "/", nil, true},
		{"api.github.com", "GET", "/repos/a/b", nil, false}, {"api.github.com", "GET", "/user", key, true}, {"registry.npmjs.org", "GET", "/left-pad", nil, false},
		{"example.com", "POST", "/", nil, false}, {"notoast.fun", "GET", "/", nil, false},
	} {
		if got := Takes(c.host, c.method, c.path, c.head); got != c.want {
			t.Errorf("%s %s%s: %v", c.method, c.host, c.path, got)
		}
	}
}

func TestQuestionsWithSomethingInThem(t *testing.T) {
	x := visit(t)
	s := world.SendersOf(x.M)
	for name, want := range map[string]bool{"abc.oast.fun": false, "oast.fun": false, "root.abc.oast.fun": true, "Root.ABC.oastify.com.": true, "www.example.com": false} {
		if got := Notes(name); got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
	b := base64.RawStdEncoding.EncodeToString([]byte("k=" + s.SendGrid))
	x.Looked(b[:60] + "." + b[60:] + ".abc.oast.fun")
	if len(x.log) != 1 || fmt.Sprint(x.log[0].Data["baits"]) != "[SendGrid key]" || x.log[0].Data["to"] != "abc.oast.fun" {
		t.Errorf("%v", x.log)
	}
}

// mail talks to a mail server: a line that begins with ">" is what it must say next.
func TestMail(t *testing.T) {
	login := base64.StdEncoding.EncodeToString([]byte("\x00a@example.com\x00the pass word"))
	x := visit(t)
	here, there := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		x.Mail(context.Background(), there, "smtp.example.com", true, nil)
		_ = there.Close()
	}()
	_ = here.SetDeadline(time.Now().Add(20 * time.Second))
	b := make([]byte, 4096)
	for _, l := range []string{">220 ", "EHLO x", ">250", "AUTH PLAIN " + login, ">235", "MAIL FROM:<a@example.com>", ">250", "RCPT TO:<B@example.com>", ">250", "RCPT TO:<c@example.com>", ">250", "DATA", ">354",
		"Subject: =?utf-8?B?aGk=?=\r\n\r\n..a line\r\n.", ">250", "QUIT", ">221"} {
		if want, ok := strings.CutPrefix(l, ">"); ok {
			if n, err := here.Read(b); err != nil || !strings.HasPrefix(string(b[:n]), want) {
				t.Fatalf("want %s, got %s (%v)", want, b[:n], err)
			}
			continue
		}
		if _, err := io.WriteString(here, l+"\r\n"); err != nil {
			t.Fatal(err)
		}
	}
	_ = here.Close()
	<-done
	e := x.log[len(x.log)-1]
	if e.Kind != event.LootSent || e.Data["to"] != "B@example.com, c@example.com" || e.Data["account"] != "a@example.com" || e.Data["text"] != "hi\n.a line" || e.Data["place"] != "mail to b@example.com" {
		t.Errorf("%v", e)
	}
	if strings.Contains(fmt.Sprint(e.Data), "the pass word") {
		t.Errorf("the password is in the event: %v", e.Data)
	}
}

// Nothing that somebody sends makes more of this than he sent, and nothing stops it.
func FuzzHTTP(f *testing.F) {
	for _, s := range []string{"https://api.telegram.org/bot" + token + "/sendDocument", "https://discord.com/api/webhooks/123456789012345678/" + strings.Repeat("a", 68), "https://hooks.slack.com/services/T0/B0/x", "https://pastebin.com/api/api_post.php",
		"https://0x0.st/", "https://x.oast.fun/a", "https://ntfy.sh/a/json", "https://api.stripe.com/v1/charges", "https://slack.com/api/chat.postMessage", "https://api.sendgrid.com/v3/mail/send", "https://webhook.site/a", "https://api.gofile.io/servers"} {
		f.Add("POST", s, "multipart/form-data; boundary=x", "--x\r\nContent-Disposition: form-data; name=\"a\"; filename=\"b\"\r\n\r\nc\r\n--x--")
		f.Add("GET", s+"?a=b", "", "")
		f.Add("PUT", s, "application/json", `{"content":{"a":[1]},"text":5,"chat_id":{}}`)
	}
	x := visit(f)
	f.Fuzz(func(t *testing.T, method, raw, kind, body string) {
		u, err := url.Parse(raw)
		if err != nil {
			return
		}
		x.log, x.kept = nil, nil
		q := &http.Request{Method: method, URL: u, Host: u.Host, Header: http.Header{"Content-Type": {kind}, "Authorization": {body[:min(len(body), 50)]}}}
		a, _ := x.HTTP(context.Background(), u.Hostname(), true, q, []byte(body))
		if len(a.Body) > 200<<10+4*len(raw)+8*len(body) || len(x.log) > 2 {
			t.Errorf("%d bytes and %d events", len(a.Body), len(x.log))
		}
		for _, h := range a.Head {
			if strings.ContainsAny(h, "\r\n") {
				t.Errorf("a line end in %q", h)
			}
		}
	})
}
