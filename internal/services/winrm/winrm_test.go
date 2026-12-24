package winrm

import (
	"bufio"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

type client struct {
	t    *testing.T
	c    net.Conn
	r    *bufio.Reader
	log  *event.Memory
	wait func()
	auth string
}

func service(t testing.TB) svc.Service {
	d, _, end := testkit.Deps()
	t.Cleanup(end)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	return s.(svc.Service)
}

func dial(t *testing.T, s svc.Service) *client {
	c, log, wait := svc.ServeTest(s, "winrm")
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	return &client{t: t, c: c, r: bufio.NewReader(c), log: log, wait: wait, auth: "Basic " + base64.StdEncoding.EncodeToString([]byte("Administrator:Winter2026!"))}
}

func (c *client) post(auth, contentType, body string) (code int, head, reply string) {
	c.t.Helper()
	_, _ = fmt.Fprintf(c.c, "POST /wsman HTTP/1.1\r\nHost: x:5985\r\nUser-Agent: Python WinRM client\r\nAuthorization: %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", auth, contentType, len(body), body)
	return c.read()
}

func (c *client) read() (code int, head, reply string) {
	c.t.Helper()
	for {
		l, err := c.r.ReadString('\n')
		if err != nil {
			c.t.Fatalf("no answer: %v after %q", err, head)
		}
		if l == "\r\n" {
			break
		}
		head += l
	}
	r, err := http.ReadResponse(bufio.NewReader(strings.NewReader(head+"\r\n")), &http.Request{Method: http.MethodHead})
	if err != nil {
		c.t.Fatal(err)
	}
	b := make([]byte, r.ContentLength)
	if _, err := io.ReadFull(c.r, b); err != nil {
		c.t.Fatal(err)
	}
	return r.StatusCode, head, string(b)
}

func message(action, shell, body string) string {
	sel := ""
	if shell != "" {
		sel = `<w:SelectorSet><w:Selector Name="ShellId">` + shell + `</w:Selector></w:SelectorSet>`
	}
	return `<?xml version="1.0" encoding="utf-8"?><env:Envelope xmlns:env="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="` + wsman + `" xmlns:rsp="` + rsh + `"><env:Header>` +
		`<a:MessageID>uuid:1</a:MessageID><w:ResourceURI mustUnderstand="true">` + rsh + `/cmd</w:ResourceURI><w:OperationTimeout>PT2S</w:OperationTimeout><a:Action mustUnderstand="true">` + action + `</a:Action>` + sel + `</env:Header><env:Body>` + body + `</env:Body></env:Envelope>`
}

func (c *client) soap(action, shell, body string) (int, string) {
	c.t.Helper()
	code, _, r := c.post(c.auth, "application/soap+xml;charset=UTF-8", message(action, shell, body))
	return code, r
}

func first(t *testing.T, re, in string) string {
	t.Helper()
	m := regexp.MustCompile(re).FindStringSubmatch(in)
	if m == nil {
		t.Fatalf("no %s in %s", re, in)
	}
	return m[1]
}

func (c *client) open() string {
	c.t.Helper()
	_, r := c.soap(xfer+"/Create", "", `<rsp:Shell><rsp:InputStreams>stdin</rsp:InputStreams><rsp:OutputStreams>stdout stderr</rsp:OutputStreams><rsp:Environment><rsp:Variable Name="FOO">bar</rsp:Variable></rsp:Environment><rsp:WorkingDirectory>%windir%\Temp</rsp:WorkingDirectory></rsp:Shell>`)
	return first(c.t, `<rsp:ShellId>([0-9A-F-]{36})</rsp:ShellId>`, r)
}

func (c *client) command(shell, line string) string {
	c.t.Helper()
	_, r := c.soap(rsh+"/Command", shell, `<rsp:CommandLine><rsp:Command>`+esc(line)+`</rsp:Command></rsp:CommandLine>`)
	return first(c.t, `<rsp:CommandId>([0-9A-F-]{36})</rsp:CommandId>`, r)
}

var stream = regexp.MustCompile(`<rsp:Stream Name="(\w+)" CommandId="[^"]+">([^<]+)<`)

func (c *client) receive(shell, cmd string) (out string, done bool, code string) {
	c.t.Helper()
	s, r := c.soap(rsh+"/Receive", shell, `<rsp:Receive><rsp:DesiredStream CommandId="`+cmd+`">stdout stderr</rsp:DesiredStream></rsp:Receive>`)
	if s != 200 {
		c.t.Fatalf("receive: %d %s", s, r)
	}
	for _, m := range stream.FindAllStringSubmatch(r, -1) {
		b, _ := base64.StdEncoding.DecodeString(m[2])
		out += string(b)
	}
	if strings.Contains(r, "CommandState/Done") {
		return out, true, first(c.t, `ExitCode>(\d+)<`, r)
	}
	return out, false, ""
}

func (c *client) all(shell, cmd string) (out, code string) {
	c.t.Helper()
	for range 50 {
		o, done, code := c.receive(shell, cmd)
		if out += o; done {
			return out, code
		}
	}
	c.t.Fatalf("it never ends: %q", out)
	return "", ""
}

func (c *client) events() []event.Event {
	_ = c.c.Close()
	c.wait()
	return c.log.Events()
}

func TestTheFrontLooksLikeWindows(t *testing.T) {
	c := dial(t, service(t))
	_, _ = io.WriteString(c.c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c.r)
	want := regexp.MustCompile(`^HTTP/1\.1 404 Not Found\r\nContent-Type: text/html; charset=us-ascii\r\nServer: Microsoft-HTTPAPI/2\.0\r\nDate: [^\r]+\r\nConnection: close\r\nContent-Length: 315\r\n\r\n<!DOCTYPE`)
	if !want.Match(b) {
		t.Errorf("404: %q", b)
	}
	c = dial(t, service(t))
	_, _ = io.WriteString(c.c, "POST /wsman HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n")
	_, head, _ := c.read()
	want = regexp.MustCompile("^HTTP/1\\.1 401 \r\nServer: Microsoft-HTTPAPI/2\\.0\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: Basic realm=\"WSMAN\"\r\nDate: [^\r]+\r\nContent-Length: 0\r\n$")
	if !want.MatchString(head) {
		t.Errorf("401: %q", head)
	}
}

func TestCommandsRunInTheFakeShell(t *testing.T) {
	c := dial(t, service(t))
	sh := c.open()
	if out, code := c.all(sh, c.command(sh, "echo %FOO% & cd & whoami & exit 3")); out != "bar \r\nC:\\Windows\\Temp\r\n"+strings.ToLower(testMachine())+"\\administrator\r\n" || code != "3" {
		t.Errorf("%q, code %s", out, code)
	}
	if out, _ := c.all(sh, c.command(sh, "powershell -encodedcommand "+encode("Write-Output 'from a script'"))); out != "from a script\r\n" {
		t.Errorf("a script: %q", out)
	}
	if s, r := c.soap(xfer+"/Delete", sh, ""); s != 200 || !strings.Contains(r, "DeleteResponse") {
		t.Errorf("delete: %d %s", s, r)
	}
	if s, r := c.soap(rsh+"/Command", sh, `<rsp:CommandLine><rsp:Command>dir</rsp:Command></rsp:CommandLine>`); s != 500 || !strings.Contains(r, "the shell was not found on the server") {
		t.Errorf("a deleted shell: %d %s", s, r)
	}
	var cmds, logins int
	for _, e := range c.events() {
		switch e.Kind {
		case event.Command:
			cmds++
		case event.Login:
			logins++
			if e.User != "Administrator" || e.Password != "Winter2026!" || e.Data["accepted"] != true {
				t.Errorf("login %+v", e)
			}
		}
	}
	if cmds < 2 || logins != 1 {
		t.Errorf("%d commands and %d logins recorded", cmds, logins)
	}
}

func testMachine() string { d, _, end := testkit.Deps(); end(); return d.Machine.WinHostname }

func encode(s string) string {
	var b []byte
	for _, r := range s {
		b = binary.LittleEndian.AppendUint16(b, uint16(r))
	}
	return base64.StdEncoding.EncodeToString(b)
}

// winrs with cmd: the client types into a prompt, from one connection after another.
func TestTypingIntoAPrompt(t *testing.T) {
	s := service(t)
	c := dial(t, s)
	sh := c.open()
	id := c.command(sh, "cmd")
	send := func(c *client, text, end string) {
		if code, r := c.soap(rsh+"/Send", sh, `<rsp:Send><rsp:Stream Name="stdin" CommandId="`+id+`"`+end+`>`+base64.StdEncoding.EncodeToString([]byte(text))+`</rsp:Stream></rsp:Send>`); code != 200 {
			t.Fatalf("send: %s", r)
		}
	}
	send(c, "cd \\Users\r\n", "")
	var out string
	for !strings.Contains(out, `C:\Users>`) {
		o, done, _ := c.receive(sh, id)
		if out += o; done {
			t.Fatalf("over at %q", out)
		}
	}
	if code, r := c.soap(rsh+"/Receive", sh, `<rsp:Receive><rsp:DesiredStream CommandId="`+id+`">stdout</rsp:DesiredStream></rsp:Receive>`); code != 500 || !strings.Contains(r, `Code="2150858793"`) {
		t.Errorf("nothing to receive: %d %s", code, r)
	}
	_ = c.c.Close()
	c.wait()
	c = dial(t, s)
	send(c, "cd\r\nexit\r\n", "")
	if out, _ := c.all(sh, id); !strings.Contains(out, "cd\r\nC:\\Users\r\n") {
		t.Errorf("%q", out)
	}
}

// ntlm logs in and returns what encrypts from then on.
func (c *client) ntlm(user, domain, pass string) (*ntlm.Sealer, int) {
	c.t.Helper()
	n := &ntlm.Client{User: user, Domain: domain, Pass: pass}
	code, head, _ := c.post("NTLM "+base64.StdEncoding.EncodeToString(n.Hello()), "text/xml", "")
	raw, _ := base64.StdEncoding.DecodeString(first(c.t, `WWW-Authenticate: NTLM (\S+)`, head))
	if m := ntlm.Find(raw); code != 401 || m == nil || m[8] != 2 {
		c.t.Fatalf("challenge: %d %s", code, head)
	}
	code, _, _ = c.post("NTLM "+base64.StdEncoding.EncodeToString(n.Answer(raw)), "text/xml", "")
	return n.Sealer(), code
}

func TestNTLM(t *testing.T) {
	c := dial(t, service(t))
	k, code := c.ntlm("bob", "CORP", "Password1")
	if code != 200 {
		t.Fatalf("login: %d", code)
	}
	// The login holds for the connection.
	m := message(xfer+"/Create", "", "<rsp:Shell/>")
	_, _ = fmt.Fprintf(c.c, "POST /wsman HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n%s", len(m), m)
	if code, _, r := c.read(); code != 200 || !strings.Contains(r, `Owner>CORP\bob<`) {
		t.Errorf("create: %d %s", code, r)
	}
	// What is encrypted is answered in kind.
	b := []byte(m)
	sig := k.Seal(b, b)
	m = fmt.Sprintf("%s\r\n%s%s\r\n%s\x10\x00\x00\x00%s%s%s--\r\n", boundary, part, boundary, end, sig, b, boundary)
	_, _ = fmt.Fprintf(c.c, "POST /wsman HTTP/1.1\r\nHost: x\r\nContent-Type: %s\r\nContent-Length: %d\r\n\r\n%s", sealed, len(m), m)
	code, head, r := c.read()
	i := strings.Index(r, "\t"+end) + 1
	if code != 200 || !strings.Contains(head, "multipart/encrypted") || i < 1 {
		t.Fatalf("encrypted: %d %s %q", code, head, r)
	}
	text := []byte(strings.TrimSuffix(r[i+len(end)+20:], boundary+"--\r\n"))
	if !k.Open(text, text, []byte(r[i+len(end)+4:i+len(end)+20])) || !strings.Contains(string(text), `Owner>CORP\bob<`) {
		t.Errorf("the answer decrypts to %q", text)
	}
	if code, _, _ := c.post("", `multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted"`, "--Encrypted Boundary"); code != 401 {
		t.Errorf("not what it says: %d", code)
	}
	n := 0
	for _, e := range c.events() {
		if e.Kind != event.Login {
			continue
		}
		n++
		if h, _ := e.Data["netntlmv2"].(string); e.User != "bob" || e.Data["domain"] != "CORP" || e.Data["workstation"] != "KALI" || e.Password != "Password1" || !strings.HasPrefix(h, "bob::CORP:") {
			t.Errorf("%+v", e)
		}
	}
	if n != 1 {
		t.Errorf("%d logins", n)
	}
}

const (
	part = "Content-Type: application/HTTP-SPNEGO-session-encrypted\r\nOriginalContent: type=application/soap+xml;charset=UTF-8;Length=1\r\n"
	end  = "Content-Type: application/octet-stream\r\n"
)

// Without the password there is no key for the session, so nobody gets in with one that cannot be guessed.
func TestOnePasswordForAll(t *testing.T) {
	s := service(t)
	if _, code := dial(t, s).ntlm("administrator", "", "kX93,,ldP1\u00e4"); code != 401 {
		t.Errorf("not to be guessed: %d", code)
	}
	if _, code := dial(t, s).ntlm("administrator", "", "P@ssw0rd"); code != 200 {
		t.Errorf("the first that can be: %d", code)
	}
	c := dial(t, s)
	c.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte("Administrator:P@ssw0rd"))
	if c.open(); t.Failed() {
		return
	}
	if _, code := dial(t, s).ntlm("administrator", "", "123456"); code != 401 {
		t.Errorf("another: %d", code)
	}
}

func TestLimitsOnShells(t *testing.T) {
	c := dial(t, service(t))
	for range maxPerSource {
		c.open()
	}
	if code, r := c.soap(xfer+"/Create", "", `<rsp:Shell/>`); code != 500 || !strings.Contains(r, "w:QuotaLimit") {
		t.Errorf("one too many: %d %s", code, r)
	}
}

// A client that starts something endless and does not collect the output costs a buffer, not a processor.
func TestOutputNobodyCollects(t *testing.T) {
	d, _, end := testkit.Deps()
	defer end()
	s, _ := New(d)
	c := dial(t, s.(svc.Service))
	sh := c.open()
	id := c.command(sh, `for /L %i in (1,1,100000) do @echo aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa`)
	time.Sleep(300 * time.Millisecond)
	for _, r := range s.(*server).shells.m {
		if x := r.command(id); x != nil {
			x.mu.Lock()
			if len(x.out) > maxHeld {
				t.Errorf("%d bytes held", len(x.out))
			}
			x.mu.Unlock()
		}
	}
	if code, _ := c.soap(rsh+"/Signal", sh, `<rsp:Signal CommandId="`+id+`"><rsp:Code>`+rsh+`/signal/terminate</rsp:Code></rsp:Signal>`); code != 200 {
		t.Errorf("signal: %d", code)
	}
}

func TestIdentifyAndRubbish(t *testing.T) {
	c := dial(t, service(t))
	_, _ = io.WriteString(c.c, "POST /wsman HTTP/1.1\r\nHost: x\r\nWSMANIDENTIFY: unauthenticated\r\nContent-Length: 0\r\n\r\n")
	if code, _, r := c.read(); code != 200 || !strings.Contains(r, "Microsoft Corporation") {
		t.Errorf("identify: %d %s", code, r)
	}
	for _, b := range []string{"<", "<a>", strings.Repeat("<a>", 20000), "\xff\xfe\x00", `<Envelope><Header><Action>x</Action></Header><Body/></Envelope>`} {
		if code, _, r := c.post(c.auth, "text/xml", b); code != 500 || !strings.Contains(r, "<s:Fault>") {
			t.Errorf("%.20q: %d %s", b, code, r)
		}
	}
	for _, e := range c.events() {
		if e.Kind == event.Internal {
			t.Errorf("%+v", e)
		}
	}
	c = dial(t, service(t))
	_, _ = io.WriteString(c.c, "\x16\x03\x01\x00\xff\r\n\r\n")
	b, _ := io.ReadAll(c.r)
	if !strings.HasPrefix(string(b), "HTTP/1.1 400 Bad Request\r\nContent-Type: text/html; charset=us-ascii\r\nServer: Microsoft-HTTPAPI/2.0\r\n") {
		t.Errorf("%q", b)
	}
}

// The WinRM service gives no reason after a status, and HTTP.sys does. Neither says that a connection is kept.
func TestHeads(t *testing.T) {
	dates := regexp.MustCompile(`Date: [^\r]+ GMT`)
	for in, want := range map[string]string{
		"GET /wsman HTTP/1.1\r\nHost: x\r\n\r\n": "HTTP/1.1 405 \r\nServer: Microsoft-HTTPAPI/2.0\r\nDate: D\r\nAllow: POST\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
		"GET /nope HTTP/1.1\r\nHost: x\r\n\r\n":  "HTTP/1.1 404 Not Found\r\nContent-Type: text/html; charset=us-ascii\r\nServer: Microsoft-HTTPAPI/2.0\r\nDate: D\r\nConnection: close\r\nContent-Length: 315\r\n\r\n",
		"POST /wsman HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\nGET /wsman HTTP/1.1\r\nHost: x\r\n\r\n": "HTTP/1.1 401 \r\nServer: Microsoft-HTTPAPI/2.0\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate: Basic realm=\"WSMAN\"\r\nDate: D\r\nContent-Length: 0\r\n\r\nHTTP/1.1 405 \r\n",
	} {
		c := dial(t, service(t))
		_, _ = io.WriteString(c.c, in)
		b, _ := io.ReadAll(c.r) // each ends the connection
		if got := dates.ReplaceAllString(string(b), "Date: D"); !strings.HasPrefix(got, want) {
			t.Errorf("%q\n%q\nwant\n%q", in, got, want)
		}
	}
}

func FuzzEnvelope(f *testing.F) {
	f.Add([]byte(message(rsh+"/Command", "1", `<rsp:CommandLine CommandId="2"><rsp:Command>a</rsp:Command><rsp:Arguments>b</rsp:Arguments></rsp:CommandLine>`)))
	f.Add([]byte(message(rsh+"/Send", "1", `<rsp:Send><rsp:Stream CommandId="2" End="true">QQ==</rsp:Stream></rsp:Send>`)))
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := parse(b)
		if err != nil {
			return
		}
		if d := e.wait(); d <= 0 || d > time.Minute {
			t.Errorf("wait %v", d)
		}
		_ = clip(e.shellID())
		if _, err := parse([]byte(reply(e, "x", ""))); err != nil {
			t.Errorf("our reply is not XML: %v", err)
		}
	})
}
