package ai

import (
	"context"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

func TestMarimoAsksForItsToken(t *testing.T) {
	c := webtest.New(t, "marimo")
	res, _ := c.Do("GET", "/", "")
	if to := res.Header.Get("Location"); res.StatusCode != http.StatusSeeOther || to != "http://gpu.example.test/auth/login?next=http%3A%2F%2Fgpu.example.test%2F" {
		t.Error(res.StatusCode, to)
	}
	c.JSON(401, "GET", "/api/status", "")
	if _, b := c.Do("GET", "/api/version", ""); !strings.HasPrefix(b, "0.20.") {
		t.Error(b)
	}
	res, _ = c.Do("POST", "/auth/login", "password=letmein")
	if e, ok := c.Find(event.Login); !ok || e.Password != "letmein" || len(res.Cookies()) != 1 {
		t.Fatal(res.StatusCode, res.Header, e)
	}
	cookie := "Cookie: session_2718=" + res.Cookies()[0].Value
	page, named, there := c.Page("/", cookie)
	if has(t, page, "__MARIMO_MOUNT_CONFIG__", "<title>marimo</title>"); named < 190 || there != 3 {
		t.Error(named, there)
	}
	c.JSON(401, "POST", "/api/files/list_files", `{}`, cookie)
	token := "Marimo-Server-Token: " + marimoToken(c.Deps.Machine)
	v := c.JSON(200, "POST", "/api/files/file_details", `{"path":"/etc/hostname"}`, cookie, token)
	if web.Str(v, "contents") != c.Deps.Machine.Hostname+"\n" {
		t.Error(v)
	}
}

// hear reads messages until one has the text in it, and returns that one.
func hear(t *testing.T, ws *websocket.Conn, until string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	all := ""
	for {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatalf("no %q in %q: %v", until, all, err)
		}
		if all += string(b); strings.Contains(string(b), until) {
			return string(b)
		}
	}
}

func tell(t *testing.T, ws *websocket.Conn, s string) {
	t.Helper()
	if err := ws.Write(context.Background(), websocket.MessageText, []byte(s)); err != nil {
		t.Fatal(err)
	}
}

// CVE-2026-39987: a shell without a word.
func TestMarimoTerminal(t *testing.T) {
	c := webtest.New(t, "marimo")
	ws := socket(t, c, "/terminal/ws")
	first := ""
	for !strings.HasSuffix(first, "# ") {
		first += hear(t, ws, "")
	}
	if strings.Contains(first, "\n") { // sshd greets, a program does not
		t.Errorf("it starts with %q", first)
	}
	tell(t, ws, `{"type":"resize","cols":100,"rows":30}`)
	tell(t, ws, "echo $((41*271)) > /tmp/mark; stty size\n")
	hear(t, ws, "30 100")
	tell(t, ws, "exit\n")
	hear(t, ws, "exit")
	if b, err := c.Deps.Homes.For("127.0.0.1").As(0, 0).ReadFile("/tmp/mark"); string(b) != "11111\n" {
		t.Errorf("%q %v", b, err)
	}
}

// A notebook whose page somebody opened runs its cells, and one cell knows what another did.
func TestMarimoCells(t *testing.T) {
	c := webtest.New(t, "marimo")
	ws := socket(t, c, "/ws?session_id=s_1&access_token=letmein")
	hear(t, ws, `"op":"kernel-ready"`)
	head := []string{"Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("x:letmein")), "Marimo-Server-Token: " + marimoToken(c.Deps.Machine), "Marimo-Session-Id: s_1"}
	for code, want := range map[string]string{"import os\nn = 41\nos.popen('id').read()": "uid=0(root)", "1/0": "ZeroDivisionError"} {
		c.JSON(200, "POST", "/api/kernel/run", `{"cellIds":["Hbol"],"codes":[`+web.Go.JSON(code)+`]}`, head...)
		hear(t, ws, want)
	}
	c.JSON(200, "POST", "/api/kernel/run", `{"cellIds":["Hbol"],"codes":["n*271"]}`, head...)
	hear(t, ws, "11111")
}
