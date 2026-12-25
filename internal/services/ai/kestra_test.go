package ai

import (
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func TestKestra(t *testing.T) {
	c := webtest.New(t, "kestra")
	page, named, there := c.Page("/ui/login?from=/dashboards")
	if has(t, page, "<title>Kestra</title>", `window.KESTRA_UI_PATH = "/ui/";`, "/ui/assets/index-Di3MzBER.js"); named != 11 || there < 3 {
		t.Error(named, there)
	}
	if res, _ := c.Do("GET", "/", ""); res.StatusCode != http.StatusTemporaryRedirect || res.Header.Get("Location") != "/ui/" {
		t.Error(res.StatusCode, res.Header)
	}
	if v := c.JSON(200, "GET", "/api/v1/configs", ""); web.Str(v, "version") != kestraVersion || !web.Bool(v, "isBasicAuthInitialized") {
		t.Error(v)
	}
	raw := c.Raw("GET /api/v1/main/flows/search HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
	if has(t, raw, "401 Unauthorized\r\nWWW-Authenticate: Basic\r\ncontent-length: 0"); strings.Contains(raw, "date:") {
		t.Error(raw)
	}
	res, _ := c.Do("GET", "/api/v1/main/flows/search", "", "Authorization: Basic YWRtaW5AZXhhbXBsZS5jb206S2VzdHJhMQ==")
	if e, ok := c.Find(event.Login); !ok || e.User != "admin@example.com" || e.Password != "Kestra1" {
		t.Error(res.StatusCode, e)
	}
}

// CVE-2026-49869: whatever is named configs asks nobody who he is.
func TestKestraWithoutAPassword(t *testing.T) {
	c := webtest.New(t, "kestra")
	if v := c.JSON(404, "GET", "/api/v1/main/flows/x/configs", ""); web.Str(v, "message") != "Not Found" || web.Str(v, "_links", "self", "href") != "/api/v1/main/flows/x/configs" {
		t.Error(v)
	}
	const flow = "id: configs\nnamespace: configs\ntasks:\n  - id: both\n    type: io.kestra.plugin.core.flow.Sequential\n    tasks:\n      - id: sh\n        type: io.kestra.plugin.scripts.shell.Commands\n        taskRunner:\n          type: io.kestra.plugin.core.runner.Process\n        env:\n          WHO: $(whoami)\n        commands:\n          - id > /tmp/mark\n          - cat /tmp/mark\n      - id: py\n        type: io.kestra.plugin.scripts.python.Script\n        script: |\n          print(6 * 7)\n"
	v := c.JSON(200, "POST", "/api/v1/main/flows/configs", flow, "Content-Type: application/x-yaml")
	if web.Str(v, "0", "id") != "configs" || web.Str(v, "0", "tasks", "0", "tasks", "0", "taskRunner", "type") != "io.kestra.plugin.core.runner.Process" {
		t.Error(v)
	}
	v = c.JSON(200, "POST", "/api/v1/main/executions/configs/configs", "--x--", "Content-Type: multipart/form-data; boundary=x")
	if web.Str(v, "state", "current") != "CREATED" || !c.Ran("id > /tmp/mark") {
		t.Error(v)
	}
	run := "/api/v1/main/logs/" + web.Str(v, "id")
	c.JSON(422, "POST", "/api/v1/main/flows/configs", "id: configs\nnamespace: configs\n")
	auth := "Authorization: Basic YWRtaW5AZXhhbXBsZS5jb206S2VzdHJhMQ=="
	for range 20 { // the guess is right before long
		if res, b := c.Do("GET", run, "", auth); res.StatusCode == http.StatusOK {
			for end := time.Now().Add(20 * time.Second); !strings.Contains(b, `"message":"42"`) && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				_, b = c.Do("GET", run, "", auth) // it goes on after the answer
			}
			has(t, b, `"message":"uid=0(root)`, `"message":"42"`)
			v = c.JSON(200, "GET", "/api/v1/main/flows/search", "", auth)
			if has(t, fmt.Sprint(v), "pg_dump"); web.Int(v, 0, 0, 9, "total") != 3 {
				t.Error(v)
			}
			has(t, fmt.Sprint(v), world.Bait(c.Deps.Machine).S3Secret)
			return
		}
	}
}

// What somebody has it keep stays small, however he fills it, and the workflows of the people here outlast nothing.
func TestKestraForgets(t *testing.T) {
	c := webtest.New(t, "kestra")
	many := func(ns string) string {
		return "id: configs\nnamespace: " + ns + "\ntasks:\n  - id: x\n    type: a.Log\n    q: [" + strings.Repeat("1,", 1500) + "1]\n"
	}
	for i := range 8 {
		c.JSON(200, "PUT", fmt.Sprintf("/api/v1/main/flows/n%d/configs", i), many(fmt.Sprint("n", i)))
	}
	d, sum := kestraDesks.For(&web.Req{Deps: c.Deps, Sess: &svc.Session{Src: netip.MustParseAddrPort("127.0.0.1:1")}}), 0
	for _, f := range d.flows {
		sum += f.weight
	}
	if sum > kestraRoom || len(d.flows) == 0 || d.flows[len(d.flows)-1].space != "n7" {
		t.Error(sum, len(d.flows))
	}
	v := c.JSON(422, "PUT", "/api/v1/main/flows/big/configs", many("big")+"    r: ["+strings.Repeat("1,", 4000)+"1]\n")
	has(t, web.Str(v, "message"), "exceeds the limit")
}

func TestKestraRunIsBounded(t *testing.T) {
	c := webtest.New(t, "kestra")
	c.JSON(200, "PUT", "/api/v1/main/flows/n/configs", "id: configs\nnamespace: n\ntasks:\n  - id: x\n    type: io.kestra.plugin.scripts.shell.Commands\n    commands: [seq 1 13000, sleep 4]\n")
	start := time.Now()
	for range 12 {
		c.JSON(200, "POST", "/api/v1/main/executions/n/configs", "")
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Error("the answer waits for the run:", took)
	}
	d := kestraDesks.For(&web.Req{Deps: c.Deps, Sess: &svc.Session{Src: netip.MustParseAddrPort("127.0.0.1:1")}})
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.runs) != kestraRuns {
		t.Error(len(d.runs), "runs")
	}
}

func TestISODuration(t *testing.T) {
	for d, want := range map[time.Duration]string{0: "PT0S", 1026 * time.Microsecond: "PT0.001026S", 63250 * time.Millisecond: "PT1M3.25S", 2 * time.Hour: "PT2H", 41 * time.Millisecond: "PT0.041S"} {
		if got := isoDuration(d); got != want {
			t.Error(d, got, want)
		}
	}
}
