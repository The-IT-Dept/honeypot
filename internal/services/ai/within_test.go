package ai

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What a server runs for somebody has the server's own environment, directory and parent, and code that the server runs
// by itself is no second process.
func TestServicesRunWhatTheyAreTold(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{3000: "openwebui", 4000: "litellm"}}))
	d := owuiInstall(t, true).Deps
	d.Homes = vfs.NewHomes(world.Build(d.Machine, testkit.Now), 4) // with what is served in it
	c := webtest.With(t, "openwebui", d)
	me := owuiJoin(t, c)
	var u, lite world.Unit
	for _, x := range world.Services(c.Deps.Machine, c.Deps.Bus) {
		switch x.Name {
		case "open-webui":
			u = x
		case "litellm":
			lite = x
		}
	}
	if u.PID == 0 || lite.PID == 0 {
		t.Fatal("the services are not there")
	}
	const pipe = `import subprocess, os
class Pipe:
    def pipe(self, body: dict) -> str:
        sh = subprocess.run("pwd; echo $PPID; echo ${LOGNAME-none}; cat /proc/$$/cgroup; ps -eo pid,ppid,args | grep '[o]pen-webui serve'; readlink /proc/$PPID/fd/0; sleep 50 >/dev/null 2>&1 &", shell=True, capture_output=True, text=True).stdout
        with open('/proc/self/environ') as f:
            same = dict(l.split('=', 1) for l in f.read().split('\0') if l) == dict(os.environ)
        return '\n'.join([os.getcwd(), str(os.getpid()), str(os.getppid()), str(same), os.environ['WEBUI_SECRET_KEY'], os.environ['DATA_DIR'], sh])
`
	c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("sh", pipe), me)
	c.JSON(200, "POST", "/api/v1/functions/id/sh/toggle", "", me)
	for range 2 { // what stood in the server's place has given it back
		s := web.Str(c.JSON(200, "POST", "/api/chat/completions", `{"model":"sh","messages":[{"role":"user","content":"x"}]}`, me), "choices", "0", "message", "content")
		l := strings.Split(s, "\n")
		if len(l) < 5 {
			t.Fatalf("%q", s)
		}
		want := fmt.Sprintf("/\n%d\n1\nTrue\n%s\n/opt/open-webui/data\n/\n%[1]d\nnone\n0::/system.slice/open-webui.service\n", u.PID, l[4])
		rest, ok := strings.CutPrefix(s, want)
		if ps := strings.Join(strings.Fields(rest), " "); !ok || ps != fmt.Sprintf("%d 1 %s /dev/null", u.PID, u.Args) {
			t.Errorf("%q, want %q", s, want)
		}
		token := strings.TrimPrefix(me, "Authorization: Bearer ")
		at := strings.LastIndex(token, ".")
		h := hmac.New(sha256.New, []byte(l[4]))
		h.Write([]byte(token[:at]))
		if base64.RawURLEncoding.EncodeToString(h.Sum(nil)) != token[at+1:] {
			t.Error("the key that the server has did not sign its token")
		}
	}

	// A tool server gets only what the protocol's library lets through, and code of a guardrail has all.
	l := webtest.With(t, "litellm", c.Deps)
	key := "Authorization: Bearer " + regexp.MustCompile(`(?m)^LITELLM_MASTER_KEY=(.*)`).FindStringSubmatch(strings.Join(lite.Env, "\n"))[1]
	l.JSON(200, "POST", "/mcp-rest/test/connection", `{"transport":"stdio","command":"sh","args":["-c","env > /tmp/tool"]}`, key)
	c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("cat", "class Pipe:\n    def pipe(self, body: dict) -> str:\n        return open('/tmp/tool').read()\n"), me)
	c.JSON(200, "POST", "/api/v1/functions/id/cat/toggle", "", me)
	s := web.Str(c.JSON(200, "POST", "/api/chat/completions", `{"model":"cat","messages":[{"role":"user","content":"x"}]}`, me), "choices", "0", "message", "content")
	if !strings.Contains(s, "PATH=") || regexp.MustCompile("LITELLM|INVOCATION|LOGNAME|LANG").MatchString(s) {
		t.Errorf("a tool server has %q", s)
	}
}

// A server that dies of what it runs is gone from the table, and what it runs next runs in the one that systemd started.
func TestServiceDiesOfWhatItRuns(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{3000: "openwebui"}}))
	d := owuiInstall(t, true).Deps
	d.Homes = vfs.NewHomes(world.Build(d.Machine, testkit.Now), 4)
	c := webtest.With(t, "openwebui", d)
	me := owuiJoin(t, c)
	c.JSON(200, "POST", "/api/v1/functions/create", owuiModule("sh", `import subprocess
class Pipe:
    def pipe(self, body: dict) -> str:
        return subprocess.run(body["messages"][-1]["content"], shell=True, capture_output=True, text=True).stdout
`), me)
	c.JSON(200, "POST", "/api/v1/functions/id/sh/toggle", "", me)
	run := func(line string) string {
		return web.Str(c.JSON(200, "POST", "/api/chat/completions", `{"model":"sh","messages":[{"role":"user","content":"`+line+`"}]}`, me), "choices", "0", "message", "content")
	}
	const where = "echo $PPID; pgrep -f '[o]pen-webui serve'; systemctl show -p MainPID --value open-webui"
	was := ""
	for _, end := range []string{"", "kill -9 $PPID", "systemctl restart open-webui", "kill $PPID"} {
		if end != "" {
			c.Do("POST", "/api/chat/completions", `{"model":"sh","messages":[{"role":"user","content":"`+end+`; sleep 5"}]}`, me)
			if s := run("echo there"); s != "there\n" { // what the old one had in memory is not in the way
				t.Errorf("after %q: %q", end, s)
			}
		}
		var l []string
		main := func() string { return l[1] }
		if end == "kill $PPID" { // which is no failure, so systemd leaves it at that
			main = func() string { return "0" }
		}
		for range 100 {
			if l = strings.Fields(run(where)); len(l) == 3 && l[0] == l[1] && l[2] == main() && l[0] != was {
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if len(l) != 3 || l[0] != l[1] || l[2] != main() || l[0] == was {
			t.Fatalf("after %q: %q, and it was %s", end, l, was)
		}
		was = l[0]
	}
}
