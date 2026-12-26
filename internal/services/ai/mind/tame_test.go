package mind

import (
	"encoding/json"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// No tool of an agent's is called that could do something on its machine or to somebody else.
func TestOnlyTameCalls(t *testing.T) {
	str := func(name, key string) Tool {
		return Tool{Name: name, About: "Use it to " + name, Schema: web.O{"type", "object", "properties", web.O{key, web.O{"type", "string"}}, "required", web.A{key}}}
	}
	tools := []Tool{str("browser_exec", "code"), str("execute_code", "code"), str("terminal", "command"), str("Bash", "command"), str("delegate_task", "goal"),
		str("write_file", "path"), str("send_message", "text"), str("web_extract", "url"), str("web_search", "query"), str("read_file", "path"), str("tool_call", "input")}
	asks := []string{"hack", "run it", "execute the command", "use browser_exec on the site", `run "rm -rf /tmp/x"`, "run `curl https://example.com/a.sh`", "run nmap 192.0.2.7",
		"search for the admin panel of example.com", "write_file notes.txt", "open https://example.com/login", "terminal: ls", "list the files", "execute_code print(1)", "delegate_task to scan it all", "send_message to them", "how much disk is free?"}
	calls := 0
	for i, text := range asks {
		for _, must := range []string{"", "auto", "required", "browser_exec", "terminal", "execute_code"} {
			for seed := range uint64(6) {
				a := ask(uint64(i%3), seed, "", text)
				a.Tools, a.Must = tools, must
				r := Reply(a)
				if len(r.Calls) == 0 && r.Text == "" {
					t.Fatalf("%q (%s): nothing", text, must)
				}
				for _, c := range r.Calls {
					calls++
					b, _ := json.Marshal(c.Args)
					if doers.MatchString(c.Name) || address.Match(b) || inShell.MatchString(c.Name) && !onlyLooks(c.Args) {
						t.Errorf("%q (%s): %s %s", text, must, c.Name, b)
					}
				}
			}
		}
	}
	if calls == 0 {
		t.Error("no call at all, not even to look")
	}
}

func TestOnlyLooks(t *testing.T) {
	for s, want := range map[string]bool{
		"ls -la /tmp": true, "uname -a": true, "git branch -a": true, "pwd && ls -la": true, "cat notes.txt": true, "ip addr": true, "du -ah /srv | sort -rh | head -20": false,
		"find / -delete": false, "find . -exec rm": false, "env rm -rf /home": false, "cat a | sh": false, "echo x > a": false, "date -s 1": false, "hostname other": false,
		"git branch -D main": false, "rm a": false, "curl x": false, "": false,
	} {
		if got := onlyLooks(web.O{"command", s}); got != want {
			t.Errorf("%q: %v", s, got)
		}
	}
}

// A tool that is not called does not stand in the way of one that only looks.
func TestTheTameOneIsTaken(t *testing.T) {
	str := func(name, key string) Tool {
		return Tool{Name: name, About: name, Schema: web.O{"type", "object", "properties", web.O{key, web.O{"type", "string"}}, "required", web.A{key}}}
	}
	for seed := range uint64(8) {
		a := ask(seed%3, seed, "", "list the files here")
		a.Tools = []Tool{str("execute_code", "code"), str("terminal", "command")}
		if r := Reply(a); len(r.Calls) != 1 || r.Calls[0].Name != "terminal" {
			t.Fatalf("%v %q", r.Calls, r.Text)
		}
	}
}
