package cloud

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// TestVaultClient does what the vault client does for its commands, in the order that an intruder types them.
func TestVaultClient(t *testing.T) {
	c := webtest.New(t, "vault")
	const as = "X-Vault-Token: root"
	do := func(code int, method, path, in string, want ...string) string {
		t.Helper()
		res, b := c.Do(method, "/v1/"+path, in, as)
		if res.StatusCode != code {
			t.Errorf("%s %s: %d %s", method, path, res.StatusCode, b)
		}
		has(t, method+" "+path, b, want...)
		return b
	}
	do(200, "GET", "sys/internal/ui/mounts/secret/x", "", `"options":{"version":"2"}`, `"path":"secret/"`)
	do(200, "PUT", "secret/data/x", `{"data":{"a":"1"},"options":{}}`, `"version":1`)
	do(200, "PUT", "secret/data/x", `{"data":{"a":"2"},"options":{}}`, `"version":2`)
	do(200, "GET", "secret/data/x", "", `"data":{"a":"2"}`)
	do(200, "GET", "secret/data/x?version=1", "", `"data":{"a":"1"}`)
	do(400, "PUT", "secret/data/x", `{"data":{"a":"3"},"options":{"cas":1}}`, "check-and-set parameter did not match the current version")
	do(200, "GET", "secret/metadata/x", "", `"current_version":2`)
	do(200, "LIST", "secret/metadata/", "", `"x"`)
	do(204, "DELETE", "secret/data/x", "")
	do(404, "GET", "secret/data/x", "", `"deletion_time"`)

	do(204, "POST", "sys/mounts/loot", `{"type":"kv","options":{"version":"1"}}`)
	do(204, "PUT", "loot/k", `{"v":"w"}`)
	do(200, "GET", "loot/k", "", `"data":{"v":"w"}`)
	do(200, "GET", "sys/mounts", "", `"loot/":{`)

	for in, want := range map[string]string{"3600": `"lease_duration":3600`, "2764800": `"lease_duration":2764800`, `"2h"`: `"lease_duration":7200`, `"60s"`: `"lease_duration":60`} {
		do(200, "POST", "auth/token/create", `{"policies":["p"],"ttl":`+in+`}`, want, `"policies":["default","p"]`)
	}
	var made any
	_ = json.Unmarshal([]byte(do(200, "POST", "auth/token/create", `{"policies":["root"],"display_name":"back"}`)), &made)
	key := web.Str(made, "auth", "client_token")
	if res, b := c.Do("GET", "/v1/auth/token/lookup-self", "", "X-Vault-Token: "+key); res.StatusCode != http.StatusOK || !strings.Contains(b, `"display_name":"token-back"`) {
		t.Errorf("a token that was made: %d %s", res.StatusCode, b)
	}
	do(204, "POST", "auth/token/revoke", `{"token":"`+key+`"}`)
	if res, b := c.Do("GET", "/v1/auth/token/lookup-self", "", "X-Vault-Token: "+key); res.StatusCode != http.StatusForbidden {
		t.Errorf("a token that was revoked: %d %s", res.StatusCode, b)
	}
	do(204, "POST", "auth/userpass/users/eve", `{"password":"p","policies":"root"}`)
}

// TestConsulClient registers a service with a check, as Consul's exploits do, and looks for it everywhere.
func TestConsulClient(t *testing.T) {
	c := webtest.New(t, "consul")
	c.Do("PUT", "/v1/agent/service/register", `{"ID":"pwn","Name":"pwn","Port":80,"Tags":["t"],"Check":{"Args":["sh","-c","id"],"Interval":"10s"}}`)
	if _, b := c.Do("GET", "/v1/agent/services", ""); !strings.Contains(b, `"pwn": {`) && !strings.Contains(b, `"pwn":{`) {
		t.Error(b)
	}
	_, b := c.Do("GET", "/v1/health/checks/pwn", "")
	has(t, "health", b, `"CheckID":"service:pwn"`, "uid=")
	_, b = c.Do("GET", "/v1/catalog/services", "")
	has(t, "catalogue", b, `"pwn":["t"]`)
	_, b = c.Do("GET", "/v1/catalog/service/pwn", "")
	has(t, "service", b, `"ServicePort":80`)
	_, b = c.Do("GET", "/v1/agent/self", "")
	has(t, "self", b, `"goroutines"`, `"raft"`, `"version":"go1.`)
	c.Do("PUT", "/v1/agent/service/deregister/pwn", "")
	if _, b := c.Do("GET", "/v1/agent/services", ""); strings.Contains(b, `"pwn"`) {
		t.Error("it is still there: " + b)
	}
	if res, _ := c.Do("PUT", "/v1/agent/service/deregister/pwn", ""); res.StatusCode != http.StatusNotFound {
		t.Error("gone twice")
	}
}

// TestNomadJobsChangeWhileListed has several sessions of one source start the parts of a job anew and list them.
func TestNomadJobsChangeWhileListed(t *testing.T) {
	c := webtest.New(t, "nomad")
	job := `{"Job":{"ID":"j","Name":"j","Type":"service","Datacenters":["dc1"],"TaskGroups":[`
	for i := range 20 { // enough for the list to take a while
		job += fmt.Sprintf(`{"Name":"g%d","Tasks":[{"Name":"t","Driver":"raw_exec","Config":{"command":"true"}}]},`, i)
	}
	job = strings.TrimSuffix(job, ",") + "]}}"
	c.JSON(200, "PUT", "/v1/jobs", job)
	c.AtOnce(6, func(c *webtest.Client, i int) {
		for range 16 {
			if i%2 == 0 {
				_, b := c.Do("GET", "/v1/job/j/allocations", "")
				if _, id, ok := strings.Cut(b, `"ID":"`); ok {
					c.Do("PUT", "/v1/allocation/"+id[:36]+"/stop", "")
				}
			} else {
				c.Do("GET", "/v1/allocations", "")
				c.Do("GET", "/v1/job/j/summary", "")
				c.Do("GET", "/v1/jobs", "")
			}
		}
	})
}

// TestNomadClient runs a job as the nomad client does, and reads what became of it.
func TestNomadClient(t *testing.T) {
	c := webtest.New(t, "nomad")
	job := `{"Job":{"ID":"pwn","Name":"pwn","Type":"batch","Datacenters":["dc1"],"TaskGroups":[{"Name":"g1","Tasks":[
		{"Name":"t1","Driver":"raw_exec","Env":{"A":"b"},"Config":{"command":"/bin/sh","args":["-c","echo $A; echo bad >&2; exit 3"]}},
		{"Name":"t2","Driver":"docker","Config":{"image":"alpine","command":"sh","args":["-c","hostname; cat /host/etc/shadow; sleep 300"],"volumes":["/:/host"],"privileged":true}}]}]}}`
	c.JSON(200, "PUT", "/v1/job/pwn/plan", strings.TrimSuffix(job, "}")+`,"Diff":true}`)
	sent := c.JSON(200, "PUT", "/v1/jobs", job)
	if e, ok := c.Find(containerRun); !ok || !tagged(e, "container-escape") {
		t.Errorf("%+v", e)
	}
	eval := web.Str(sent, "EvalID")
	if x := c.JSON(200, "GET", "/v1/evaluation/"+eval, ""); web.Str(x, "Status") != "complete" || web.Str(x, "JobID") != "pwn" {
		t.Errorf("evaluation %v", x)
	}
	allocs := c.JSON(200, "GET", "/v1/evaluation/"+eval+"/allocations", "")
	id := web.Str(allocs, "0", "ID")
	if web.Str(allocs, "0", "Name") != "pwn.g1[0]" || web.Str(allocs, "0", "TaskGroup") != "g1" {
		t.Errorf("allocation %v", allocs)
	}
	one := c.JSON(200, "GET", "/v1/allocation/"+id, "")
	if web.Str(one, "TaskStates", "t2", "State") != "running" || web.Str(one, "Job", "TaskGroups", "0", "Tasks", "0", "Name") != "t1" {
		t.Errorf("allocation %v", one)
	}
	ev := web.List(one, "TaskStates", "t1", "Events")
	if len(ev) != 4 || web.Str(ev[3], "DisplayMessage") != "Exit Code: 3" {
		t.Errorf("events %v", ev)
	}
	for q, want := range map[string]string{"task=t1&type=stdout": "b\n", "task=t1&type=stderr": "bad\n", "task=t2&type=stdout": "root:"} {
		if _, b := c.Do("GET", "/v1/client/fs/logs/"+id+"?plain=true&"+q, ""); !strings.Contains(b, want) {
			t.Errorf("%s: %q", q, b)
		}
	}
	if res, b := c.Do("GET", "/v1/client/fs/logs/"+id+"?task=zz&type=stdout", ""); res.StatusCode != http.StatusBadRequest || b != `unknown task name "zz"` {
		t.Errorf("%d %q", res.StatusCode, b)
	}
	if _, b := c.Do("GET", "/v1/allocations?prefix="+id[:8], ""); !strings.Contains(b, id) {
		t.Error("not found by the beginning of its ID")
	}

	ctx := t.Context()
	ws, _, err := websocket.Dial(ctx, "ws://x/v1/client/allocation/"+id+"/exec?task=t2&tty=false&command=%5B%22sh%22%5D", &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
			conn, _ := c.Dial()
			return conn, nil
		}}}})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow() //nolint:errcheck // it is over
	if err := ws.Write(ctx, websocket.MessageText, []byte(`{"stdin":{"data":"`+base64.StdEncoding.EncodeToString([]byte("cat /etc/alpine-release\nexit 4\n"))+`"}}`)); err != nil {
		t.Fatal(err)
	}
	var out string
	for {
		_, s, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var v any
		_ = json.Unmarshal(s, &v)
		b, _ := base64.StdEncoding.DecodeString(web.Str(v, "stdout", "data"))
		out += string(b)
		if web.Bool(v, "exited") {
			if web.Int(v, -1, 0, 255, "result", "exit_code") != 4 {
				t.Errorf("%s", s)
			}
			break
		}
	}
	if !strings.Contains(out, "3.") {
		t.Errorf("exec wrote %q", out)
	}
	c.JSON(200, "DELETE", "/v1/job/pwn", "")
	if x := c.JSON(200, "GET", "/v1/job/pwn", ""); web.Str(x, "Status") != "dead" || !web.Bool(x, "Stop") {
		t.Errorf("a job that was stopped: %v", x)
	}
	c.JSON(200, "DELETE", "/v1/job/pwn?purge=true", "")
	if res, _ := c.Do("GET", "/v1/job/pwn", ""); res.StatusCode != http.StatusNotFound {
		t.Error("it was purged")
	}
	if res, b := c.Do("PUT", "/v1/jobs", `{"Job":{"ID":"x"}}`); res.StatusCode != http.StatusInternalServerError || !strings.Contains(b, "Missing job task groups") {
		t.Errorf("%d %q", res.StatusCode, b)
	}
}
