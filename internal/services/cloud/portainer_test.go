package cloud

import (
	"fmt"
	"net/http"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// What a person with the password does in Portainer: look around, deploy a stack that has the host's disk, use it, and
// make an account to come back with.
func TestPortainer(t *testing.T) {
	c := webtest.New(t, "portainer")
	has(t, "no token", fmt.Sprint(c.JSON(401, "GET", "/api/users/me", "")), "A valid authorization token is missing")
	in := func(pass string) string { return `{"username":"admin","password":"` + pass + `"}` }
	token := "Authorization: Bearer " + c.JSON(200, "POST", "/api/auth", in("first")).(map[string]any)["jwt"].(string)
	has(t, "a second password", fmt.Sprint(c.JSON(422, "POST", "/api/auth", in("second"))), "Invalid credentials")
	c.JSON(400, "POST", "/api/auth", `{}`)

	if _, b := c.Do("GET", "/api/users/me", "", token); b != `{"Id":1,"Username":"admin","Role":1,"TokenIssueAt":0,"ThemeSettings":{"color":""},"UseCache":false,"PortainerAuthorizations":null,"EndpointAuthorizations":null,"forceChangePassword":false}`+"\n" {
		t.Errorf("users/me: %s", b)
	}
	for _, p := range []string{"/api/motd", "/api/settings", "/api/endpoints", "/api/endpoint_groups", "/api/teams", "/api/registries", "/api/users"} {
		c.JSON(200, "GET", p, "", token)
	}
	has(t, "another environment", fmt.Sprint(c.JSON(404, "GET", "/api/endpoints/9", "", token)), "(bucket=endpoints, key=9)")

	const file = `services:\n  web:\n    image: alpine\n    privileged: true\n    volumes: [\"/:/host\"]\n    command: sh -c 'hostname > /host/tmp/was-here; sleep 900'\n`
	made := c.JSON(200, "POST", "/api/stacks/create/standalone/string?endpointId=1", `{"name":"Up","stackFileContent":"`+file+`"}`, token)
	has(t, "the stack", fmt.Sprint(made), "Name:up", "Id:1")
	if e, ok := c.Find(containerRun); !ok || e.Data["manifest"] == nil {
		t.Errorf("no record of the stack: %v", c.Events)
	}
	has(t, "the list", fmt.Sprint(c.JSON(200, "GET", "/api/stacks", "", token)), "up")
	has(t, "its file", fmt.Sprint(c.JSON(200, "GET", "/api/stacks/1/file", "", token)), "/:/host")
	has(t, "its container", fmt.Sprint(c.JSON(200, "GET", "/api/endpoints/1/docker/containers/json", "", token)), "up-web-1", "com.docker.compose.project:up", "up_default")
	for i := 0; ; i++ { // it runs beside us
		if b, _ := c.Deps.Homes.For("127.0.0.1").As(0, 0).ReadFile("/tmp/was-here"); len(b) > 0 {
			break
		} else if i == 100 {
			t.Fatal("the container did not reach the host's disk")
		}
		time.Sleep(50 * time.Millisecond)
	}
	if res, _ := c.Do("DELETE", "/api/stacks/1?endpointId=1", "", token); res.StatusCode != http.StatusNoContent {
		t.Errorf("removing it: %d", res.StatusCode)
	}
	lacks(t, "after it", fmt.Sprint(c.JSON(200, "GET", "/api/endpoints/1/docker/containers/json?all=1", "", token)), "up-web-1")

	has(t, "a user", fmt.Sprint(c.JSON(200, "POST", "/api/users", `{"username":"ops2","password":"abcdefghijklmnop","role":1}`, token)), "Id:2")
	c.JSON(200, "POST", "/api/auth", `{"username":"ops2","password":"abcdefghijklmnop"}`)
	key := c.JSON(200, "POST", "/api/users/1/tokens", `{"description":"x","password":"first"}`, token).(map[string]any)["rawAPIKey"].(string)
	c.JSON(200, "GET", "/api/stacks", "", "X-API-Key: "+key)
	c.JSON(401, "GET", "/api/stacks", "", "X-API-Key: ptr_other")
	if res, b := c.Do("GET", "/nothing.js", ""); res.StatusCode != http.StatusNotFound || b != "404 page not found\n" {
		t.Errorf("a missing file: %d %s", res.StatusCode, b)
	}
}

func TestComposeCommand(t *testing.T) {
	for in, want := range map[string]string{`sh -c "echo '$$HOME' \"x\""`: `["sh" "-c" "echo '$HOME' \"x\""]`, `a 'b c'd "" \ e`: `["a" "b cd" "" " e"]`, "": `[]`} {
		if got := fmt.Sprintf("%q", argv(in)); got != want {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
