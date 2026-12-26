package cloud

import (
	"archive/tar"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The requests of docker compose up, in its order: without the network nothing of the project ever arrives.
func TestDockerCompose(t *testing.T) {
	w := webtest.New(t, "docker")
	w.JSON(404, "GET", "/v1.51/networks/b_default", "")
	const project = `"com.docker.compose.project":"b"`
	id := web.Str(w.JSON(201, "POST", "/v1.51/networks/create", `{"Name":"b_default","Driver":"bridge","Labels":{`+project+`,"com.docker.compose.network":"default"}}`), "Id")
	if n := w.JSON(200, "GET", "/v1.51/networks/b_default", ""); web.Str(n, "Id") != id || web.Str(n, "IPAM", "Config", "0", "Subnet") != "172.18.0.0/16" {
		t.Errorf("network: %v", n)
	}
	label := url.QueryEscape(`{"label":{"com.docker.compose.project=b":true}}`)
	if l := w.JSON(200, "GET", "/networks?filters="+label, ""); len(web.List(l)) != 1 {
		t.Errorf("networks of the project: %v", l)
	}
	w.Do("POST", "/images/create?fromImage=alpine", "")
	c := web.Str(w.JSON(201, "POST", "/containers/create?name=b-miner-1", `{"Image":"alpine","Cmd":["sh","-c","hostname; sleep 600"],"Labels":{`+project+`,"com.docker.compose.service":"miner"},"HostConfig":{"NetworkMode":"b_default","RestartPolicy":{"Name":"always"},"Binds":["data:/data"],"PortBindings":{"80/tcp":[{"HostPort":"8088"}]}},"NetworkingConfig":{"EndpointsConfig":{"default":{},"b_default":{"Aliases":["miner"]}}}}`), "Id")
	w.Do("POST", "/containers/"+c+"/start", "")
	l := web.List(w.JSON(200, "GET", "/containers/json?all=1&filters="+label, ""))
	if len(l) != 1 || web.Str(l[0], "Labels", "com.docker.compose.service") != "miner" || web.Str(l[0], "State") != "running" || !strings.HasPrefix(web.Str(l[0], "NetworkSettings", "Networks", "b_default", "IPAddress"), "172.18.0.") {
		t.Errorf("containers of the project: %v", l)
	}
	v := w.JSON(200, "GET", "/containers/b-miner-1/json", "")
	if web.Str(v, "HostConfig", "RestartPolicy", "Name") != "always" || web.Str(v, "Mounts", "0", "Name") != "data" || web.Str(v, "NetworkSettings", "Ports", "80/tcp", "0", "HostPort") != "8088" || web.Str(v, "Config", "Labels", "com.docker.compose.project") != "b" {
		t.Errorf("inspect: %v", v)
	}
	if e, ok := w.Find(containerRun); ok {
		t.Errorf("inspect was recorded as %v", e)
	}
	has(t, "the shell", inShell(w, "docker ps"), "b-miner-1")
	if res, _ := w.Do("DELETE", "/networks/b_default", ""); res.StatusCode != http.StatusForbidden {
		t.Errorf("a network in use went: %d", res.StatusCode)
	}
	w.Do("DELETE", "/containers/b-miner-1?force=1", "")
	if res, _ := w.Do("DELETE", "/networks/b_default", ""); res.StatusCode != http.StatusNoContent {
		t.Errorf("network rm: %d", res.StatusCode)
	}
}

func TestDockerRest(t *testing.T) {
	w := webtest.New(t, "docker")
	w.Do("POST", "/images/create?fromImage=alpine", "")
	id := web.Str(w.JSON(201, "POST", "/containers/create?name=w1", `{"Image":"alpine","Cmd":["sh","-c","echo hi > /tmp/a; sleep 1"]}`), "Id")
	w.Do("POST", "/containers/w1/start", "")
	if res, _ := w.Do("POST", "/containers/w1/rename?name=w2", ""); res.StatusCode != http.StatusNoContent {
		t.Errorf("rename: %d", res.StatusCode)
	}
	w.JSON(200, "POST", "/containers/w2/wait", "")
	_, ps := w.Do("GET", "/containers/json?all=1", "")
	has(t, "ps after the rename", ps, `"/w2"`)
	lacks(t, "ps after the rename", ps, `"/w1"`)
	if v := w.JSON(200, "POST", "/containers/w2/update", `{"RestartPolicy":{"Name":"always"}}`); web.At(v, "Warnings") != nil {
		t.Errorf("update: %v", v)
	}
	if e, ok := w.Find("command"); !ok || e.Data["restart"] != "always" {
		t.Errorf("update was recorded as %+v", e)
	}

	res, body := w.Do("GET", "/containers/w2/archive?path=/tmp", "")
	stat, _ := base64.StdEncoding.DecodeString(res.Header.Get("X-Docker-Container-Path-Stat"))
	has(t, "the stat of cp", string(stat), `"name":"tmp"`)
	files := map[string]string{}
	for r := tar.NewReader(strings.NewReader(body)); ; {
		h, err := r.Next()
		if err != nil {
			break
		}
		b, _ := io.ReadAll(r)
		files[h.Name] = string(b)
	}
	if files["tmp/a"] != "hi\n" {
		t.Errorf("cp out: %v", files)
	}
	w.JSON(404, "GET", "/containers/w2/archive?path=/none", "")
	_, diff := w.Do("GET", "/containers/w2/changes", "")
	has(t, "diff", diff, `{"Path":"/tmp","Kind":0},{"Path":"/tmp/a","Kind":1}`)
	w.JSON(201, "POST", "/commit?container=w2&repo=mine&tag=v1", "{}")
	has(t, "images after the commit", inShell(w, "docker images"), "mine")
	if v := w.JSON(200, "GET", "/system/df", ""); len(web.List(v, "Containers")) != 1+len(world.Containers(w.Deps.Machine)) {
		t.Errorf("system df: %v", v)
	}
	if v := w.JSON(200, "GET", "/containers/"+world.Containers(w.Deps.Machine)[0].Name+"/stats?stream=0", ""); web.Int(v, 0, 0, 1<<20, "pids_stats", "current") < 1000 {
		t.Errorf("stats: %v", v)
	}
	w.JSON(200, "POST", "/images/prune", "")
	if l := web.List(w.JSON(200, "GET", "/images/json", "")); len(l) < 4 {
		t.Errorf("images: %v", l)
	}
	if v := w.JSON(200, "GET", "/images/alpine/json", ""); web.Str(v, "RepoTags", "0") != "alpine:latest" {
		t.Errorf("an image: %v", v)
	}
	if v := w.JSON(500, "GET", "/images/search?term=alpine", ""); !strings.Contains(web.Str(v, "message"), "index.docker.io") {
		t.Errorf("search: %v", v)
	}
	if _, b := w.Do("GET", "/images/alpine/history", ""); !strings.Contains(b, `"CreatedBy":"CMD [\"/bin/sh\"]"`) || !strings.Contains(b, `alpine-minirootfs-3.`) || !strings.Contains(b, `"Id":"<missing>"`) {
		t.Errorf("history: %s", b)
	}
	if res, tarball := w.Do("GET", "/images/get?names=alpine", ""); res.StatusCode != http.StatusOK || !strings.Contains(tarball, "manifest.json") {
		t.Errorf("save: %d", res.StatusCode)
	}
	if v := w.JSON(200, "POST", "/containers/prune", ""); web.Str(v, "ContainersDeleted", "0") != id {
		t.Errorf("prune: %v", v)
	}
}

// Taking the machine into a swarm of one's own is the persistence that this port is abused for.
// Docker shows the script that an image starts its command with, which inside is gone by then.
func TestDockerEntryPoints(t *testing.T) {
	w := webtest.New(t, "docker")
	for _, x := range []struct{ image, conf, command, entry, cmd string }{
		{"nginx", "", "/docker-entrypoint.sh nginx -g daemon off;", `["/docker-entrypoint.sh"]`, `["nginx","-g","daemon off;"]`},
		{"redis", `,"Cmd":["sh","-c","id"]`, "docker-entrypoint.sh sh -c id", `["docker-entrypoint.sh"]`, `["sh","-c","id"]`},
		{"nginx", `,"Entrypoint":["sh"],"Cmd":["-c","id"]`, "sh -c id", `["sh"]`, `["-c","id"]`},
		{"alpine", "", "/bin/sh", "null", `["/bin/sh"]`},
	} {
		w.Do("POST", "/images/create?fromImage="+x.image+"&tag=latest", "")
		id := web.Str(w.JSON(201, "POST", "/containers/create", `{"Image":"`+x.image+`"`+x.conf+`}`), "Id")
		w.Do("POST", "/containers/"+id+"/start", "")
		v := w.JSON(200, "GET", "/containers/"+id+"/json", "")
		if entry, cmd := web.Compact.JSON(web.At(v, "Config", "Entrypoint")), web.Compact.JSON(web.At(v, "Config", "Cmd")); entry != x.entry || cmd != x.cmd {
			t.Errorf("%s%s: %s %s", x.image, x.conf, entry, cmd)
		}
		if l := web.List(w.JSON(200, "GET", "/containers/json?all=1&limit=1", "")); web.Str(l[0], "Id") != id || web.Str(l[0], "Command") != x.command {
			t.Errorf("%s: listed as %v", x.image, l[0])
		}
		if x.conf == "" && x.image == "nginx" {
			_, top := w.Do("GET", "/containers/"+id+"/top", "")
			has(t, "top", top, "nginx: master process nginx -g daemon off;")
		}
		w.Do("DELETE", "/containers/"+id+"?force=1", "")
	}
	if v := w.JSON(200, "GET", "/images/nginx/json", ""); web.Compact.JSON(web.At(v, "Config", "Cmd")) != `["nginx","-g","daemon off;"]` {
		t.Errorf("the image: %v", web.At(v, "Config"))
	}
}

func TestDockerSwarm(t *testing.T) {
	w := webtest.New(t, "docker")
	w.JSON(503, "POST", "/swarm/join", `{"JoinToken":"SWMTKN-1-abc-def","RemoteAddrs":["198.51.100.7:2377"]}`)
	if e, ok := w.Find("command"); !ok || e.Data["token"] != "SWMTKN-1-abc-def" || !strings.Contains(e.Command, "198.51.100.7:2377") {
		t.Errorf("the join was recorded as %+v", e)
	}
	if v := w.JSON(200, "GET", "/info", ""); web.Str(v, "Swarm", "LocalNodeState") != "pending" {
		t.Errorf("info after the join: %v", web.At(v, "Swarm"))
	}
	w.Do("POST", "/swarm/leave", "")
	w.JSON(200, "POST", "/swarm/init", `{"ListenAddr":"0.0.0.0:2377"}`)
	if v := w.JSON(200, "GET", "/swarm", ""); !strings.HasPrefix(web.Str(v, "JoinTokens", "Worker"), "SWMTKN-1-") {
		t.Errorf("swarm: %v", v)
	}
	w.Do("POST", "/images/create?fromImage=alpine", "")
	w.JSON(201, "POST", "/services/create", `{"Name":"x","TaskTemplate":{"ContainerSpec":{"Image":"alpine","Command":["sleep"],"Args":["900"],"Mounts":[{"Type":"bind","Source":"/","Target":"/h"}]}},"Mode":{"Replicated":{"Replicas":1}}}`)
	if e, ok := w.Find(containerRun); !ok || e.Command != "sleep 900" || !tagged(e, "container-escape") {
		t.Errorf("the service was recorded as %+v", e)
	}
	if l := web.List(w.JSON(200, "GET", "/tasks", "")); len(l) != 1 {
		t.Errorf("tasks: %v", l)
	}
	w.JSON(503, "POST", "/swarm/leave", "")
	if res, _ := w.Do("POST", "/swarm/leave?force=1", ""); res.StatusCode != http.StatusOK {
		t.Error("leave --force")
	}
}

// Stopping the inference job over the API is seen by the shell, the exporter and Prometheus, and what the shell starts
// again is seen here.
func TestDockerJob(t *testing.T) {
	w := webtest.New(t, "docker")
	c := world.Containers(w.Deps.Machine)[0]
	status := func() string {
		for _, x := range web.List(w.JSON(200, "GET", "/containers/json?all=1", "")) {
			if web.Str(x, "Id") == c.ID {
				return web.Str(x, "Status")
			}
		}
		return ""
	}
	if s := inShell(w, "docker ps"); !strings.Contains(s, status()) {
		t.Errorf("%q is not what the shell says:\n%s", status(), s)
	}
	if res, _ := w.Do("POST", "/containers/"+c.Name+"/stop", ""); res.StatusCode != http.StatusNoContent {
		t.Fatal(res.Status)
	}
	if !strings.HasPrefix(status(), "Exited (0)") {
		t.Errorf("after the stop: %q", status())
	}
	has(t, "the shell after the stop", inShell(w, "docker ps -a; nvidia-smi; ps aux | grep -c VLLM:"), "Exited (0)", "No running processes found")
	prom := webtest.With(t, "prometheus/later", w.Deps) // which learns of it with its next scrape
	if v := prom.JSON(200, "GET", "/api/v1/query?query=node_load1", ""); web.Str(v, "data", "result", "0", "value", "1") == "" {
		t.Errorf("load: %v", v)
	}
	_, up := prom.Do("GET", "/api/v1/query?query=up", "")
	has(t, "up", up, `:8000","job":"`+world.Scraped(w.Deps.Machine)[3].Name+`"},"value":[`)
	if !strings.Contains(up[strings.Index(up, `"job":"`+world.Scraped(w.Deps.Machine)[3].Name+`"`):], `"0"]`) {
		t.Errorf("vllm is still up: %s", up)
	}
	_, used := prom.Do("GET", "/api/v1/query?query=DCGM_FI_DEV_FB_USED", "")
	has(t, "memory in use", used, `"0"]`)

	w = webtest.With(t, "docker", w.Deps)
	inShell(w, "docker start "+c.Name)
	time.Sleep(time.Second)
	if s := status(); !strings.HasPrefix(s, "Up ") || strings.Contains(s, "weeks") {
		t.Errorf("after the shell started it: %q", s)
	}
	top := w.JSON(200, "GET", "/containers/"+c.Name+"/top", "")
	if l := web.List(top, "Processes"); len(l) != 2+len(w.Deps.Machine.GPUs) || web.Str(l[0], "6") > "00:01:00" {
		t.Errorf("top: %v", top)
	}
	if vllm := webtest.With(t, "vllm", w.Deps); vllm.Raw("GET /v1/models HTTP/1.1\r\nHost: x\r\n\r\n") != "" {
		t.Error("vLLM answers while it loads")
	}
	w = webtest.With(t, "docker", w.Deps)
	w.Do("POST", "/containers/"+c.Name+"/kill", "")
	if !strings.HasPrefix(status(), "Exited (137)") {
		t.Errorf("after the kill: %q", status())
	}
}

func TestDockerEvents(t *testing.T) {
	w := webtest.New(t, "docker")
	conn, done := w.Dial()
	defer done()
	_, _ = io.WriteString(conn, "GET /events?filters="+url.QueryEscape(`{"type":{"container":true}}`)+" HTTP/1.1\r\nHost: x\r\n\r\n")
	b := make([]byte, 4096)
	if n, err := conn.Read(b); err != nil || !strings.HasPrefix(string(b[:n]), "HTTP/1.1 200") {
		t.Fatalf("%q %v", b[:n], err)
	}
	o := webtest.With(t, "docker", w.Deps)
	o.Do("POST", "/containers/dcgm-exporter/stop", "")
	var got strings.Builder
	for !strings.Contains(got.String(), `"Action":"die"`) {
		n, err := conn.Read(b)
		if err != nil {
			t.Fatalf("%v after %q", err, got.String())
		}
		got.Write(b[:n])
	}
	has(t, "events", got.String(), `{"status":"stop","id":"`, `"name":"dcgm-exporter"`)
}
