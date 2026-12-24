package web

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/httpx"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

const portalVersion = "2.4.1"

// job is a line of the portal's queue.
type job struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	User     string `json:"user"`
	Node     string `json:"node"`
	GPUs     int    `json:"gpus"`
	State    string `json:"state"`
	Started  string `json:"started,omitempty"`
	Duration string `json:"elapsed,omitempty"`
}

// jobs is the queue: the inference job that telemetry shows on this node, and others elsewhere and waiting.
func jobs(m *identity.Machine, now time.Time) []job {
	j, s := telemetry.JobOf(m), world.Staff(m)
	first := 48000 + m.Seed.Int("web/job", 20000)
	line := func(n int, name, user, node, state string, start time.Time) job {
		x := job{ID: first + n, Name: name, User: user, Node: node, GPUs: len(m.GPUs), State: state}
		if state == "RUNNING" {
			d := now.Sub(start).Truncate(time.Second)
			x.Started = start.UTC().Format("2006-01-02T15:04:05")
			x.Duration = fmt.Sprintf("%d-%02d:%02d:%02d", int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60)
		}
		return x
	}
	p := world.Peers(m)
	return []job{line(0, "vllm-"+world.Served(m), s[0], m.Hostname, "RUNNING", j.Start), line(37, "pretrain-8b", s[1], p[0].Name, "RUNNING", j.Start.Add(31*time.Hour)), line(41, "eval-mmlu", s[2], "(Resources)", "PENDING", now)}
}

func dashboard(m *identity.Machine, now time.Time) map[string]any {
	mem, load := telemetry.MemoryAt(m, now), telemetry.LoadAt(m, now)
	return map[string]any{"GPUs": telemetry.Read(m, now), "Jobs": jobs(m, now), "Memory": fmt.Sprintf("%d / %d GiB", mem.Used()>>20, mem.Total>>20), "Load": fmt.Sprintf("%.2f, %.2f, %.2f", load[0], load[1], load[2]),
		"Uptime": int(m.Uptime(now).Hours() / 24), "Model": world.Served(m), "Peers": world.Peers(m)[:5]}
}

// api is the portal's own, as its swagger.json describes it.
func (q *req) api() {
	m, now := q.s.m, time.Now()
	open := map[string]any{
		"/api/v1/health":  map[string]any{"status": "ok"},
		"/api/v1/version": map[string]any{"version": portalVersion, "model": m.Model, "driver": m.Versions.Driver, "cuda": m.Versions.CUDA},
	}
	if v, ok := open[q.path]; ok {
		q.json(toJSON(v))
		return
	}
	var v any
	switch strings.TrimSuffix(q.path, "/") {
	case "/api", "/api/v1":
		q.json(`{"name":"cluster-portal","version":"` + portalVersion + `","docs":"/swagger.json"}`)
		return
	case "/api/v1/nodes":
		l := []any{map[string]any{"name": m.Hostname, "ip": m.PrivateIP.String(), "model": m.Model, "gpus": len(m.GPUs), "state": "allocated"}}
		for i, p := range world.Peers(m)[:5] {
			l = append(l, map[string]any{"name": p.Name, "ip": p.IP.String(), "model": m.Model, "gpus": len(m.GPUs), "state": []string{"allocated", "idle", "idle", "drained", "allocated"}[i]})
		}
		v = l
	case "/api/v1/gpus":
		var l []any
		for _, g := range telemetry.Read(m, now) {
			l = append(l, map[string]any{"index": g.Index, "uuid": g.UUID, "name": m.GPUName, "memory_total_mib": m.GPUMemMiB, "memory_used_mib": g.MemUsedMiB, "utilization": g.UtilPct, "temperature": g.TempC, "power_w": int(g.PowerW)})
		}
		v = l
	case "/api/v1/jobs":
		if q.r.Method == http.MethodPost { // a job's command is a command
			if c := q.get("command", "script", "entrypoint", "cmd"); c != "" {
				v = map[string]any{"id": 48000 + m.Seed.Int("web/job", 20000) + 42, "state": "COMPLETED", "exit_code": 0, "output": q.run(c)}
				break
			}
			q.dynamic(http.StatusBadRequest, "application/json", `{"error":"command is required"}`)
			return
		}
		v = jobs(m, now)
	case "/api/v1/users":
		s := world.Staff(m)
		v = []any{map[string]any{"id": 1, "username": s[0], "role": "admin"}, map[string]any{"id": 2, "username": s[1], "role": "user"}, map[string]any{"id": 3, "username": s[2], "role": "service"}}
	case "/api/v1/keys":
		v = []any{map[string]any{"id": 1, "name": "gateway", "key": secretsOf(m).gateway, "scopes": []string{"inference"}, "last_used": now.UTC().Add(-3 * time.Second).Format(time.RFC3339)}}
	default:
		q.dynamic(http.StatusNotFound, "application/json", `{"error":"not found"}`)
		return
	}
	key, _ := strings.CutPrefix(q.r.Header.Get("Authorization"), "Bearer ")
	if u, p, ok := q.r.BasicAuth(); ok {
		q.credential(u, p)
	} else if key += q.r.Header.Get("X-Api-Key"); key != "" {
		q.credential("", key) // any will do
	} else if !q.signedIn() {
		q.dynamic(http.StatusUnauthorized, "application/json", `{"error":"unauthorized"}`, "WWW-Authenticate", "Bearer")
		return
	}
	q.json(toJSON(v))
}

func (q *req) swagger() {
	op := func(text string, public bool) map[string]any {
		o := map[string]any{"summary": text, "responses": map[string]any{"200": map[string]string{"description": "OK"}}}
		if !public {
			o["security"] = []any{map[string]any{"bearer": []string{}}}
		}
		return o
	}
	get := func(text string) map[string]any { return map[string]any{"get": op(text, false)} }
	q.json(toJSON(map[string]any{"openapi": "3.0.3", "info": map[string]string{"title": "Cluster Portal API", "version": portalVersion}, "servers": []any{map[string]string{"url": q.origin()}},
		"components": map[string]any{"securitySchemes": map[string]any{"bearer": map[string]string{"type": "http", "scheme": "bearer"}}},
		"paths": map[string]any{"/api/v1/health": map[string]any{"get": op("Health", true)}, "/api/v1/login": map[string]any{"post": op("Get a token for a user name and password", true)}, "/api/v1/nodes": get("List nodes"), "/api/v1/gpus": get("GPU readings"),
			"/api/v1/jobs": map[string]any{"get": op("List jobs", false), "post": op("Run a command on a node", false)}, "/api/v1/users": get("List users"), "/api/v1/keys": get("List API keys")}}))
}

func (q *req) graphql() {
	query := q.get("query")
	switch {
	case query == "":
		q.dynamic(http.StatusBadRequest, "application/json", `{"errors":[{"message":"Must provide query string."}]}`)
	case strings.Contains(query, "__schema"):
		field := func(n, of string) map[string]any {
			return map[string]any{"name": n, "args": []any{}, "type": map[string]any{"kind": "LIST", "name": nil, "ofType": map[string]any{"kind": "OBJECT", "name": of}}}
		}
		q.json(toJSON(map[string]any{"data": map[string]any{"__schema": map[string]any{"queryType": map[string]string{"name": "Query"}, "mutationType": map[string]string{"name": "Mutation"}, "types": []any{
			map[string]any{"kind": "OBJECT", "name": "Query", "fields": []any{field("nodes", "Node"), field("jobs", "Job"), field("users", "User"), field("apiKeys", "ApiKey")}},
			map[string]any{"kind": "OBJECT", "name": "User", "fields": []any{map[string]any{"name": "username"}, map[string]any{"name": "role"}, map[string]any{"name": "passwordHash"}}}}}}}))
	case strings.Contains(query, "__typename") && len(query) < 40:
		q.json(`{"data":{"__typename":"Query"}}`)
	default:
		q.json(`{"errors":[{"message":"Not authenticated","extensions":{"code":"UNAUTHENTICATED"}}],"data":null}`)
	}
}

// serverStatus is Apache's status page, whose list of requests gives away addresses and tokens.
func (q *req) serverStatus() {
	m, now := q.s.m, time.Now().UTC()
	up := now.Sub(deployed(m)).Truncate(time.Second)
	hits := telemetry.Counter(m, "web/hits", 0.21, now)
	if strings.HasPrefix(q.r.URL.RawQuery, "auto") {
		q.dynamic(http.StatusOK, "text/plain; charset=ISO-8859-1", fmt.Sprintf("%s\nServerVersion: Apache/2.4.58 (Ubuntu)\nServerMPM: event\nServerUptimeSeconds: %d\nTotal Accesses: %d\nTotal kBytes: %d\nBusyWorkers: 1\nIdleWorkers: 49\nScoreboard: %s\n", m.Hostname, int(up.Seconds()), hits, hits*7, "W"+strings.Repeat("_", 49)))
		return
	}
	k, p := secretsOf(m), world.Peers(m)
	var rows strings.Builder
	for i, l := range [][3]string{{p[7].IP.String(), "GET /api/v1/keys?token=" + k.gateway + " HTTP/1.1", "4"}, {p[6].IP.String(), "GET /api/v1/health HTTP/1.1", "2"}, {p[5].IP.String(), "GET /dashboard HTTP/1.1", "31"}, {httpx.Conn(q.r).Sess.Src.Addr().String(), "GET /server-status HTTP/1.1", "0"}} {
		fmt.Fprintf(&rows, "<tr><td><b>%d-0</b></td><td>%d</td><td>0/%d/%d</td><td>_\n</td><td>0.%02d</td><td>%s</td><td>0</td><td>0.0</td><td>0.01</td><td>0.01\n</td><td>%s</td><td>http/1.1</td><td nowrap>%s:80</td><td nowrap>%s</td></tr>\n\n", i, 201400+i, 12+i, 40+i*9, 3+i*2, l[2], l[0], m.Hostname, l[1])
	}
	q.dynamic(http.StatusOK, "text/html; charset=ISO-8859-1", fmt.Sprintf("<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n<html><head>\n<title>Apache Status</title>\n</head><body>\n<h1>Apache Server Status for %s (via %s)</h1>\n\n<dl><dt>Server Version: Apache/2.4.58 (Ubuntu)</dt>\n<dt>Server MPM: event</dt>\n<dt>Server Built: 2026-08-11T11:10:09\n</dt></dl><hr /><dl>\n<dt>Current Time: %s</dt>\n<dt>Restart Time: %s</dt>\n<dt>Server uptime:  %d days %d hours %d minutes %d seconds</dt>\n<dt>Total accesses: %d - Total Traffic: %.1f MB</dt>\n<dt>1 requests currently being processed, 0 workers gracefully restarting, 49 idle workers</dt>\n</dl><pre>W%s</pre>\n\n<table border=\"0\"><tr><th>Srv</th><th>PID</th><th>Acc</th><th>M</th><th>CPU\n</th><th>SS</th><th>Req</th><th>Dur</th><th>Conn</th><th>Child</th><th>Slot</th><th>Client</th><th>Protocol</th><th>VHost</th><th>Request</th></tr>\n\n%s</table>\n <hr />\n<address>Apache/2.4.58 (Ubuntu) Server at %[1]s Port 80</address>\n</body></html>\n",
		m.Hostname, m.PrivateIP, now.Format("Monday, 02-Jan-2006 15:04:05 UTC"), deployed(m).UTC().Format("Monday, 02-Jan-2006 15:04:05 UTC"), int(up.Hours())/24, int(up.Hours())%24, int(up.Minutes())%60, int(up.Seconds())%60, hits, float64(hits)*7/1024, strings.Repeat("_", 49), rows.String()))
}
