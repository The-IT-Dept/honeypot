package sys

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// keeper is a client of one of the stores that keep secrets: it asks the server that its variable or option names.
type keeper struct {
	base, header, token string
}

// call sends a request. fault is what Go's client would say when there was no answer.
func (a keeper) call(ctx context.Context, p *shell.Proc, method, at string, body, into any) (code int, raw, fault string) {
	u, err := url.Parse(a.base + at)
	if err != nil || u.Host == "" {
		return 0, "", "unsupported protocol scheme \"\""
	}
	port, ok := portOf(u.Port())
	if !ok {
		port = pick(u.Scheme == "https", 443, 80)
	}
	verb := pick(method == "GET", "Get", method[:1]+strings.ToLower(method[1:]))
	lost := func(e netErr) string {
		s := "dial tcp " + u.Hostname() + ":" + strconv.Itoa(port) + ": connect: " + strings.ToLower(e.String())
		switch e {
		case noName:
			s = "dial tcp: lookup " + u.Hostname() + " on 127.0.0.53:53: no such host"
		case notTLS:
			s = "http: server gave HTTP response to HTTPS client"
		case distrusted:
			s = "tls: failed to verify certificate: x509: certificate signed by unknown authority"
		}
		return verb + " \"" + clip(u.String(), 500) + "\": " + s
	}
	ip, e := reach(ctx, p, u.Hostname(), port, 0)
	if e != fine {
		return 0, "", lost(e)
	}
	c, e := join(ctx, p, ip, port)
	if e != fine {
		return 0, "", lost(e)
	}
	var b []byte
	if body != nil {
		if s, ok := body.(string); ok {
			b = []byte(s)
		} else {
			b, _ = json.Marshal(body)
		}
	}
	lines := []string{"Host: " + u.Host, "User-Agent: Go-http-client/1.1", "Content-Length: " + strconv.Itoa(len(b))}
	if a.token != "" {
		lines = append(lines, a.header+": "+clip(strings.TrimSpace(a.token), 512))
	}
	r, e := ask(ctx, p, c, request{u: u, host: u.Hostname(), port: port, method: method, body: string(b), lines: lines})
	if e != fine {
		return 0, "", lost(e)
	}
	if into != nil {
		_ = json.Unmarshal(r.body, into)
	}
	return r.code, string(r.body), ""
}

// pairs prints a map as Vault does.
func pairs(p *shell.Proc, m map[string]any, first ...string) {
	rows := [][]string{{"Key", "Value"}, {"---", "-----"}}
	for _, k := range slices.Concat(first, slices.DeleteFunc(slices.Sorted(maps.Keys(m)), func(k string) bool { return slices.Contains(first, k) })) {
		if v, ok := m[k]; ok {
			if v == nil {
				v = "<nil>"
			}
			if f, ok := v.(float64); ok {
				v = strconv.FormatFloat(f, 'f', -1, 64)
			}
			rows = append(rows, []string{clip(k, 200), clip(fmt.Sprint(v), 4096)})
		}
	}
	put(p, table(rows, "ll", "    "))
}

// asked is what the small clients do, which are part of the servers' programs. ok is false for words they do not know.
func asked(ctx context.Context, p *shell.Proc, name string) (status int, ok bool) {
	var words []string
	opt := map[string]string{}
	for i := 0; i < len(p.Args); i++ {
		if a := p.Args[i]; strings.HasPrefix(a, "-") {
			k, v, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
			if v == "" && name == "etcdctl" && (k == "endpoints" || k == "user") && i+1 < len(p.Args) {
				i++
				v = p.Args[i]
			}
			opt[k] = v
		} else {
			words = append(words, a)
		}
	}
	at := func(n int) string { return append(slices.Clone(words), "", "", "", "")[n] }
	switch name {
	case "vault":
		return vault(ctx, p, at, opt)
	case "consul":
		return consul(ctx, p, at, opt)
	case "nomad":
		return nomad(ctx, p, at, opt)
	case "etcdctl":
		return etcdctl(ctx, p, at, opt)
	}
	return 0, false
}

func vault(ctx context.Context, p *shell.Proc, at func(int) string, opt map[string]string) (int, bool) {
	token := p.Getenv("VAULT_TOKEN")
	if token == "" {
		b, _ := p.FS.ReadFile(p.Getenv("HOME") + "/.vault-token")
		token = string(b[:min(len(b), 512)])
	}
	c := keeper{strings.TrimSuffix(cmpOr(opt["address"], cmpOr(p.Getenv("VAULT_ADDR"), "https://127.0.0.1:8200")), "/"), "X-Vault-Token", token}
	var in struct {
		Data   map[string]any
		Errors []string
		Auth   map[string]any
	}
	send := func(what, method, path string, body any) bool {
		code, _, fault := c.call(ctx, p, method, "/v1/"+path, body, &in)
		if fault != "" {
			warn(p, "%s: %s", what, fault)
			return false
		}
		if code == 404 && len(in.Errors) == 0 {
			warn(p, "No value found at %s", clip(path, 300))
			return false
		}
		if code >= 400 {
			s := what + ": Error making API request.\n\nURL: " + method + " " + clip(c.base+"/v1/"+path, 500) + "\nCode: " + strconv.Itoa(code) + ". Errors:\n"
			for _, e := range in.Errors {
				s += "\n* " + clip(e, 1000)
			}
			warn(p, "%s", s)
			return false
		}
		return true
	}
	under := func(kind, path string) string {
		m, rest, _ := strings.Cut(strings.Trim(path, "/"), "/")
		return cmpOr(opt["mount"], m) + "/" + kind + "/" + pick(opt["mount"] != "", strings.Trim(path, "/"), rest)
	}
	list := func(path string) int {
		if !send("Error listing "+path, "LIST", path, nil) {
			return 2
		}
		rows := [][]string{{"Keys"}, {"----"}}
		l, _ := in.Data["keys"].([]any)
		for _, k := range l {
			rows = append(rows, []string{clip(fmt.Sprint(k), 300)})
		}
		put(p, table(rows, "l", "    "))
		return 0
	}
	switch verb, sub := at(0), at(1); verb {
	case "status":
		var s map[string]any
		if _, _, fault := c.call(ctx, p, "GET", "/v1/sys/seal-status", nil, &s); fault != "" {
			warn(p, "Error checking seal status: %s", fault)
			return 1, true
		}
		names := map[string]string{"type": "Seal Type", "initialized": "Initialized", "sealed": "Sealed", "n": "Total Shares", "t": "Threshold", "version": "Version", "build_date": "Build Date", "storage_type": "Storage Type", "cluster_name": "Cluster Name", "cluster_id": "Cluster ID"}
		m := map[string]any{"HA Enabled": false}
		for k, n := range names {
			if v, ok := s[k]; ok && v != "" {
				m[n] = v
			}
		}
		pairs(p, m, "Seal Type", "Initialized", "Sealed", "Total Shares", "Threshold", "Version", "Build Date", "Storage Type", "Cluster Name", "Cluster ID", "HA Enabled")
		return pick(s["sealed"] == true, 2, 0), true
	case "login":
		if sub == "" {
			put(p, "Token (will be hidden): ")
			sub = askPassword(p, "")
		}
		c.token = clip(strings.TrimPrefix(sub, "token="), 512)
		if !send("Error authenticating: error looking up token", "GET", "auth/token/lookup-self", nil) {
			return 2, true
		}
		_ = p.FS.WriteFile(p.Getenv("HOME")+"/.vault-token", []byte(c.token), 0o600)
		put(p, "Success! You are now authenticated. The token information displayed below\nis already stored in the token helper. You do NOT need to run \"vault login\"\nagain. Future Vault requests will automatically use this token.\n\n")
		pairs(p, map[string]any{"token": c.token, "token_accessor": in.Data["accessor"], "token_duration": "∞", "token_renewable": false, "token_policies": in.Data["policies"]}, "token")
		return 0, true
	case "token":
		if sub != "lookup" || !send("error looking up token", "GET", "auth/token/lookup-self", nil) {
			return pick(sub == "lookup", 2, 1), sub == "lookup"
		}
		pairs(p, in.Data)
		return 0, true
	case "secrets", "auth":
		if sub != "list" || !send("Error listing "+pick(verb == "auth", "enabled authentications", "secrets engines"), "GET", pick(verb == "auth", "sys/auth", "sys/mounts"), nil) {
			return pick(sub == "list", 2, 1), sub == "list"
		}
		rows := [][]string{{"Path", "Type", "Accessor", "Description"}, {"----", "----", "--------", "-----------"}}
		for _, k := range slices.Sorted(maps.Keys(in.Data)) {
			m, _ := in.Data[k].(map[string]any)
			s := func(k string) string { v, _ := m[k].(string); return clip(v, 200) }
			rows = append(rows, []string{clip(k, 200), s("type"), s("accessor"), cmpOr(s("description"), "n/a")})
		}
		put(p, table(rows, "llll", "    "))
		return 0, true
	case "read":
		if sub == "" || !send("Error reading "+clip(sub, 300), "GET", strings.Trim(sub, "/"), nil) {
			return 2, sub != ""
		}
		pairs(p, in.Data)
		return 0, true
	case "list":
		return list(strings.Trim(sub, "/")), sub != ""
	case "kv":
		switch path := at(2); {
		case path == "":
			return 1, false
		case sub == "list":
			return list(under("metadata", path)), true
		case sub == "get":
			if !send("Error reading "+clip(under("data", path), 300), "GET", under("data", path), nil) {
				return 2, true
			}
			d, _ := in.Data["data"].(map[string]any)
			if f := opt["field"]; f != "" {
				put(p, fmt.Sprint(d[f])+"\n")
				return 0, true
			}
			head := func(s string) string {
				n := max(len(s), 7) + 2
				return strings.Repeat("=", (n-len(s))/2) + " " + s + " " + strings.Repeat("=", (n-len(s))/2) + "\n"
			}
			put(p, head("Secret Path")+under("data", path)+"\n\n")
			if m, ok := in.Data["metadata"].(map[string]any); ok {
				put(p, head("Metadata"))
				pairs(p, m)
				put(p, "\n")
			}
			put(p, head("Data"))
			pairs(p, d)
			return 0, true
		case sub == "put":
			d := map[string]string{}
			for i := 3; i < len(p.Args); i++ {
				if k, v, ok := strings.Cut(p.Args[i], "="); ok {
					d[clip(k, 200)] = clip(v, 4096)
				}
			}
			if !send("Error writing data to "+clip(under("data", path), 300), "PUT", under("data", path), map[string]any{"data": d}) {
				return 2, true
			}
			pairs(p, in.Data)
			return 0, true
		}
	}
	return 1, false
}

func consul(ctx context.Context, p *shell.Proc, at func(int) string, opt map[string]string) (int, bool) {
	base := cmpOr(opt["http-addr"], cmpOr(p.Getenv("CONSUL_HTTP_ADDR"), "127.0.0.1:8500"))
	if !strings.Contains(base, "://") {
		base = "http://" + base
	}
	c := keeper{strings.TrimSuffix(base, "/"), "X-Consul-Token", cmpOr(opt["token"], p.Getenv("CONSUL_HTTP_TOKEN"))}
	fail := func(what string, code int, raw, fault string) (int, bool) {
		warn(p, "%s: %s", what, pick(fault != "", fault, "Unexpected response code: "+strconv.Itoa(code)+" ("+clip(strings.TrimSpace(raw), 500)+")"))
		return 1, true
	}
	switch at(0) + " " + at(1) {
	case "kv get", "kv export":
		key := strings.TrimPrefix(at(2), "/")
		_, all := opt["recurse"]
		all = all || at(1) == "export"
		if key == "" && !all {
			warn(p, "Error! Missing KEY argument")
			return 1, true
		}
		var l []struct{ Key, Value string }
		code, raw, fault := c.call(ctx, p, "GET", "/v1/kv/"+(&url.URL{Path: key}).EscapedPath()+pick(all, "?recurse=", ""), nil, &l)
		switch {
		case code == 404 && !all:
			warn(p, "Error! No key exists at: %s", clip(key, 300))
			return 1, true
		case code != 200 && code != 404:
			return fail("Error querying Consul agent", code, raw, fault)
		case at(1) == "export":
			b, _ := json.MarshalIndent(l, "", "\t")
			put(p, string(b)+"\n")
			return 0, true
		}
		for _, x := range l {
			v, _ := base64.StdEncoding.DecodeString(x.Value)
			put(p, pick(all, clip(x.Key, 500)+":", "")+string(v)+"\n")
		}
		return 0, true
	case "kv put", "kv delete":
		key := strings.TrimPrefix(at(2), "/")
		if key == "" {
			warn(p, "Error! Missing KEY argument")
			return 1, true
		}
		put1 := at(1) == "put"
		code, raw, fault := c.call(ctx, p, pick(put1, "PUT", "DELETE"), "/v1/kv/"+(&url.URL{Path: key}).EscapedPath(), clip(at(3), 64<<10), nil)
		if code != 200 {
			return fail(pick(put1, "Error! Failed writing data", "Error! Did not delete key "+clip(key, 300)), code, raw, fault)
		}
		put(p, pick(put1, "Success! Data written to: ", "Success! Deleted key: ")+clip(key, 500)+"\n")
		return 0, true
	case "members ":
		var l []struct {
			Name, Addr string
			Port       int
			Tags       map[string]string
		}
		if code, raw, fault := c.call(ctx, p, "GET", "/v1/agent/members", nil, &l); code != 200 {
			return fail("Error retrieving members", code, raw, fault)
		}
		rows := [][]string{{"Node", "Address", "Status", "Type", "Build", "Protocol", "DC", "Partition", "Segment"}}
		for _, x := range l {
			rows = append(rows, []string{clip(x.Name, 100), x.Addr + ":" + strconv.Itoa(x.Port), "alive", pick(x.Tags["role"] == "consul", "server", "client"), p.Deps.Machine.Story.Release("consul").Version, "2", clip(x.Tags["dc"], 100), "default", "<all>"})
		}
		put(p, table(rows, strings.Repeat("l", 9), "  "))
		return 0, true
	case "catalog services":
		var m map[string]any
		if code, raw, fault := c.call(ctx, p, "GET", "/v1/catalog/services", nil, &m); code != 200 {
			return fail("Error listing services", code, raw, fault)
		}
		put(p, strings.Join(slices.Sorted(maps.Keys(m)), "\n")+"\n")
		return 0, true
	case "catalog nodes":
		var l []struct{ Node, ID, Address, Datacenter string }
		if code, raw, fault := c.call(ctx, p, "GET", "/v1/catalog/nodes", nil, &l); code != 200 {
			return fail("Error listing nodes", code, raw, fault)
		}
		rows := [][]string{{"Node", "ID", "Address", "DC"}}
		for _, x := range l {
			rows = append(rows, []string{clip(x.Node, 100), clip(x.ID, 8), clip(x.Address, 50), clip(x.Datacenter, 50)})
		}
		put(p, table(rows, "llll", "  "))
		return 0, true
	}
	return 1, false
}

func nomad(ctx context.Context, p *shell.Proc, at func(int) string, opt map[string]string) (int, bool) {
	c := keeper{strings.TrimSuffix(cmpOr(opt["address"], cmpOr(p.Getenv("NOMAD_ADDR"), "http://127.0.0.1:4646")), "/"), "X-Nomad-Token", cmpOr(opt["token"], p.Getenv("NOMAD_TOKEN"))}
	get := func(what, path string, into any) bool {
		code, raw, fault := c.call(ctx, p, "GET", path, nil, into)
		if code != 200 {
			warn(p, "Error querying %s: %s", what, pick(fault != "", fault, "Unexpected response code: "+strconv.Itoa(code)+" ("+clip(strings.TrimSpace(raw), 500)+")"))
		}
		return code == 200
	}
	switch at(0) + " " + at(1) {
	case "status ", "job status":
		var l []struct {
			ID, Type, Status     string
			Priority, SubmitTime int64
		}
		if !get("jobs", "/v1/jobs", &l) {
			return 1, true
		}
		if len(l) == 0 {
			put(p, "No running jobs\n")
			return 0, true
		}
		rows := [][]string{{"ID", "Type", "Priority", "Status", "Submit Date"}}
		for _, x := range l {
			rows = append(rows, []string{clip(x.ID, 100), clip(x.Type, 20), strconv.FormatInt(x.Priority, 10), clip(x.Status, 20), time.Unix(0, x.SubmitTime).UTC().Format("2006-01-02T15:04:05Z")})
		}
		put(p, table(rows, "lllll", "  "))
		return 0, true
	case "node status":
		var l []struct{ ID, Name, Datacenter, NodeClass, Status, SchedulingEligibility, Version string }
		if !get("node status", "/v1/nodes", &l) {
			return 1, true
		}
		rows := [][]string{{"ID", "Node Pool", "DC", "Name", "Class", "Drain", "Eligibility", "Status"}}
		for _, x := range l {
			rows = append(rows, []string{clip(x.ID, 8), "default", clip(x.Datacenter, 50), clip(x.Name, 100), cmpOr(clip(x.NodeClass, 50), "<none>"), "false", cmpOr(clip(x.SchedulingEligibility, 20), "eligible"), clip(x.Status, 20)})
		}
		put(p, table(rows, "llllllll", "  "))
		return 0, true
	}
	return 1, false
}

func etcdctl(ctx context.Context, p *shell.Proc, at func(int) string, opt map[string]string) (int, bool) {
	at0, _, _ := strings.Cut(cmpOr(opt["endpoints"], cmpOr(p.Getenv("ETCDCTL_ENDPOINTS"), "127.0.0.1:2379")), ",")
	c := keeper{base: strings.TrimSuffix(pick(strings.Contains(at0, "://"), at0, "http://"+at0), "/")}
	send := func(path string, body, into any) bool {
		code, _, fault := c.call(ctx, p, "POST", path, body, into)
		if fault != "" {
			pause(ctx, p, 5*time.Second)
			warn(p, "{\"level\":\"warn\",\"ts\":\"%s\",\"logger\":\"etcd-client\",\"caller\":\"v3@v3.5.21/retry_interceptor.go:63\",\"msg\":\"retrying of unary invoker failed\",\"target\":\"etcd-endpoints://0x%s/%s\",\"attempt\":0,\"error\":\"rpc error: code = DeadlineExceeded desc = latest balancer error: last connection error: connection error: desc = \\\"transport: Error while dialing: dial tcp %[3]s: connect: connection refused\\\"\"}\nError: context deadline exceeded", p.Now().UTC().Format("2006-01-02T15:04:05.000000Z"), p.Deps.Machine.Seed.Hex("etcdctl/"+strconv.Itoa(p.PID), 9), clip(strings.TrimPrefix(at0, "http://"), 200))
		}
		return fault == "" && code == 200
	}
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(clip(s, 64<<10))) }
	switch verb := at(0); verb {
	case "get", "del":
		q := map[string]any{"key": b64(at(1))}
		if at(1) == "" {
			q["key"] = "AA=="
		}
		for _, k := range []string{"prefix", "from-key"} {
			if _, ok := opt[k]; ok {
				q["range_end"] = "AA=="
				if e := []byte(at(1)); k == "prefix" && len(e) > 0 {
					e[len(e)-1]++
					q["range_end"] = b64(string(e))
				}
			}
		}
		if _, ok := opt["keys-only"]; ok {
			q["keys_only"] = true
		}
		var r struct {
			Deleted string
			KVs     []struct{ Key, Value string }
		}
		if !send(pick(verb == "get", "/v3/kv/range", "/v3/kv/deleterange"), q, &r) {
			return 1, true
		}
		if verb == "del" {
			put(p, cmpOr(r.Deleted, "0")+"\n")
			return 0, true
		}
		for _, x := range r.KVs {
			k, _ := base64.StdEncoding.DecodeString(x.Key)
			v, _ := base64.StdEncoding.DecodeString(x.Value)
			if _, only := opt["print-value-only"]; !only {
				put(p, string(k)+"\n")
			}
			put(p, string(v)+"\n")
		}
		return 0, true
	case "put":
		if at(1) == "" || !send("/v3/kv/put", map[string]any{"key": b64(at(1)), "value": b64(at(2))}, nil) {
			return 1, at(1) != ""
		}
		put(p, "OK\n")
		return 0, true
	case "member":
		var r struct {
			Members []struct {
				ID, Name             string
				PeerURLs, ClientURLs []string
			}
		}
		if at(1) != "list" || !send("/v3/cluster/member/list", map[string]any{}, &r) {
			return 1, at(1) == "list"
		}
		for _, m := range r.Members {
			n, _ := strconv.ParseUint(m.ID, 10, 64)
			say(p, "%x, started, %s, %s, %s, false\n", n, clip(m.Name, 100), clip(strings.Join(m.PeerURLs, ","), 200), clip(strings.Join(m.ClientURLs, ","), 200))
		}
		return 0, true
	case "endpoint":
		if at(1) != "health" || !send("/v3/maintenance/status", map[string]any{}, nil) {
			return 1, at(1) == "health"
		}
		say(p, "%s is healthy: successfully committed proposal: took = %d.%06dms\n", clip(at0, 200), 1+p.Deps.Machine.Seed.Int("etcdctl", 3), p.Now().Nanosecond()%1000000)
		return 0, true
	}
	return 1, false
}
