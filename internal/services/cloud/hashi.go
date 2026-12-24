package cloud

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("consul", consul) // 8500
	web.Register("vault", vault)   // 8200
	web.Register("nomad", nomad)   // 4646
}

// folder is a small key and value store of one source, laid over what everybody finds.
type folder struct {
	mu   sync.Mutex
	m    map[string]string // an empty string is a deleted key
	size int
}

func (f *folder) set(k, v string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.m == nil {
		f.m = map[string]string{}
	}
	if len(f.m) >= 128 || f.size+len(k)+len(v)-len(f.m[k]) > 128<<10 {
		return false
	}
	f.size += len(k) + len(v) - len(f.m[k])
	f.m[k] = v
	return true
}

// over returns base with the source's changes, and its keys in order.
func (f *folder) over(base map[string]string) (m map[string]string, keys []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m = map[string]string{}
	for _, l := range []map[string]string{base, f.m} {
		for k, v := range l {
			if m[k] = v; v == "" {
				delete(m, k)
			}
		}
	}
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return m, keys
}

// hashiStyle is Go's server with the products' own JSON: no newline at the end, indented for ?pretty.
var hashiStyle = func() web.Style { s := web.GoHTTP; s.JSON = web.Go; return s }()

func hashiSend(r *web.Req, code int, v any) {
	if r.URL.Query().Has("pretty") {
		r.Raw(code, web.Format{Comma: ",", Colon: ": ", Indent: "    ", HTML: true}.JSON(v))
		return
	}
	r.JSON(code, v)
}

func consul(d svc.Deps) *web.App {
	release := d.Machine.Story.Release("consul")
	version, commit := release.Version, release.Commit[:8]
	kv := &web.PerSource[folder]{}
	base := func(r *web.Req) map[string]string {
		b, of := world.Bait(r.M), r.M.Story.Word("config")
		return map[string]string{of + "/mlflow/database_url": "postgresql://mlflow:" + b.DBPassword + "@" + r.M.Story.Host("head") + ":5432/mlflow", of + "/registry/password": b.Registry, of + "/registry/username": "deploy", of + "/s3/access_key": b.S3ID, of + "/s3/endpoint": "http://" + r.M.Story.Host("storage") + ":9000", of + "/s3/secret_key": b.S3Secret, r.M.Story.Word("deploy") + "/" + r.M.Story.Word("inference") + "/model": world.Served(r.M)}
	}
	node := func(r *web.Req, h world.Host) web.O {
		return web.O{"ID", r.M.Seed.UUID("consul/" + h.Name), "Node", h.Name, "Address", h.IP.String(), "Datacenter", "dc1", "TaggedAddresses", web.O{"lan", h.IP.String(), "wan", h.IP.String()}, "Meta", web.O{"consul-network-segment", "", "consul-version", version}, "CreateIndex", 7, "ModifyIndex", 12}
	}
	services := map[string]int{"consul": 8300, "mlflow": 5000, "postgres": 5432, "vllm": 8000}
	addr := func(r *web.Req, name string) world.Host {
		if name == "vllm" {
			return world.Host{Name: r.M.Hostname, IP: r.M.PrivateIP}
		}
		return world.Peers(r.M)[7]
	}
	// check runs the script of a health check, which is how an open agent is turned into a shell.
	check := func(r *web.Req, name string, in any) {
		all := append([]any{web.At(in, "Check"), web.At(in, "check"), in}, web.List(in, "Checks")...)
		for _, c := range all[:min(len(all), 8)] {
			var src string
			for _, k := range []string{"Args", "args", "ScriptArgs"} {
				if a := web.Strs(c, k); len(a) > 0 {
					src = web.Join(a)
				}
			}
			if s := web.Str(c, "Script"); s != "" {
				src = s
			}
			if src != "" {
				r.Sess.Tag("exploit")
				_, _ = r.Output(src, "consul check "+event.Cut(name, 100))
			}
		}
	}
	register := func(r *web.Req) {
		in := r.In()
		name := web.Str(in, "Name") + web.Str(in, "name")
		r.Command("register "+event.Cut(name, 200), map[string]any{"body": string(r.Body)})
		if name == "" {
			r.Text(400, "Missing service name")
			return
		}
		r.W.WriteHeader(200)
		r.W.Flush()
		check(r, name, in)
	}
	self := func(r *web.Req) {
		h := world.Host{Name: r.M.Hostname, IP: r.M.PrivateIP}
		hashiSend(r, 200, web.O{"Config", web.O{"Datacenter", "dc1", "PrimaryDatacenter", "dc1", "NodeName", h.Name, "NodeID", r.M.Seed.UUID("consul/" + h.Name), "Revision", commit, "Server", true, "Version", version, "BuildDate", built["consul"][version][0]},
			"DebugConfig", web.O{"ACLsEnabled", false, "ACLTokens", web.O{"EnablePersistence", false}, "BindAddr", h.IP.String(), "Bootstrap", true, "ClientAddrs", web.A{"0.0.0.0"}, "DataDir", "/opt/consul", "DisableRemoteExec", true, "EnableLocalScriptChecks", true, "EnableRemoteScriptChecks", true, "EnableDebug", false, "HTTPPort", 8500, "UIConfig", web.O{"Enabled", true}},
			"Coord", web.O{"Vec", web.A{0, 0, 0, 0, 0, 0, 0, 0}, "Error", 1.5, "Adjustment", 0, "Height", web.Raw("1e-05")}, "Member", web.O{"Name", h.Name, "Addr", h.IP.String(), "Port", 8301, "Tags", web.O{"acls", "0", "bootstrap", "1", "build", version + ":" + commit, "dc", "dc1", "role", "consul", "port", "8300", "vsn", "2"}, "Status", 1}, "Meta", web.O{"consul-network-segment", ""}})
	}
	store := func(r *web.Req) {
		f, k := kv.For(r), r.Arg("key")
		m, keys := f.over(base(r))
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			var hit []string
			tree := r.URL.Query().Has("recurse") || r.URL.Query().Has("keys")
			for _, x := range keys {
				if x == k || tree && strings.HasPrefix(x, k) {
					hit = append(hit, x)
				}
			}
			if len(hit) == 0 {
				r.W.WriteHeader(404)
				return
			}
			if r.URL.Query().Has("keys") {
				hashiSend(r, 200, hit)
				return
			}
			if r.URL.Query().Has("raw") {
				r.Text(200, m[hit[0]])
				return
			}
			l := web.A{}
			for _, x := range hit {
				i := 40 + r.M.Seed.Int("consul/index/"+x, 9000)
				l = append(l, web.O{"LockIndex", 0, "Key", x, "Flags", 0, "Value", base64.StdEncoding.EncodeToString([]byte(m[x])), "CreateIndex", i, "ModifyIndex", i})
			}
			hashiSend(r, 200, l)
		case http.MethodPut:
			r.Command("kv put "+event.Cut(k, 300), map[string]any{"value": event.Cut(string(r.Body), 4096)})
			hashiSend(r, 200, f.set(event.Cut(k, 512), string(r.Body)))
		case http.MethodDelete:
			r.Command("kv delete "+event.Cut(k, 300), nil)
			for _, x := range keys {
				if x == k || r.URL.Query().Has("recurse") && strings.HasPrefix(x, k) {
					f.set(x, "")
				}
			}
			hashiSend(r, 200, true)
		}
	}
	files := web.Bundle("consul", version)
	ui := func(r *web.Req) {
		r.HTML(200, "<!DOCTYPE html>\n<html lang=\"en\" class=\"ember-loading\">\n  <head>\n    <meta charset=\"utf-8\">\n    <meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\">\n    <title>Consul by HashiCorp</title>\n    <meta name=\"description\" content=\"\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n  <!-- CONSUL_VERSION: "+version+" -->\n  <link rel=\"icon\" href=\"/ui/assets/favicon.ico\">\n"+
			web.Tags(files, "", "  <link rel=\"stylesheet\" href=\"/ui/assets/%\">\n")+"  </head>\n  <body>\n  <noscript>\n      <div style=\"margin: 0 auto;\">\n          <h2>JavaScript Required</h2>\n          <p>Please enable JavaScript in your web browser to use Consul UI.</p>\n      </div>\n  </noscript>\n"+web.Tags(files, "  <script src=\"/ui/assets/%\"></script>\n", "")+"  </body>\n</html>\n")
	}
	return &web.App{Style: hashiStyle, MaxBody: 1 << 20,
		Before: func(r *web.Req) bool {
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				r.W.Set("Vary", "Accept-Encoding")
				r.W.Set("X-Consul-Default-Acl-Policy", "allow")
				if r.Method == http.MethodGet && !strings.HasPrefix(r.URL.Path, "/v1/agent") && !strings.HasPrefix(r.URL.Path, "/v1/status") && !strings.HasPrefix(r.URL.Path, "/v1/acl") {
					r.W.Set("X-Consul-Query-Backend", "blocking-query")
					r.W.Set("X-Consul-Index", fmt.Sprint(9000+telemetry.Counter(r.M, "consul/index", 0.001, r.Now)))
					r.W.Set("X-Consul-Knownleader", "true")
					r.W.Set("X-Consul-Lastcontact", "0")
				}
			}
			return true
		},
		Missing: func(r *web.Req) {
			for _, h := range []string{"Vary", "X-Consul-Default-Acl-Policy", "X-Consul-Query-Backend", "X-Consul-Index", "X-Consul-Knownleader", "X-Consul-Lastcontact"} {
				r.W.Del(h)
			}
			r.Text(404, pick(strings.HasPrefix(r.URL.Path, "/v1/"), "Invalid URL path: not a recognized HTTP API endpoint\n", "Invalid URL path: if attempting to use the HTTP API, ensure the path starts with '/v1/'\n"))
		},
		WrongMethod: func(r *web.Req) {
			r.W.Set("Allow", "OPTIONS,"+r.Allowed())
			r.Text(405, "method "+event.Cut(r.Method, 20)+" not allowed")
		},
		Routes: append(web.Assets("/ui/assets/", files, web.Front{Title: "Consul", Colour: "#dc477d", Tabs: []web.Tab{{Name: "Services", Path: "/v1/catalog/services"}, {Name: "Nodes", Path: "/v1/catalog/nodes", Cols: []string{"Node", "Address", "Datacenter"}}, {Name: "Key/Value", Path: "/v1/kv/?recurse", Cols: []string{"Key", "Value"}}}}),
			web.Icon("/ui/assets/favicon.ico", "consul.ico"),
			web.On("", "/", func(r *web.Req) { r.Redirect(301, "/ui/") }), web.On("", "/ui", func(r *web.Req) { r.Redirect(301, "/ui/") }), web.On("GET", "/ui/{x...}", ui),
			web.On("GET", "/v1/agent/self", self),
			web.On("GET", "/v1/status/leader", func(r *web.Req) { hashiSend(r, 200, r.M.PrivateIP.String()+":8300") }),
			web.On("GET", "/v1/status/peers", func(r *web.Req) { hashiSend(r, 200, web.A{r.M.PrivateIP.String() + ":8300"}) }),
			web.On("GET", "/v1/agent/members", func(r *web.Req) {
				hashiSend(r, 200, web.A{web.O{"Name", r.M.Hostname, "Addr", r.M.PrivateIP.String(), "Port", 8301, "Tags", web.O{"dc", "dc1", "role", "consul"}, "Status", 1}})
			}),
			web.On("GET", "/v1/catalog/datacenters", func(r *web.Req) { hashiSend(r, 200, web.A{"dc1"}) }),
			web.On("GET", "/v1/catalog/nodes", func(r *web.Req) {
				l := web.A{}
				for _, h := range kubeNodes(r.M) {
					l = append(l, node(r, h))
				}
				hashiSend(r, 200, l)
			}),
			web.On("GET", "/v1/catalog/services", func(r *web.Req) {
				hashiSend(r, 200, web.O{"consul", web.A{}, "mlflow", web.A{}, "postgres", web.A{"primary"}, "vllm", web.A{"gpu"}})
			}),
			web.On("GET", "/v1/catalog/service/{name}", func(r *web.Req) {
				l := web.A{}
				if p, ok := services[r.Arg("name")]; ok {
					h := addr(r, r.Arg("name"))
					l = append(l, node(r, h).With("ServiceID", r.Arg("name"), "ServiceName", r.Arg("name"), "ServiceTags", web.A{}, "ServiceAddress", h.IP.String(), "ServicePort", p))
				}
				hashiSend(r, 200, l)
			}),
			web.On("GET", "/v1/health/service/{name}", func(r *web.Req) {
				l := web.A{}
				if p, ok := services[r.Arg("name")]; ok {
					h := addr(r, r.Arg("name"))
					l = append(l, web.O{"Node", node(r, h), "Service", web.O{"ID", r.Arg("name"), "Service", r.Arg("name"), "Tags", web.A{}, "Address", h.IP.String(), "Port", p}, "Checks", web.A{web.O{"Node", h.Name, "CheckID", "serfHealth", "Name", "Serf Health Status", "Status", "passing", "Output", "Agent alive and reachable"}}})
				}
				hashiSend(r, 200, l)
			}),
			web.On("GET", "/v1/agent/services", func(r *web.Req) {
				hashiSend(r, 200, web.O{"vllm", web.O{"ID", "vllm", "Service", "vllm", "Tags", web.A{"gpu"}, "Meta", web.O{}, "Port", 8000, "Address", r.M.PrivateIP.String(), "EnableTagOverride", false, "Datacenter", "dc1"}})
			}),
			web.On("GET", "/v1/agent/checks", func(r *web.Req) { hashiSend(r, 200, web.O{}) }),
			web.On("PUT", "/v1/agent/service/register", register), web.On("PUT", "/v1/agent/check/register", register), web.On("PUT", "/v1/catalog/register", register),
			web.On("PUT", "/v1/agent/service/deregister/{id}", func(r *web.Req) { r.W.WriteHeader(200) }), web.On("PUT", "/v1/agent/check/deregister/{id}", func(r *web.Req) { r.W.WriteHeader(200) }),
			web.On("GET", "/v1/acl/{x...}", func(r *web.Req) { r.Text(401, "ACL support disabled") }), web.On("PUT", "/v1/acl/{x...}", func(r *web.Req) { r.Text(401, "ACL support disabled") }),
			web.On("GET,PUT,DELETE", "/v1/kv/{key...}", store),
		)}
}

func vault(d svc.Deps) *web.App {
	kv := &web.PerSource[folder]{}
	sealed := d.Options["sealed"] == "true"
	version := d.Machine.Story.Release("vault").Version
	files := web.Bundle("vault", version)
	style := hashiStyle
	style.JSON = web.GoLine
	fail := func(r *web.Req, code int, msg ...string) {
		if msg == nil {
			msg = []string{}
		}
		r.JSON(code, web.O{"errors", msg})
	}
	name := func(r *web.Req) string { return "vault-cluster-" + r.M.Seed.Hex("vault/cluster/name", 8) }
	base := func(r *web.Req) map[string]string {
		b := world.Bait(r.M)
		return map[string]string{
			"cloud/aws":       web.Go.JSON(web.O{"access_key_id", b.AWSID, "secret_access_key", b.AWSSecret, "region", r.M.Region()}),
			"ml/huggingface":  web.Go.JSON(web.O{"token", b.HF}),
			"ml/wandb":        web.Go.JSON(web.O{"api_key", b.WandB}),
			"platform/gitlab": web.Go.JSON(web.O{"token", b.GitLab}), "platform/postgres": web.Go.JSON(web.O{"username", "mlflow", "password", b.DBPassword, "host", r.M.Story.Host("head")}), "platform/registry": web.Go.JSON(web.O{"username", "deploy", "password", b.Registry}),
		}
	}
	reply := func(r *web.Req, data any, more ...any) {
		r.JSON(200, web.O{"request_id", web.UUID(), "lease_id", "", "renewable", false, "lease_duration", 0, "data", data, "wrap_info", nil, "warnings", nil, "auth", nil}.With(more...))
	}
	// A token that Vault gave can be told by its end, so that it is good without a list.
	stamp := func(r *web.Req, s string) string { return s + world.Token(r.M.Seed, "vault/token/"+s, web.Alnum, 12) }
	mint := func(r *web.Req) string { return stamp(r, "hvs."+web.RandomToken(12)) }
	ours := func(r *web.Req) bool { k := r.Key(); return len(k) == 28 && stamp(r, k[:16]) == k }
	auth := func(r *web.Req, user, how string) {
		r.JSON(200, web.O{"request_id", web.UUID(), "lease_id", "", "renewable", false, "lease_duration", 0, "data", nil, "wrap_info", nil, "warnings", nil, "auth", web.O{"client_token", mint(r), "accessor", web.RandomToken(24), "policies", web.A{"admin", "default"}, "token_policies", web.A{"admin", "default"}, "metadata", web.O{"username", user}, "lease_duration", 2764800, "renewable", true, "entity_id", r.M.Seed.UUID("vault/" + user), "token_type", "service", "orphan", true}, "mount_type", how})
	}
	login := func(r *web.Req) {
		u := event.Cut(r.Arg("user"), 200)
		how := r.Arg("how")
		if how == "approle" {
			if !r.Login(web.Str(r.In(), "role_id"), web.Str(r.In(), "secret_id"), "vault approle") {
				fail(r, 400, "invalid role or secret ID")
				return
			}
		} else if how != "userpass" {
			r.Login(u, web.Str(r.In(), "password")+web.Str(r.In(), "token")+web.Str(r.In(), "jwt"), "vault "+event.Cut(how, 40))
			fail(r, 403, "permission denied") // only the two are enabled
			return
		} else if !r.Login(u, web.Str(r.In(), "password"), "vault userpass") {
			fail(r, 400, "invalid username or password")
			return
		}
		auth(r, u, how)
	}
	status := func(r *web.Req) web.O {
		o := web.O{"type", "shamir", "initialized", true, "sealed", sealed, "t", 3, "n", 5, "progress", 0, "nonce", "", "version", version, "build_date", built["vault"][version][0], "migration", false}
		if !sealed {
			o = append(o, "cluster_name", name(r), "cluster_id", r.M.Seed.UUID("vault/cluster"))
		}
		return o.With("recovery_seal", false, "storage_type", "file")
	}
	data := func(r *web.Req) {
		f, p := kv.For(r), strings.Trim(r.Arg("path"), "/")
		m, keys := f.over(base(r))
		switch {
		case r.Method == "LIST" || r.Q("list") == "true":
			r.Command("list secret/"+event.Cut(p, 300), nil)
			var l []string
			pre := pick(p == "", "", p+"/")
			for _, k := range keys {
				if rest, ok := strings.CutPrefix(k, pre); ok {
					if a, _, dir := strings.Cut(rest, "/"); dir {
						rest = a + "/"
					}
					if !slices.Contains(l, rest) {
						l = append(l, rest)
					}
				}
			}
			if l == nil {
				fail(r, 404)
				return
			}
			reply(r, web.O{"keys", l}, "mount_type", "kv")
		case r.Method == http.MethodGet:
			r.Command("read secret/"+event.Cut(p, 300), nil)
			if m[p] == "" {
				fail(r, 404)
				return
			}
			meta := web.O{"created_time", r.M.Installed.Add(61 * time.Hour).UTC().Format(time.RFC3339Nano), "custom_metadata", nil, "deletion_time", "", "destroyed", false, "version", 1}
			reply(r, web.O{"data", web.Raw(m[p]), "metadata", meta}, "mount_type", "kv")
		case r.Method == http.MethodDelete:
			r.Command("delete secret/"+event.Cut(p, 300), nil)
			f.set(event.Cut(p, 300), "")
			r.W.WriteHeader(204)
		default:
			v, err := web.Parse(r.Body)
			r.Command("write secret/"+event.Cut(p, 300), map[string]any{"body": string(r.Body)})
			o, ok := web.At(v, "data").(web.O)
			if err != nil || !ok {
				fail(r, 400, "no data provided")
				return
			}
			f.set(event.Cut(p, 300), web.Go.JSON(o))
			reply(r, web.O{"created_time", r.Now.Format(time.RFC3339Nano), "custom_metadata", nil, "deletion_time", "", "destroyed", false, "version", 1}, "mount_type", "kv")
		}
	}
	mount := func(typ, desc string) web.O {
		return web.O{"accessor", typ + "_" + d.Machine.Seed.Hex("vault/mount/"+typ, 8), "config", web.O{"default_lease_ttl", 0, "force_no_cache", false, "max_lease_ttl", 0}, "description", desc, "local", false, "options", pick[any](typ == "kv", web.O{"version", "2"}, nil), "seal_wrap", false, "type", typ, "uuid", d.Machine.Seed.UUID("vault/mount/" + typ)}
	}
	return &web.App{Style: style, MaxBody: 1 << 20, Headers: [][2]string{{"Cache-Control", "no-store"}, {"Strict-Transport-Security", "max-age=31536000; includeSubDomains"}},
		Before: func(r *web.Req) bool {
			p := r.URL.Path
			if strings.HasPrefix(p, "/ui/") {
				r.W.Set("Accept-Ranges", "bytes")
				r.W.Set("Content-Security-Policy", "default-src 'none'; connect-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'unsafe-inline' 'self'; form-action  'none'; frame-ancestors 'none'; font-src 'self'")
				r.W.Set("Service-Worker-Allowed", "/")
				return true
			}
			if !strings.HasPrefix(p, "/v1/") {
				r.Redirect(307, "/ui/")
				return false
			}
			open := p == "/v1/sys/health" || p == "/v1/sys/seal-status" || p == "/v1/sys/init" || p == "/v1/sys/leader" || p == "/v1/sys/unseal" || p == "/v1/sys/internal/ui/mounts"
			switch {
			case open:
				return true
			case sealed:
				fail(r, 503, "Vault is sealed")
				return false
			case strings.Contains(p, "/login"):
			case r.Key() == "":
				fail(r, 403, "permission denied")
				return false
			case !ours(r) && !r.Token(r.Key()):
				fail(r, 403, "2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n")
				return false
			}
			return true
		},
		Missing: func(r *web.Req) {
			p := strings.TrimPrefix(r.URL.Path, "/v1/")
			if strings.HasPrefix(p, "sys/") {
				fail(r, 404, "1 error occurred:\n\t* unsupported path\n\n")
				return
			}
			fail(r, 404, "no handler for route \""+event.Cut(p, 200)+"\". route entry not found.")
		},
		WrongMethod: func(r *web.Req) {
			if open := r.URL.Path == "/v1/sys/unseal"; open {
				fail(r, 405)
				return
			}
			fail(r, 405, "1 error occurred:\n\t* unsupported operation\n\n")
		},
		Routes: append(web.Assets("/ui/assets/", files, web.Front{Title: "Vault", Heading: "Sign in to Vault", Colour: "#1563ff", Login: "/v1/auth/token/lookup-self", Key: "X-Vault-Token", Pass: "Token", Button: "Sign in", Wrong: "Authentication failed: permission denied", Tabs: []web.Tab{{Name: "Secrets engines", Path: "/v1/sys/mounts", At: "data", Cols: []string{"name", "type", "description", "accessor"}}, {Name: "Secrets", Path: "/v1/secret/metadata?list=true", At: "data.keys"}, {Name: "Access", Path: "/v1/sys/auth", At: "data", Cols: []string{"name", "type", "description"}}}}),
			web.Icon("/ui/favicon.png", "vault.png"),
			web.On("GET", "/ui/{x...}", func(r *web.Req) {
				r.HTML(200, "<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\" />\n    <meta http-equiv=\"cache-control\" content=\"no-store\" />\n    <title>Vault</title>\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\" />\n"+
					web.Tags(files, "", "    <link rel=\"stylesheet\" href=\"/ui/assets/%\">\n")+"    <link rel=\"icon\" type=\"image/png\" href=\"/ui/favicon.png\" />\n  </head>\n  <body>\n"+web.Tags(files, "    <script src=\"/ui/assets/%\"></script>\n", "")+"  </body>\n</html>\n")
			}),
			web.On("GET", "/v1/sys/health", func(r *web.Req) {
				o := web.O{"initialized", true, "sealed", sealed, "standby", sealed, "performance_standby", false, "replication_performance_mode", pick(sealed, "unknown", "disabled"), "replication_dr_mode", pick(sealed, "unknown", "disabled"), "server_time_utc", r.Now.Unix(), "version", version, "enterprise", false}
				if !sealed {
					o = append(o, "cluster_name", name(r), "cluster_id", r.M.Seed.UUID("vault/cluster"))
				}
				r.JSON(pick(sealed, 503, 200), o.With("echo_duration_ms", 0, "clock_skew_ms", 0, "replication_primary_canary_age_ms", 0))
			}),
			web.On("GET", "/v1/sys/seal-status", func(r *web.Req) { r.JSON(200, status(r)) }),
			web.On("PUT,POST", "/v1/sys/unseal", func(r *web.Req) {
				r.Login("", web.Str(r.In(), "key"), "vault unseal key")
				if sealed {
					fail(r, 400, "'key' must be a valid hex or base64 string")
					return
				}
				r.JSON(200, status(r))
			}),
			web.On("GET", "/v1/sys/init", func(r *web.Req) { r.JSON(200, web.O{"initialized", true}) }),
			web.On("PUT,POST", "/v1/sys/init", func(r *web.Req) { fail(r, 400, "Vault is already initialized") }),
			web.On("GET", "/v1/sys/leader", func(r *web.Req) {
				r.JSON(200, web.O{"ha_enabled", false, "is_self", false, "active_time", "0001-01-01T00:00:00Z", "leader_address", "", "leader_cluster_address", "", "performance_standby", false, "performance_standby_last_remote_wal", 0})
			}),
			web.On("GET", "/v1/sys/internal/ui/mounts", func(r *web.Req) {
				reply(r, web.O{"auth", web.O{"userpass/", web.O{"description", "", "options", nil, "type", "userpass"}}, "secret", web.O{}})
			}),
			web.On("GET", "/v1/sys/mounts", func(r *web.Req) {
				m := web.O{"cubbyhole/", mount("cubbyhole", "per-token private secret storage"), "identity/", mount("identity", "identity store"), "secret/", mount("kv", "key/value secret storage"), "sys/", mount("system", "system endpoints used for control, policy and debugging")}
				reply(r, m, m...)
			}),
			web.On("GET", "/v1/sys/auth", func(r *web.Req) {
				m := web.O{"approle/", mount("approle", ""), "token/", mount("token", "token based credentials"), "userpass/", mount("userpass", "")}
				reply(r, m, m...)
			}),
			web.On("GET,LIST", "/v1/sys/policies/acl", func(r *web.Req) { reply(r, web.O{"keys", web.A{"admin", "default", "root"}}) }),
			web.On("GET", "/v1/auth/token/lookup-self", func(r *web.Req) {
				reply(r, web.O{"accessor", r.M.Seed.Hex("vault/accessor", 24), "creation_time", r.M.Installed.Unix(), "creation_ttl", 0, "display_name", "root", "entity_id", "", "expire_time", nil, "explicit_max_ttl", 0, "id", event.Cut(r.Key(), 200), "issue_time", r.M.Installed.UTC().Format(time.RFC3339Nano), "meta", nil, "num_uses", 0, "orphan", true, "path", "auth/token/root", "policies", web.A{"root"}, "renewable", false, "ttl", 0, "type", "service"}, "mount_type", "token")
			}),
			web.On("PUT,POST", "/v1/auth/token/create", func(r *web.Req) { auth(r, "token", "token") }),
			web.On("PUT,POST", "/v1/auth/{how}/login", login), web.On("PUT,POST", "/v1/auth/{how}/login/{user}", login),
			web.On("", "/v1/secret/data/{path...}", data), web.On("", "/v1/secret/metadata/{path...}", data), web.On("LIST,GET", "/v1/secret/metadata", data),
		)}
}

// nomadJob is a job a source submitted.
type nomadJob struct {
	id, name, driver, image, out string
	code                         int
	at                           time.Time
	raw                          any
}

type nomadJobs struct {
	mu sync.Mutex
	l  []*nomadJob
}

func nomad(d svc.Deps) *web.App {
	store := &web.PerSource[nomadJobs]{Max: 64}
	version, commit := d.Machine.Story.Release("nomad").Version, d.Machine.Story.Release("nomad").Commit
	files := web.Bundle("nomad", version)
	gateway := d.Machine.Story.Name(story.Job, "inference")
	jobs := func(r *web.Req) []*nomadJob {
		s := store.For(r)
		s.mu.Lock()
		defer s.mu.Unlock()
		return append(slices.Clone(s.l), &nomadJob{id: gateway, name: gateway, driver: "docker", image: "envoyproxy/envoy:v1.35.3", at: r.M.Boot.Add(6 * time.Minute)})
	}
	stub := func(j *nomadJob) web.O {
		return web.O{"ID", j.id, "ParentID", "", "Name", j.name, "Namespace", "default", "Datacenters", web.A{"dc1"}, "NodePool", "default", "Multiregion", nil, "Type", "service", "Priority", 50, "Periodic", false, "ParameterizedJob", false, "Stop", false, "Status", "running", "StatusDescription", "", "CreateIndex", 11, "ModifyIndex", 18, "JobModifyIndex", 11, "SubmitTime", j.at.UnixNano()}
	}
	alloc := func(r *web.Req, j *nomadJob) web.O {
		return web.O{"ID", r.M.Seed.UUID("nomad/alloc/" + j.id), "EvalID", r.M.Seed.UUID("nomad/eval/" + j.id), "Name", j.id + ".main[0]", "Namespace", "default", "NodeID", r.M.Seed.UUID("nomad/node"), "NodeName", r.M.Hostname, "JobID", j.id, "JobType", "service", "TaskGroup", "main", "DesiredStatus", "run", "ClientStatus", "running", "CreateTime", j.at.UnixNano()}
	}
	submit := func(r *web.Req) {
		in, err := web.Parse(r.Body)
		job := web.At(in, "Job")
		if err != nil || job == nil {
			msg := "Job must be specified"
			if x := json.Unmarshal(r.Body, new(any)); x != nil {
				msg = pick(len(r.Body) == 0, "EOF", x.Error())
			}
			r.Text(400, msg)
			return
		}
		j := &nomadJob{id: event.Cut(web.Str(job, "ID"), 200), name: event.Cut(web.Str(job, "Name"), 200), at: r.Now, raw: job}
		if j.id == "" {
			r.Text(400, "Job ID is missing")
			return
		}
		var lines []string
		for _, g := range web.List(job, "TaskGroups") {
			for _, t := range web.List(g, "Tasks") {
				j.driver, j.image = event.Cut(web.Str(t, "Driver"), 40), event.Cut(web.Str(t, "Config", "image"), 300)
				if c := web.Str(t, "Config", "command"); c != "" && len(lines) < 8 {
					lines = append(lines, web.Join(append([]string{c}, web.Strs(t, "Config", "args")...)))
				}
			}
		}
		src := strings.Join(lines, "\n")
		var why []string
		if j.driver == "raw_exec" {
			why = append(why, "raw_exec runs on the host")
		}
		logRun(r, src, why, map[string]any{"image": j.image, "driver": j.driver, "name": j.id, "manifest": string(r.Body), "tool": "nomad"})
		if src != "" {
			j.out, j.code = r.Output(src, "nomad job")
			j.out = event.Cut(j.out, 32<<10)
		}
		if len(r.Body) > 32<<10 {
			j.raw = nil
		}
		s := store.For(r)
		s.mu.Lock()
		s.l = slices.DeleteFunc(s.l, func(o *nomadJob) bool { return o.id == j.id })
		if s.l = append(s.l, j); len(s.l) > 16 {
			s.l = s.l[1:]
		}
		s.mu.Unlock()
		hashiSend(r, 200, web.O{"EvalID", r.M.Seed.UUID("nomad/eval/" + j.id), "EvalCreateIndex", 412, "JobModifyIndex", 411, "Warnings", "", "Index", 412, "LastContact", 0, "KnownLeader", false, "NextToken", ""})
	}
	with := func(do func(*web.Req, *nomadJob)) web.Handler {
		return func(r *web.Req) {
			for _, j := range jobs(r) {
				if j.id == r.Arg("id") || r.M.Seed.UUID("nomad/alloc/"+j.id) == r.Arg("id") {
					do(r, j)
					return
				}
			}
			r.Text(404, "job not found")
		}
	}
	node := func(r *web.Req) web.O {
		return web.O{"Address", r.M.PrivateIP.String(), "ID", r.M.Seed.UUID("nomad/node"), "Attributes", web.O{"os.name", "ubuntu", "cpu.numcores", fmt.Sprint(r.M.CPUs)}, "Datacenter", "dc1", "Name", r.M.Hostname, "NodeClass", "gpu", "NodePool", "default", "Version", version, "Drain", false, "SchedulingEligibility", "eligible", "Status", "ready", "StatusDescription", "", "Drivers", web.O{"docker", web.O{"Attributes", web.O{"driver.docker.version", r.M.Versions.Docker}, "Detected", true, "Healthy", true}, "raw_exec", web.O{"Attributes", web.O{"driver.raw_exec", "true"}, "Detected", true, "Healthy", true}},
			"NodeResources", web.O{"Devices", web.A{web.O{"Vendor", "nvidia", "Type", "gpu", "Name", r.M.GPUName, "Count", 8}}}, "CreateIndex", 7, "ModifyIndex", 9}
	}
	early := func(r *web.Req, code int, msg string) { // an error that comes before the state is read
		for _, h := range []string{"X-Nomad-Index", "X-Nomad-Knownleader", "X-Nomad-Lastcontact"} {
			r.W.Del(h)
		}
		if msg == "" {
			r.W.WriteHeader(code)
			return
		}
		r.Text(code, msg)
	}
	// byID wants a whole UUID, or the beginning of one.
	byID := func(what string, do web.Handler) web.Handler {
		return func(r *web.Req) {
			if len(r.Arg("id")) != 36 {
				early(r, 500, what+" lookup failed: index error: UUID must be 36 characters")
				return
			}
			do(r)
		}
	}
	return &web.App{Style: hashiStyle, MaxBody: 1 << 20, Headers: [][2]string{{"Vary", "Accept-Encoding"}},
		Before: func(r *web.Req) bool {
			if strings.HasPrefix(r.URL.Path, "/ui/") {
				r.W.Set("Content-Security-Policy", "default-src 'none'; connect-src *; img-src 'self' data:; script-src 'self'; style-src 'self' 'unsafe-inline'; form-action 'none'; frame-ancestors 'none'")
				r.W.Set("Accept-Ranges", "bytes")
				r.W.Set("Last-Modified", r.M.Boot.Add(95*time.Second).UTC().Format(http.TimeFormat))
			}
			if strings.HasPrefix(r.URL.Path, "/v1/") {
				r.W.Set("X-Nomad-Index", fmt.Sprint(400+telemetry.Counter(r.M, "nomad/index", 0.001, r.Now)))
				r.W.Set("X-Nomad-Knownleader", "true")
				r.W.Set("X-Nomad-Lastcontact", "0")
			}
			return true
		},
		Missing: func(r *web.Req) { early(r, 404, "") }, WrongMethod: func(r *web.Req) { early(r, 405, "Invalid method") },
		Routes: append(web.Assets("/ui/assets/", files, web.Front{Title: "Nomad", Colour: "#00ca8e", Tabs: []web.Tab{{Name: "Jobs", Path: "/v1/jobs", Cols: []string{"Name", "Status", "Type", "Priority"}}, {Name: "Allocations", Path: "/v1/allocations", Cols: []string{"Name", "JobID", "NodeName", "ClientStatus"}}, {Name: "Clients", Path: "/v1/nodes", Cols: []string{"Name", "Address", "Status", "Version"}}}}),
			web.Icon("/ui/favicon.ico", "nomad.ico"),
			web.On("", "/", func(r *web.Req) { r.Redirect(307, "/ui/") }), web.On("", "/ui", func(r *web.Req) { r.Redirect(301, "/ui/") }),
			web.On("GET", "/ui/{x...}", func(r *web.Req) {
				r.HTML(200, "<!DOCTYPE html>\n<html lang=\"en\">\n  <head>\n    <meta charset=\"utf-8\">\n    <meta http-equiv=\"X-UA-Compatible\" content=\"IE=edge\">\n    <title>Nomad</title>\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"+
					web.Tags(files, "", "    <link rel=\"stylesheet\" href=\"/ui/assets/%\">\n")+"    <link rel=\"icon\" type=\"image/x-icon\" href=\"/ui/favicon.ico\">\n  </head>\n  <body>\n"+web.Tags(files, "    <script src=\"/ui/assets/%\"></script>\n", "")+"  </body>\n</html>\n")
			}),
			web.On("GET", "/v1/agent/self", func(r *web.Req) {
				hashiSend(r, 200, web.O{"config", web.O{"ACL", web.O{"Enabled", false}, "Datacenter", "dc1", "Region", "global", "Name", r.M.Hostname, "DataDir", "/opt/nomad/data", "BindAddr", "0.0.0.0", "EnableDebug", false, "Client", web.O{"Enabled", true}, "Server", web.O{"Enabled", true}, "Plugins", web.A{web.O{"Name", "raw_exec", "Config", web.O{"enabled", true}}}, "Version", web.O{"Version", version, "Revision", commit}}, "member", web.O{"Name", r.M.Hostname + ".global", "Addr", r.M.PrivateIP.String(), "Port", 4648, "Status", "alive"}, "stats", web.O{"nomad", web.O{"leader", "true", "server", "true"}}})
			}),
			web.On("GET", "/v1/status/leader", func(r *web.Req) { hashiSend(r, 200, r.M.PrivateIP.String()+":4647") }),
			web.On("GET", "/v1/regions", func(r *web.Req) { hashiSend(r, 200, web.A{"global"}) }),
			web.On("GET", "/v1/nodes", func(r *web.Req) { hashiSend(r, 200, web.A{node(r)}) }), web.On("GET", "/v1/node/{id}", byID("node", func(r *web.Req) {
				if r.Arg("id") != r.M.Seed.UUID("nomad/node") {
					r.Text(404, "node not found")
					return
				}
				hashiSend(r, 200, node(r))
			})),
			web.On("GET", "/v1/allocation/{id}", byID("alloc", with(func(r *web.Req, j *nomadJob) { hashiSend(r, 200, alloc(r, j)) }))),
			web.On("GET", "/v1/acl/{x...}", func(r *web.Req) { early(r, 400, "ACL support disabled") }),
			web.On("GET", "/v1/jobs", func(r *web.Req) {
				l := web.A{}
				for _, j := range jobs(r) {
					l = append(l, stub(j))
				}
				hashiSend(r, 200, l)
			}),
			web.On("PUT,POST", "/v1/jobs", submit), web.On("PUT,POST", "/v1/job/{x}", submit),
			web.On("GET", "/v1/job/{id}", with(func(r *web.Req, j *nomadJob) {
				if j.raw != nil {
					hashiSend(r, 200, j.raw)
					return
				}
				hashiSend(r, 200, stub(j).With("TaskGroups", web.A{web.O{"Name", "main", "Count", 1, "Tasks", web.A{web.O{"Name", "main", "Driver", j.driver, "Config", web.O{"image", j.image}}}}}))
			})),
			web.On("DELETE", "/v1/job/{id}", with(func(r *web.Req, j *nomadJob) {
				r.Command("stop job "+j.id, nil)
				s := store.For(r)
				s.mu.Lock()
				s.l = slices.DeleteFunc(s.l, func(o *nomadJob) bool { return o.id == j.id })
				s.mu.Unlock()
				hashiSend(r, 200, web.O{"EvalID", r.M.Seed.UUID("nomad/eval/" + j.id), "EvalCreateIndex", 415, "JobModifyIndex", 414, "Index", 415})
			})),
			web.On("GET", "/v1/job/{id}/allocations", with(func(r *web.Req, j *nomadJob) { hashiSend(r, 200, web.A{alloc(r, j)}) })),
			web.On("GET", "/v1/allocations", func(r *web.Req) {
				l := web.A{}
				for _, j := range jobs(r) {
					l = append(l, alloc(r, j))
				}
				hashiSend(r, 200, l)
			}),
			web.On("GET", "/v1/client/fs/logs/{id}", with(func(r *web.Req, j *nomadJob) {
				if r.Q("plain") == "true" {
					r.Text(200, j.out)
					return
				}
				hashiSend(r, 200, web.O{"Data", base64.StdEncoding.EncodeToString([]byte(j.out)), "File", "alloc/logs/main." + pick(r.Q("type") == "stderr", "stderr", "stdout") + ".0", "Offset", len(j.out)})
			})),
			web.On("GET", "/v1/vars", func(r *web.Req) { hashiSend(r, 200, web.A{}) }), web.On("GET", "/v1/namespaces", func(r *web.Req) {
				hashiSend(r, 200, web.A{web.O{"Capabilities", nil, "ConsulConfiguration", nil, "CreateIndex", 1, "Description", "Default shared namespace", "Hash", "C7UbjDwBK0dK8wQq7Izg7SJIzaV+lIo2X7wRtzY3pSw=", "Meta", nil, "ModifyIndex", 1, "Name", "default", "NodePoolConfiguration", nil, "Quota", "", "VaultConfiguration", nil}})
			}),
		)}
}
