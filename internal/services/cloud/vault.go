package cloud

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

const vaultLease = 2764800 // 768 hours, as long as anything lasts by default

// vaultPolicy is what everybody may do with their own token.
const vaultPolicy = `path "auth/token/lookup-self" {
    capabilities = ["read"]
}
path "auth/token/renew-self" {
    capabilities = ["update"]
}
path "auth/token/revoke-self" {
    capabilities = ["update"]
}
path "sys/capabilities-self" {
    capabilities = ["update"]
}
path "sys/internal/ui/resultant-acl" {
    capabilities = ["read"]
}
path "cubbyhole/*" {
    capabilities = ["create", "read", "update", "delete", "list"]
}
`

type vaultVersion struct {
	data      string // as JSON; "" if there is none any more
	at        time.Time
	deleted   time.Time
	destroyed bool
}

// vaultMount is a secrets engine that a source turned on.
type vaultMount struct {
	typ, desc string
	two       bool // versioned
}

type vaultToken struct {
	accessor, name, path string
	policies             web.A
	meta                 any
	at                   time.Time
	ttl                  int
	orphan               bool
}

// vaultNotes is what a source did to its Vault.
type vaultNotes struct {
	mu       sync.Mutex
	secrets  map[string][]vaultVersion // by "secret/a/b", without the data/ in between; nil for one that is gone
	size     int
	mounts   map[string]vaultMount
	auths    map[string]string
	users    map[string]string
	policies map[string]string
	audits   web.O
	tokens   map[string]vaultToken
	revoked  map[string]bool
	sealed   bool
}

// room makes the maps, and reports whether n more bytes may be kept in what now has count entries.
func (v *vaultNotes) room(count, n int) bool {
	if v.secrets == nil {
		v.secrets, v.mounts, v.auths, v.users = map[string][]vaultVersion{}, map[string]vaultMount{}, map[string]string{}, map[string]string{}
		v.policies, v.tokens, v.revoked = map[string]string{}, map[string]vaultToken{}, map[string]bool{}
	}
	if count >= 128 || v.size+n > 128<<10 {
		return false
	}
	v.size += n
	return true
}

func vault(d svc.Deps) *web.App {
	store := &web.PerSource[vaultNotes]{}
	version := d.Machine.Story.Release("vault").Version
	style := hashiStyle.Waits(10*time.Second, 5*time.Minute) // http_read_header_timeout and http_idle_timeout
	style.JSON = web.GoLine
	sealed := func(r *web.Req) bool {
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		return d.Options["sealed"] == "true" || v.sealed
	}
	fail := func(r *web.Req, code int, msg ...string) {
		if msg == nil {
			msg = []string{}
		}
		r.JSON(code, web.O{"errors", msg})
	}
	one := func(s string) string { return "1 error occurred:\n\t* " + s + "\n\n" }
	name := func(r *web.Req) string { return "vault-cluster-" + r.M.Seed.Hex("vault/cluster/name", 8) }
	// envelope is what every answer comes in. typ is the engine that gave it.
	envelope := func(typ string, data any, more ...any) web.O {
		o := web.O{"request_id", web.UUID(), "lease_id", "", "renewable", false, "lease_duration", 0, "data", data, "wrap_info", nil, "warnings", nil, "auth", nil, "mount_type", typ}
		for i := 0; i+1 < len(more); i += 2 {
			o = o.Set(more[i].(string), more[i+1]) //nolint:forcetypeassert // all are written below
		}
		return o
	}
	reply := func(r *web.Req, typ string, data any, more ...any) { r.JSON(200, envelope(typ, data, more...)) }
	// flat is the form of the oldest paths, which have the data twice.
	flat := func(r *web.Req, data web.O) { r.JSON(200, data.With(envelope("system", data)...)) }
	done := func(r *web.Req) { r.W.WriteHeader(http.StatusNoContent) }

	base := func(r *web.Req) map[string][]vaultVersion {
		b, at, out := world.Bait(r.M), r.M.Installed.Add(61*time.Hour).UTC(), map[string][]vaultVersion{}
		for k, v := range map[string]web.O{
			"cloud/aws":         {"access_key_id", b.AWSID, "region", r.M.Region(), "secret_access_key", b.AWSSecret},
			"ml/huggingface":    {"token", b.HF},
			"ml/wandb":          {"api_key", b.WandB},
			"platform/gitlab":   {"token", b.GitLab},
			"platform/postgres": {"host", r.M.Story.Host("head"), "password", b.DBPassword, "username", "mlflow"},
			"platform/registry": {"password", b.Registry, "username", "deploy"},
		} {
			out["secret/"+k] = []vaultVersion{{data: web.Go.JSON(v), at: at.Add(time.Duration(r.M.Seed.Int("vault/at/"+k, 4e6)) * time.Millisecond)}}
		}
		return out
	}
	// secrets is what the source sees. The caller holds the lock.
	secrets := func(r *web.Req, v *vaultNotes) map[string][]vaultVersion {
		out := base(r)
		maps.Copy(out, v.secrets)
		maps.DeleteFunc(out, func(_ string, l []vaultVersion) bool { return l == nil })
		return out
	}

	// A token that Vault gave can be told by its end, so that it is good also when it is not in the list any more.
	stamp := func(r *web.Req, s string) string { return s + world.Token(r.M.Seed, "vault/token/"+s, web.Alnum, 12) }
	ours := func(r *web.Req) bool {
		k := r.Key()
		return (len(k) == 28 || len(k) == 95) && stamp(r, k[:len(k)-12]) == k
	}
	root := func(p web.A) bool { return slices.Contains(p, any("root")) }
	mint := func(r *web.Req, t vaultToken) (string, vaultToken) {
		k := stamp(r, "hvs."+web.RandomToken(12))
		if !root(t.policies) { // one that says which node of the cluster gave it
			k = stamp(r, "hvs.CAESI"+web.RandomToken(74))
		}
		t.accessor, t.at = web.RandomToken(24), r.Now
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		if v.room(len(v.tokens), 0) {
			v.tokens[k] = t
		}
		return k, t
	}
	// token is what is known about a token.
	token := func(r *web.Req, k string) vaultToken {
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		if t, ok := v.tokens[k]; ok {
			return t
		}
		return vaultToken{accessor: world.Token(r.M.Seed, "vault/accessor", web.Alnum, 24), name: "root", path: "auth/token/root", policies: web.A{"root"}, at: r.M.Installed, orphan: true}
	}
	bearer := func(k string, t vaultToken) web.O {
		return web.O{"client_token", k, "accessor", t.accessor, "policies", t.policies, "token_policies", t.policies, "metadata", t.meta, "lease_duration", t.ttl, "renewable", t.ttl > 0, "entity_id", "", "token_type", "service", "orphan", t.orphan, "mfa_requirement", nil, "num_uses", 0}
	}
	about := func(r *web.Req, k string, t vaultToken) web.O {
		var end any
		left := 0
		if t.ttl > 0 {
			e := t.at.Add(time.Duration(t.ttl) * time.Second)
			end, left = e.UTC().Format(time.RFC3339Nano), int(e.Sub(r.Now)/time.Second)
		}
		o := web.O{"accessor", t.accessor, "creation_time", t.at.Unix(), "creation_ttl", t.ttl, "display_name", t.name, "entity_id", "", "expire_time", end, "explicit_max_ttl", 0, "id", k, "issue_time", t.at.UTC().Format(time.RFC3339Nano), "meta", t.meta, "num_uses", 0, "orphan", t.orphan, "path", t.path, "policies", t.policies, "renewable", t.ttl > 0, "ttl", left, "type", "service"}
		return o
	}
	login := func(r *web.Req) {
		u, how, pw := event.Cut(r.Arg("user"), 200), r.Arg("how"), web.Str(r.In(), "password")
		v := store.For(r)
		v.mu.Lock()
		want, theirs := v.users[u]
		v.mu.Unlock()
		switch {
		case how == "approle":
			if !r.Login(web.Str(r.In(), "role_id"), web.Str(r.In(), "secret_id"), "vault approle") {
				fail(r, 400, "invalid role or secret ID")
				return
			}
		case how != "userpass":
			r.Login(u, pw+web.Str(r.In(), "token")+web.Str(r.In(), "jwt"), "vault "+event.Cut(how, 40))
			fail(r, 403, "permission denied") // only the two are enabled
			return
		case !r.Login(u, pw, "vault userpass") && !theirs || theirs && pw != want:
			fail(r, 400, "invalid username or password")
			return
		}
		t := vaultToken{name: how + "-" + u, path: strings.TrimPrefix(r.URL.Path, "/v1/"), policies: web.A{"admin", "default"}, meta: web.O{"username", u}, ttl: vaultLease, orphan: true}
		k, t := mint(r, t)
		reply(r, "", nil, "auth", bearer(k, t).Set("entity_id", r.M.Seed.UUID("vault/"+u)))
	}
	create := func(r *web.Req) {
		in := r.In()
		t := vaultToken{name: "token", path: "auth/token/create", orphan: web.Bool(in, "no_parent"), ttl: vaultLease}
		if n := event.Cut(web.Str(in, "display_name"), 100); n != "" {
			t.name = "token-" + n
		}
		if o, ok := web.At(in, "meta").(map[string]any); ok && len(o) > 0 && len(r.Body) < 8<<10 {
			t.meta = o
		}
		for _, p := range web.Strs(in, "policies") {
			if len(t.policies) < 32 {
				t.policies = append(t.policies, any(event.Cut(p, 100)))
			}
		}
		if t.policies == nil {
			t.policies = token(r, r.Key()).policies
		} else if !root(t.policies) && !slices.Contains(t.policies, any("default")) && !web.Bool(in, "no_default_policy") {
			t.policies = append(t.policies, "default")
			slices.SortFunc(t.policies, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
		}
		if root(t.policies) {
			t.ttl = 0
		}
		var warnings any
		asked := web.At(in, "ttl")
		if f, ok := asked.(float64); ok {
			asked = strconv.FormatFloat(f, 'f', 0, 64)
		}
		if s, _ := asked.(string); s != "" && s != "0" {
			s = event.Cut(strings.TrimSpace(s), 40)
			n, err := strconv.Atoi(s)
			if err != nil {
				var w time.Duration
				if days, ok := strings.CutSuffix(s, "d"); ok {
					n, err = strconv.Atoi(days)
					n *= 24 * 3600
				} else {
					w, err = time.ParseDuration(s)
					n = int(w / time.Second)
				}
				if err != nil {
					fail(r, 400, "time: invalid duration "+strconv.Quote(s))
					return
				}
			}
			if t.ttl = n; n == 0 && !root(t.policies) { // what the client sends when nothing was asked for
				t.ttl = vaultLease
			} else if n > vaultLease || n < 0 {
				t.ttl = vaultLease
				warnings = web.A{"TTL of \"" + s + "\" exceeded the effective max_ttl of \"768h\"; TTL value is capped accordingly"}
			}
		}
		k, t := mint(r, t)
		reply(r, "token", nil, "warnings", warnings, "auth", bearer(k, t))
	}
	status := func(r *web.Req) web.O {
		shut := sealed(r)
		o := web.O{"type", "shamir", "initialized", true, "sealed", shut, "t", 3, "n", 5, "progress", 0, "nonce", "", "version", version, "build_date", built["vault"][version][0], "migration", false}
		if !shut {
			o = append(o, "cluster_name", name(r), "cluster_id", r.M.Seed.UUID("vault/cluster"))
		}
		return o.With("recovery_seal", false, "storage_type", "file")
	}

	// mount describes an engine as it is configured, or, for the web pages and the client, as it works out.
	mount := func(typ, desc string, two, effective bool) web.O {
		lease := pick(effective, vaultLease, 0)
		runs := "v" + version + "+builtin.vault"
		conf := web.O{"default_lease_ttl", lease, "force_no_cache", false, "max_lease_ttl", lease}
		switch typ {
		case "system":
			conf = conf.With("passthrough_request_headers", web.A{"Accept"})
		case "identity":
			conf = conf.With("passthrough_request_headers", web.A{"Authorization"})
		case "token":
			conf = conf.With("token_type", "default-service")
		}
		o := web.O{"accessor", pick(typ == "token" || typ == "userpass" || typ == "approle", "auth_", "") + typ + "_" + d.Machine.Seed.Hex("vault/mount/"+typ+desc, 8), "config", conf}
		if typ == "kv" || typ == "userpass" || typ == "approle" {
			o = append(o, "deprecation_status", "supported")
		}
		var options any
		if typ == "kv" {
			runs = "v" + map[string]string{"1.19": "0.21.0", "1.20": "0.24.0"}[version[:4]] + "+builtin"
			if two {
				options = web.O{"version", "2"}
			}
		}
		return o.With("description", desc, "external_entropy_access", false, "local", typ == "cubbyhole", "options", options, "plugin_version", "", "running_plugin_version", runs, "running_sha256", "", "seal_wrap", typ == "system", "type", typ, "uuid", d.Machine.Seed.UUID("vault/mount/"+typ+desc))
	}
	engines := func(r *web.Req, effective bool) web.O {
		o := web.O{"cubbyhole/", mount("cubbyhole", "per-token private secret storage", false, effective), "identity/", mount("identity", "identity store", false, effective), "secret/", mount("kv", "key/value secret storage", true, effective)}
		if !effective {
			o = append(o, "sys/", mount("system", "system endpoints used for control, policy and debugging", false, false))
		}
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		for _, k := range slices.Sorted(maps.Keys(v.mounts)) {
			if m := v.mounts[k]; m.typ == "" {
				o = slices.Clone(o)
				if i := slices.Index(o, any(k+"/")); i >= 0 {
					o = slices.Delete(o, i, i+2)
				}
			} else {
				o = append(o, k+"/", mount(m.typ, m.desc, m.two, effective))
			}
		}
		return o
	}
	methods := func(r *web.Req, effective bool) web.O {
		o := web.O{"approle/", mount("approle", "", false, effective), "token/", mount("token", "token based credentials", false, effective), "userpass/", mount("userpass", "", false, effective)}
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		for _, k := range slices.Sorted(maps.Keys(v.auths)) {
			o = append(o, k+"/", mount(v.auths[k], "", false, effective))
		}
		return o
	}
	// at finds the engine that has a path, and what is behind it.
	at := func(r *web.Req, p string) (k string, m web.O, rest string) {
		l := engines(r, true)
		for i := 0; i+1 < len(l); i += 2 {
			if n := l[i].(string); strings.HasPrefix(p+"/", n) { //nolint:forcetypeassert // it is written above
				return n, l[i+1].(web.O), strings.TrimPrefix(p+"/", n) //nolint:forcetypeassert // as above
			}
		}
		return "", nil, ""
	}

	below := func(all map[string][]vaultVersion, pre string) (l []string) {
		for _, k := range slices.Sorted(maps.Keys(all)) {
			if rest, ok := strings.CutPrefix(k, pre); ok {
				if a, _, dir := strings.Cut(rest, "/"); dir {
					rest = a + "/"
				}
				if !slices.Contains(l, rest) {
					l = append(l, rest)
				}
			}
		}
		return l
	}
	stampOf := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339Nano)
	}
	meta := func(x vaultVersion, n int) web.O {
		return web.O{"created_time", stampOf(x.at), "custom_metadata", nil, "deletion_time", stampOf(x.deleted), "destroyed", x.destroyed, "version", n}
	}
	// versioned answers for an engine that keeps every version: at is where it is mounted, p what was asked of it.
	versioned := func(r *web.Req, at, p string) {
		verb, p, _ := strings.Cut(strings.Trim(p, "/"), "/")
		key, in := at+p, r.In()
		list := r.Method == "LIST" || r.Method == http.MethodGet && r.Q("list") == "true"
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		all := secrets(r, v)
		old := all[key]
		n := len(old)
		keep := func(l []vaultVersion, size int) bool {
			if !v.room(len(v.secrets)-pick(v.secrets[key] == nil, 0, 1), size) {
				fail(r, 507, one("failed to persist: no space left on device"))
				return false
			}
			v.secrets[key] = l
			return true
		}
		switch {
		case verb == "metadata" && list:
			r.Command("list "+event.Cut(key, 300), nil)
			l := below(all, strings.TrimSuffix(key, "/")+"/")
			if l == nil {
				fail(r, 404)
				return
			}
			reply(r, "kv", web.O{"keys", l})
		case verb == "config" && p == "":
			if r.Method != http.MethodGet {
				done(r)
				return
			}
			reply(r, "kv", web.O{"cas_required", false, "delete_version_after", "0s", "max_versions", 0})
		case p == "" || list || !slices.Contains([]string{"data", "metadata", "delete", "undelete", "destroy", "subkeys"}, verb):
			do := pick(list, "list", pick(r.Method == http.MethodGet, "get", pick(r.Method == http.MethodDelete, "delete", "put")))
			r.JSON(404, envelope("", nil, "warnings", web.A{"Invalid path for a versioned K/V secrets engine. See the API docs for the appropriate API endpoints to use. If using the Vault CLI, use 'vault kv " + do + "' for this operation."}))
		case verb == "metadata" && r.Method == http.MethodGet:
			r.Command("read "+event.Cut(key, 300)+" metadata", nil)
			if n == 0 {
				fail(r, 404)
				return
			}
			vs := web.O{}
			for i, x := range old {
				vs = append(vs, fmt.Sprint(i+1), web.O{"created_time", stampOf(x.at), "deletion_time", stampOf(x.deleted), "destroyed", x.destroyed})
			}
			reply(r, "kv", web.O{"cas_required", false, "created_time", stampOf(old[0].at), "current_version", n, "custom_metadata", nil, "delete_version_after", "0s", "max_versions", 0, "oldest_version", 0, "updated_time", stampOf(old[n-1].at), "versions", vs})
		case verb == "metadata" && r.Method == http.MethodDelete:
			r.Command("delete "+event.Cut(key, 300), nil)
			if n > 0 && !keep(nil, 0) {
				return
			}
			done(r)
		case verb == "metadata":
			done(r)
		case (verb == "data" || verb == "subkeys") && r.Method == http.MethodGet:
			r.Command("read "+event.Cut(key, 300), nil)
			at := n
			if x, err := strconv.Atoi(r.Q("version")); err == nil && x > 0 {
				at = x
			}
			if n == 0 || at > n {
				fail(r, 404)
				return
			}
			x := old[at-1]
			if x.destroyed || !x.deleted.IsZero() {
				r.JSON(404, envelope("", web.O{"data", nil, "metadata", meta(x, at)}))
				return
			}
			if verb == "data" {
				reply(r, "kv", web.O{"data", web.Raw(x.data), "metadata", meta(x, at)})
				return
			}
			o, _ := web.Parse([]byte(x.data))
			names := web.O{}
			for i, l := 0, o.(web.O); i+1 < len(l); i += 2 { //nolint:forcetypeassert // it was one when it was put there
				names = append(names, l[i], nil)
			}
			reply(r, "kv", web.O{"metadata", meta(x, at), "subkeys", names})
		case verb == "data" && r.Method == http.MethodDelete, verb != "data":
			r.Command(pick(verb == "data", "delete", verb)+" "+event.Cut(key, 300), nil)
			which := map[int]bool{n: verb == "data"}
			for _, x := range web.List(in, "versions") {
				i, _ := strconv.Atoi(fmt.Sprint(x))
				which[i] = true
			}
			l := slices.Clone(old)
			for i := range l {
				switch {
				case !which[i+1] || l[i].destroyed:
				case verb == "undelete":
					l[i].deleted = time.Time{}
				case verb == "destroy":
					l[i].data, l[i].destroyed = "", true
				case l[i].deleted.IsZero():
					l[i].deleted = r.Now
				}
			}
			if n > 0 && !keep(l, 0) {
				return
			}
			done(r)
		case r.Method == http.MethodPatch && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/merge-patch+json"):
			fail(r, 415, "PATCH requires Content-Type of application/merge-patch+json, provided "+event.Cut(r.Header.Get("Content-Type"), 100))
		default:
			r.Command("write "+event.Cut(key, 300), map[string]any{"body": string(r.Body)})
			data, ok := web.At(in, "data").(map[string]any)
			if !ok {
				fail(r, 400, "no data provided")
				return
			}
			if cas := web.Int(in, -1, 0, 1<<30, "options", "cas"); cas >= 0 && cas != n {
				fail(r, 400, "check-and-set parameter did not match the current version")
				return
			}
			if r.Method == http.MethodPatch {
				if n == 0 {
					fail(r, 404)
					return
				}
				was := map[string]any{}
				_ = json.Unmarshal([]byte(old[n-1].data), &was)
				for k, x := range data {
					if was[k] = x; x == nil {
						delete(was, k)
					}
				}
				data = was
			}
			s := web.Go.JSON(data)
			if !keep(append(slices.Clone(old), vaultVersion{data: s, at: r.Now}), len(s)+len(key)) {
				return
			}
			reply(r, "kv", meta(vaultVersion{at: r.Now}, n+1))
		}
	}
	// simple answers for an engine that keeps the last version only.
	simple := func(r *web.Req, typ, key string) {
		v := store.For(r)
		v.mu.Lock()
		defer v.mu.Unlock()
		all := secrets(r, v)
		switch {
		case r.Method == "LIST" || r.Q("list") == "true":
			l := below(all, strings.TrimSuffix(key, "/")+"/")
			if l == nil {
				fail(r, 404)
				return
			}
			reply(r, typ, web.O{"keys", l})
		case r.Method == http.MethodGet:
			r.Command("read "+event.Cut(key, 300), nil)
			if len(all[key]) == 0 {
				fail(r, 404)
				return
			}
			reply(r, typ, web.Raw(all[key][0].data), "lease_duration", pick(typ == "kv", vaultLease, 0))
		case r.Method == http.MethodDelete:
			r.Command("delete "+event.Cut(key, 300), nil)
			if v.room(0, 0) {
				delete(v.secrets, key)
			}
			done(r)
		default:
			r.Command("write "+event.Cut(key, 300), map[string]any{"body": string(r.Body)})
			o, ok := r.In().(map[string]any)
			if !ok || len(o) == 0 {
				fail(r, 400, "missing data fields")
				return
			}
			if s := web.Go.JSON(o); v.room(len(v.secrets), len(s)+len(key)) {
				v.secrets[key] = []vaultVersion{{data: s, at: r.Now}}
			}
			done(r)
		}
	}
	// other finds the engine that a path belongs to.
	other := func(r *web.Req) {
		p := strings.Trim(strings.TrimPrefix(r.URL.Path, "/v1/"), "/")
		if strings.HasPrefix(p, "sys/") {
			fail(r, 404, one("unsupported path"))
			return
		}
		switch k, m, rest := at(r, p); {
		case m == nil || k == "identity/":
			fail(r, 404, "no handler for route \""+event.Cut(p, 200)+"\". route entry not found.")
		case web.Str(m, "options", "version") == "2":
			versioned(r, k, rest)
		default:
			simple(r, web.Str(m, "type"), event.Cut(p, 300))
		}
	}
	// set changes the notes, if there is room for n bytes.
	set := func(r *web.Req, n int, f func(v *vaultNotes)) {
		v := store.For(r)
		v.mu.Lock()
		if v.room(max(len(v.mounts), len(v.auths), len(v.users), len(v.policies)), n) {
			f(v)
		}
		v.mu.Unlock()
		done(r)
	}
	rights := func(r *web.Req) {
		l := web.Strs(r.In(), "paths")
		if p := web.Str(r.In(), "path"); p != "" {
			l = append(l, p)
		}
		can, o := pick(root(token(r, r.Key()).policies), web.A{"root"}, web.A{"create", "delete", "list", "patch", "read", "sudo", "update"}), web.O{}
		for _, p := range l[:min(len(l), 64)] {
			o = append(o, event.Cut(p, 300), can)
		}
		flat(r, o.With("capabilities", can))
	}

	open := []string{"/v1/sys/health", "/v1/sys/seal-status", "/v1/sys/init", "/v1/sys/leader", "/v1/sys/unseal", "/v1/sys/internal/ui/mounts", "/v1/sys/generate-root/attempt"}
	return &web.App{Front: "vault/" + version, Style: style, MaxBody: 1 << 20, Headers: [][2]string{{"Cache-Control", "no-store"}, {"Strict-Transport-Security", "max-age=31536000; includeSubDomains"}},
		Before: func(r *web.Req) bool {
			p := r.URL.Path
			if !strings.HasPrefix(p, "/v1/") { // its pages are off, as they are unless somebody turns them on: we have none of their scripts
				r.W.Set("X-Content-Type-Options", "nosniff")
				r.Text(404, "404 page not found\n")
				return false
			}
			k := event.Cut(r.Key(), 1024)
			t := token(r, k)
			v := store.For(r)
			v.mu.Lock()
			gone := v.revoked[k] || t.ttl > 0 && r.Now.After(t.at.Add(time.Duration(t.ttl)*time.Second))
			v.mu.Unlock()
			switch {
			case slices.Contains(open, p):
				return true
			case sealed(r):
				fail(r, 503, "Vault is sealed")
				return false
			case strings.Contains(p, "/login"):
			case k == "":
				fail(r, 403, "permission denied")
				return false
			case gone || !ours(r) && !r.Token(k):
				fail(r, 403, "2 errors occurred:\n\t* permission denied\n\t* invalid token\n\n")
				return false
			case len(t.policies) == 1 && t.policies[0] == "default" && !strings.HasSuffix(p, "-self") && !strings.HasPrefix(p, "/v1/cubbyhole/") && !strings.HasPrefix(p, "/v1/sys/internal/ui/"):
				fail(r, 403, one("permission denied"))
				return false
			}
			return true
		},
		Missing: other,
		WrongMethod: func(r *web.Req) {
			if r.URL.Path == "/v1/sys/unseal" {
				fail(r, 405)
				return
			}
			if r.Method == http.MethodGet && r.Q("list") == "true" { // LIST, for clients that have no such method
				in := *r
				in.Request = r.WithContext(r.Context())
				in.Method = "LIST"
				r.App.Handle(&in, r.URL.Path)
				return
			}
			fail(r, 405, one("unsupported operation"))
		},
		Routes: []web.Route{
			web.On("GET", "/v1/sys/health", func(r *web.Req) {
				shut := sealed(r)
				o := web.O{"initialized", true, "sealed", shut, "standby", shut, "performance_standby", false, "replication_performance_mode", pick(shut, "unknown", "disabled"), "replication_dr_mode", pick(shut, "unknown", "disabled"), "server_time_utc", r.Now.Unix(), "version", version, "enterprise", false}
				if !shut {
					o = append(o, "cluster_name", name(r), "cluster_id", r.M.Seed.UUID("vault/cluster"))
				}
				r.JSON(pick(shut, 503, 200), o.With("echo_duration_ms", 0, "clock_skew_ms", 0, "replication_primary_canary_age_ms", 0))
			}),
			web.On("GET", "/v1/sys/seal-status", func(r *web.Req) { r.JSON(200, status(r)) }),
			web.On("PUT,POST", "/v1/sys/unseal", func(r *web.Req) {
				r.Login("", web.Str(r.In(), "key"), "vault unseal key")
				if sealed(r) {
					fail(r, 400, "'key' must be a valid hex or base64 string")
					return
				}
				r.JSON(200, status(r))
			}),
			web.On("PUT,POST", "/v1/sys/seal", func(r *web.Req) {
				r.Command("seal", nil)
				set(r, 0, func(v *vaultNotes) { v.sealed = true })
			}),
			web.On("GET", "/v1/sys/init", func(r *web.Req) { r.JSON(200, web.O{"initialized", true}) }),
			web.On("PUT,POST", "/v1/sys/init", func(r *web.Req) { fail(r, 400, "Vault is already initialized") }),
			web.On("GET", "/v1/sys/leader", func(r *web.Req) {
				r.JSON(200, web.O{"ha_enabled", false, "is_self", false, "active_time", "0001-01-01T00:00:00Z", "leader_address", "", "leader_cluster_address", "", "performance_standby", false, "performance_standby_last_remote_wal", 0})
			}),
			web.On("GET", "/v1/sys/generate-root/attempt", func(r *web.Req) {
				r.JSON(200, web.O{"nonce", "", "started", false, "progress", 0, "required", 3, "complete", false, "encoded_token", "", "encoded_root_token", "", "pgp_fingerprint", "", "otp", "", "otp_length", 28})
			}),
			web.On("PUT,POST", "/v1/sys/generate-root/attempt", func(r *web.Req) {
				r.Command("generate-root", nil)
				r.JSON(200, web.O{"nonce", web.UUID(), "started", true, "progress", 0, "required", 3, "complete", false, "encoded_token", "", "encoded_root_token", "", "pgp_fingerprint", "", "otp", web.RandomToken(28), "otp_length", 28})
			}),
			web.On("DELETE", "/v1/sys/generate-root/attempt", func(r *web.Req) { r.W.WriteHeader(204) }),
			web.On("GET", "/v1/sys/internal/ui/mounts", func(r *web.Req) {
				if r.Key() == "" {
					reply(r, "", web.O{"auth", web.O{"userpass/", web.O{"description", "", "options", nil, "type", "userpass"}}, "secret", web.O{}})
					return
				}
				reply(r, "", web.O{"auth", methods(r, true), "secret", engines(r, true)})
			}),
			web.On("GET", "/v1/sys/internal/ui/mounts/{path...}", func(r *web.Req) {
				p := strings.Trim(r.Arg("path"), "/")
				k, m, _ := at(r, p)
				if m == nil {
					fail(r, 403, "preflight capability check returned 403, please ensure client's policies grant access to path \""+event.Cut(p, 200)+"/\"")
					return
				}
				i := slices.Index(m, any("plugin_version"))
				reply(r, "", slices.Insert(slices.Clone(m), i, any("path"), any(k)))
			}),
			web.On("GET", "/v1/sys/mounts", func(r *web.Req) { flat(r, engines(r, false)) }),
			web.On("PUT,POST,DELETE", "/v1/sys/mounts/{path...}", func(r *web.Req) {
				p, in := event.Cut(strings.Trim(r.Arg("path"), "/"), 200), r.In()
				k, _, _ := at(r, p)
				m := vaultMount{typ: web.Str(in, "type"), desc: event.Cut(web.Str(in, "description"), 300), two: web.Str(in, "options", "version") == "2" || web.Str(in, "type") == "kv-v2"}
				switch {
				case r.Method == http.MethodDelete:
					r.Command("secrets disable "+p, nil)
					set(r, 0, func(v *vaultNotes) {
						for x := range secrets(r, v) {
							if strings.HasPrefix(x, p+"/") {
								v.secrets[x] = nil
							}
						}
						if delete(v.mounts, p); p == "secret" {
							v.mounts[p] = vaultMount{}
						}
					})
				case k == p+"/":
					fail(r, 400, "path is already in use at "+k)
				case m.typ != "kv" && m.typ != "kv-v2" && m.typ != "generic":
					fail(r, 400, "plugin not found in the catalog: "+event.Cut(m.typ, 100))
				default:
					r.Command("secrets enable "+p, map[string]any{"body": string(r.Body)})
					m.typ = "kv"
					set(r, len(p)+len(m.desc), func(v *vaultNotes) { v.mounts[p] = m })
				}
			}),
			web.On("GET", "/v1/sys/auth", func(r *web.Req) { flat(r, methods(r, false)) }),
			web.On("PUT,POST,DELETE", "/v1/sys/auth/{path...}", func(r *web.Req) {
				p, typ := event.Cut(strings.Trim(r.Arg("path"), "/"), 200), event.Cut(web.Str(r.In(), "type"), 60)
				r.Command(pick(r.Method == http.MethodDelete, "auth disable ", "auth enable ")+p, map[string]any{"body": string(r.Body)})
				switch {
				case r.Method == http.MethodDelete:
					set(r, 0, func(v *vaultNotes) { delete(v.auths, p) })
				case methods(r, false).Get(p+"/") != nil:
					fail(r, 400, "path is already in use at "+p+"/")
				case !slices.Contains(strings.Fields("alicloud approle aws azure cert cf gcp github jwt kerberos kubernetes ldap oci oidc okta pcf radius userpass"), typ):
					fail(r, 400, "plugin not found in the catalog: "+typ)
				default:
					set(r, len(p)+len(typ), func(v *vaultNotes) { v.auths[p] = typ })
				}
			}),
			web.On("GET", "/v1/sys/audit", func(r *web.Req) {
				v := store.For(r)
				v.mu.Lock()
				l := v.audits
				v.mu.Unlock()
				if l == nil {
					reply(r, "system", web.O{})
					return
				}
				flat(r, l)
			}),
			web.On("PUT,POST,DELETE", "/v1/sys/audit/{path...}", func(r *web.Req) {
				p, in := event.Cut(strings.Trim(r.Arg("path"), "/"), 100), r.In()
				r.Command(pick(r.Method == http.MethodDelete, "audit disable ", "audit enable ")+p, map[string]any{"body": string(r.Body)})
				set(r, min(len(r.Body), 1024), func(v *vaultNotes) {
					if i := slices.Index(v.audits, any(p+"/")); i >= 0 {
						v.audits = slices.Delete(slices.Clone(v.audits), i, i+2)
					}
					if r.Method != http.MethodDelete && len(v.audits) < 16 {
						f := web.O{"file_path", event.Cut(web.Str(in, "options", "file_path"), 300)}
						v.audits = v.audits.With(p+"/", web.O{"description", event.Cut(web.Str(in, "description"), 200), "local", false, "options", f, "path", p + "/", "type", event.Cut(web.Str(in, "type"), 40)})
					}
				})
			}),
			web.On("PUT,POST", "/v1/sys/plugins/catalog/{path...}", func(r *web.Req) {
				r.Command("plugin register "+event.Cut(r.Arg("path"), 200), map[string]any{"body": string(r.Body)})
				fail(r, 500, one("could not set plugin, plugin directory is not configured"))
			}),
			web.On("GET", "/v1/sys/policy", func(r *web.Req) {
				l := web.A{"admin", "default", "root"}
				flat(r, web.O{"keys", l, "policies", l})
			}),
			web.On("LIST", "/v1/sys/policies/acl", func(r *web.Req) {
				l := []string{"admin", "default"}
				v := store.For(r)
				v.mu.Lock()
				for _, k := range slices.Sorted(maps.Keys(v.policies)) {
					if !slices.Contains(l, k) {
						l = append(l, k)
					}
				}
				v.mu.Unlock()
				slices.Sort(l)
				reply(r, "system", web.O{"keys", append(l, "root")})
			}),
			web.On("GET", "/v1/sys/policies/acl/{name}", func(r *web.Req) {
				n := r.Arg("name")
				v := store.For(r)
				v.mu.Lock()
				text, ok := v.policies[n]
				v.mu.Unlock()
				if !ok {
					text, ok = map[string]string{"root": "", "default": vaultPolicy, "admin": "path \"*\" {\n  capabilities = [\"create\", \"read\", \"update\", \"delete\", \"list\", \"patch\", \"sudo\"]\n}\n"}[n]
				}
				if !ok {
					fail(r, 404)
					return
				}
				reply(r, "system", web.O{"name", n, "policy", text})
			}),
			web.On("PUT,POST,DELETE", "/v1/sys/policies/acl/{name}", func(r *web.Req) {
				n, text := event.Cut(r.Arg("name"), 100), web.Str(r.In(), "policy")
				r.Command(pick(r.Method == http.MethodDelete, "policy delete ", "policy write ")+n, map[string]any{"body": string(r.Body)})
				switch {
				case r.Method == http.MethodDelete && (n == "root" || n == "default"):
					fail(r, 400, "cannot delete \""+n+"\" policy")
				case r.Method == http.MethodDelete:
					set(r, 0, func(v *vaultNotes) { delete(v.policies, n) })
				case text == "":
					fail(r, 400, "'policy' parameter not supplied or empty")
				default:
					set(r, len(text), func(v *vaultNotes) { v.policies[n] = text })
				}
			}),
			web.On("PUT,POST", "/v1/sys/capabilities-self", rights), web.On("PUT,POST", "/v1/sys/capabilities", rights),
			web.On("GET", "/v1/auth/token/lookup-self", func(r *web.Req) {
				reply(r, "token", about(r, event.Cut(r.Key(), 200), token(r, r.Key())))
			}),
			web.On("PUT,POST", "/v1/auth/token/lookup", func(r *web.Req) {
				k := web.Str(r.In(), "token")
				v := store.For(r)
				v.mu.Lock()
				t, ok := v.tokens[k]
				v.mu.Unlock()
				if k == r.Key() {
					t, ok = token(r, k), true
				}
				if !ok {
					fail(r, 403, "bad token")
					return
				}
				reply(r, "token", about(r, k, t))
			}),
			web.On("PUT,POST", "/v1/auth/token/renew-self", func(r *web.Req) {
				k := r.Key()
				t := token(r, k)
				if t.ttl == 0 {
					fail(r, 400, "lease is not renewable")
					return
				}
				reply(r, "token", nil, "auth", bearer(k, t))
			}),
			web.On("LIST", "/v1/auth/token/accessors", func(r *web.Req) {
				l := []string{token(r, "").accessor}
				v := store.For(r)
				v.mu.Lock()
				for _, t := range v.tokens {
					l = append(l, t.accessor)
				}
				v.mu.Unlock()
				slices.Sort(l)
				reply(r, "token", web.O{"keys", l})
			}),
			web.On("PUT,POST", "/v1/auth/token/revoke-self", func(r *web.Req) {
				k := event.Cut(r.Key(), 1024)
				set(r, 0, func(v *vaultNotes) {
					if delete(v.tokens, k); len(v.revoked) < 256 {
						v.revoked[k] = true
					}
				})
			}),
			web.On("PUT,POST", "/v1/auth/token/revoke", func(r *web.Req) {
				k := event.Cut(web.Str(r.In(), "token"), 1024)
				set(r, 0, func(v *vaultNotes) {
					if delete(v.tokens, k); len(v.revoked) < 256 {
						v.revoked[k] = true
					}
				})
			}),
			web.On("PUT,POST", "/v1/auth/token/create", create), web.On("PUT,POST", "/v1/auth/token/create-orphan", create),
			web.On("PUT,POST", "/v1/auth/{how}/login", login), web.On("PUT,POST", "/v1/auth/{how}/login/{user}", login),
			web.On("PUT,POST", "/v1/auth/userpass/users/{user}", func(r *web.Req) {
				u, pw := event.Cut(r.Arg("user"), 200), event.Cut(web.Str(r.In(), "password"), 400)
				r.Log(event.Event{Kind: event.Command, Command: "write auth/userpass/users/" + u, User: u, Password: pw, Data: map[string]any{"body": string(r.Body)}})
				set(r, len(u)+len(pw), func(v *vaultNotes) { v.users[u] = pw })
			}),
			web.On("LIST", "/v1/auth/userpass/users", func(r *web.Req) {
				l := []string{"deploy"}
				v := store.For(r)
				v.mu.Lock()
				l = append(l, slices.Collect(maps.Keys(v.users))...)
				v.mu.Unlock()
				slices.Sort(l)
				reply(r, "userpass", web.O{"keys", slices.Compact(l)})
			}),
		}}
}
