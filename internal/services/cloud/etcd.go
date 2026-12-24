package cloud

import (
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func init() { web.Register("etcd", etcd) } // 2379

const etcdMember = "10276657743932975437" // etcd's own number for a node with default settings

type etcdKey struct {
	key, value   string
	created, mod int64
	version      int64
}

// etcdNotes is what one source wrote.
type etcdNotes struct {
	mu   sync.Mutex
	made map[string]etcdKey
	gone map[string]bool
	n    int64 // writes
	size int
}

// pb is one length-delimited field of a protocol buffer.
func pb(field int, b string) string {
	h := binary.AppendUvarint(nil, uint64(field<<3|2)) //nolint:gosec // a number of ours
	return string(binary.AppendUvarint(h, uint64(len(b)))) + b
}

// etcdBase is the cluster's state as the API server stores it.
func etcdBase(r *web.Req) []etcdKey {
	var l []etcdKey
	dirs := map[string]string{"nodes": "minions", "services": "services/specs"}
	for i, x := range resources {
		for j, k := range kubeBase(r.M, r.Now, x) {
			dir := x.name
			if dirs[dir] != "" {
				dir = dirs[dir]
			}
			key := "/registry/" + dir
			if k.ns != "" {
				key += "/" + k.ns
			}
			body := pb(1, pb(1, k.name)+pb(3, k.ns)+pb(5, web.Str(k.obj, "metadata", "uid")))
			if data, ok := web.At(k.obj, "data").(web.O); ok && x.name == "secrets" {
				for i := 0; i+1 < len(data); i += 2 {
					name, _ := data[i].(string)
					v, _ := base64.StdEncoding.DecodeString(web.Str(data, name))
					body += pb(2, pb(1, name)+pb(2, string(v)))
				}
				body += pb(3, web.Str(k.obj, "type"))
			}
			rev := int64(300+40*i+j) + int64(r.M.Seed.Int("etcd/begun", 900))
			l = append(l, etcdKey{key + "/" + k.name, "k8s\x00" + pb(1, pb(1, x.api())+pb(2, x.kind)) + pb(2, body) + pb(3, "") + pb(4, ""), rev, rev, 1})
		}
	}
	return l
}

// all is what the source sees, in order.
func (n *etcdNotes) all(r *web.Req) []etcdKey {
	n.mu.Lock()
	defer n.mu.Unlock()
	var l []etcdKey
	for _, k := range etcdBase(r) {
		if _, ok := n.made[k.key]; !ok && !n.gone[k.key] {
			l = append(l, k)
		}
	}
	for _, k := range n.made {
		l = append(l, k)
	}
	slices.SortFunc(l, func(a, b etcdKey) int { return strings.Compare(a.key, b.key) })
	return l
}

func (n *etcdNotes) put(r *web.Req, key, value string) (rev int64, ok bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.made == nil {
		n.made, n.gone = map[string]etcdKey{}, map[string]bool{}
	}
	old := n.made[key]
	if len(n.made) >= 256 || n.size+len(key)+len(value)-len(old.value) > 256<<10 {
		return 0, false
	}
	n.n++
	rev = etcdRev(r) + n.n
	k := etcdKey{key: key, value: value, created: rev, mod: rev, version: old.version + 1}
	if old.version > 0 {
		k.created = old.created
	}
	n.size += len(key) + len(value) - len(old.key) - len(old.value)
	n.made[key] = k
	return rev, true
}

func (n *etcdNotes) del(keys []etcdKey) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.gone == nil {
		n.made, n.gone = map[string]etcdKey{}, map[string]bool{}
	}
	for _, k := range keys {
		if old, ok := n.made[k.key]; ok {
			n.size -= len(old.key) + len(old.value)
			delete(n.made, k.key)
		}
		if len(n.gone) < 1024 {
			n.gone[k.key] = true
		}
	}
	n.n++
}

func etcdRev(r *web.Req) int64 { return telemetry.Counter(r.M, "kube/revision", 2.3, r.Now) }

func etcd(svc.Deps) *web.App {
	notes := &web.PerSource[etcdNotes]{Max: 64}
	header := func(r *web.Req) web.O {
		n := notes.For(r)
		n.mu.Lock()
		defer n.mu.Unlock()
		return web.O{"cluster_id", "14841639068965178418", "member_id", etcdMember, "revision", fmt.Sprint(etcdRev(r) + n.n), "raft_term", "4"}
	}
	fail := func(r *web.Req, code, grpc int, msg string) {
		r.JSON(code, web.O{"error", msg, "code", grpc, "message", msg})
	}
	key := func(r *web.Req, name string) string {
		b, _ := base64.StdEncoding.DecodeString(web.Str(r.In(), name))
		return string(b)
	}
	within := func(r *web.Req) (l []etcdKey, k string) {
		k, end := key(r, "key"), key(r, "range_end")
		for _, x := range notes.For(r).all(r) {
			if x.key == k || end != "" && x.key >= k && (end == "\x00" || x.key < end) {
				l = append(l, x)
			}
		}
		return l, k
	}
	num := func(n int64) string { return fmt.Sprint(n) }
	show := func(x etcdKey, value bool) web.O {
		o := web.O{"key", base64.StdEncoding.EncodeToString([]byte(x.key)), "create_revision", num(x.created), "mod_revision", num(x.mod), "version", num(x.version)}
		if value {
			o = append(o, "value", base64.StdEncoding.EncodeToString([]byte(x.value)))
		}
		return o
	}
	v3 := func(do func(*web.Req)) web.Handler {
		return func(r *web.Req) {
			r.W.Set("Grpc-Metadata-Content-Type", "application/grpc")
			if r.In() == nil && len(r.Body) > 0 {
				fail(r, 400, 3, "invalid character in request body")
				return
			}
			do(r)
		}
	}
	v2 := func(r *web.Req) {
		n := notes.For(r)
		p := "/" + strings.Trim(r.Arg("key"), "/")
		r.W.Set("X-Etcd-Cluster-Id", "cdf818194e3a8c32")
		r.W.Set("X-Etcd-Index", num(etcdRev(r)))
		bad := func(code, status int, msg string) {
			r.JSON(status, web.O{"errorCode", code, "message", msg, "cause", p, "index", etcdRev(r)})
		}
		var under []etcdKey
		for _, x := range n.all(r) {
			if x.key == p || strings.HasPrefix(x.key, strings.TrimSuffix(p, "/")+"/") {
				under = append(under, x)
			}
		}
		node := func(x etcdKey) web.O {
			return web.O{"key", x.key, "value", strings.ToValidUTF8(x.value, "\uFFFD"), "modifiedIndex", x.mod, "createdIndex", x.created}
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			switch {
			case len(under) == 0 && p != "/":
				bad(100, 404, "Key not found")
			case len(under) == 1 && under[0].key == p:
				r.JSON(200, web.O{"action", "get", "node", node(under[0])})
			default:
				nodes, seen := web.A{}, map[string]bool{}
				for _, x := range under {
					name, _, dir := strings.Cut(strings.TrimPrefix(strings.TrimPrefix(x.key, p), "/"), "/")
					full := strings.TrimSuffix(p, "/") + "/" + name
					switch {
					case r.Q("recursive") == "true" || !dir:
						nodes = append(nodes, node(x))
					case !seen[full]:
						seen[full] = true
						nodes = append(nodes, web.O{"key", full, "dir", true, "modifiedIndex", x.mod, "createdIndex", x.created})
					}
				}
				r.JSON(200, web.O{"action", "get", "node", web.O{"key", p, "dir", true, "nodes", nodes}})
			}
		case http.MethodPut, http.MethodPost:
			v := r.Form().Get("value")
			r.Command("set "+event.Cut(p, 300), map[string]any{"value": event.Cut(v, 4096)})
			rev, ok := n.put(r, p, v)
			if !ok {
				bad(500, 507, "etcdserver: mvcc: database space exceeded")
				return
			}
			r.JSON(201, web.O{"action", "set", "node", web.O{"key", p, "value", v, "modifiedIndex", rev, "createdIndex", rev}})
		default:
			r.Command("delete "+event.Cut(p, 300), nil)
			if len(under) == 0 {
				bad(100, 404, "Key not found")
				return
			}
			n.del(under)
			r.JSON(200, web.O{"action", "delete", "node", web.O{"key", p, "modifiedIndex", etcdRev(r), "createdIndex", under[0].created}})
		}
	}
	style := web.GoHTTP
	style.JSON = web.Go
	return &web.App{Style: style, MaxBody: 1 << 20,
		Headers: [][2]string{{"Access-Control-Allow-Headers", "accept, content-type, authorization"}, {"Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE"}, {"Access-Control-Allow-Origin", "*"}},
		Missing: func(r *web.Req) {
			r.Text(404, pick(strings.HasPrefix(r.URL.Path, "/v3/"), "Not Found\n", "404 page not found\n"))
		},
		WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed\n") },
		Routes: []web.Route{
			web.On("GET", "/version", func(r *web.Req) { r.JSON(200, web.O{"etcdserver", "3.5.21", "etcdcluster", "3.5.0"}) }),
			web.On("GET", "/health", func(r *web.Req) { r.Text(200, `{"health":"true","reason":""}`) }),
			web.On("GET", "/metrics", func(r *web.Req) {
				var b web.Metrics
				b.One("etcd_server_has_leader", "gauge", "Whether or not a leader exists. 1 is existence, 0 is not.", 1)
				b.One("etcd_server_version", "gauge", "Which version is running. 1 for 'server_version' label with current version.", 1, "server_version", "3.5.21")
				b.One("etcd_debugging_mvcc_keys_total", "gauge", "Total number of keys.", float64(len(notes.For(r).all(r))))
				b.One("process_start_time_seconds", "gauge", "Start time of the process since unix epoch in seconds.", float64(r.M.Boot.Unix()+14))
				r.W.Send(200, web.MetricsType, b.String())
			}),
			web.On("", "/v2/keys", v2), web.On("", "/v2/keys/{key...}", v2),
			web.On("GET", "/v2/members", func(r *web.Req) {
				r.JSON(200, web.O{"members", web.A{web.O{"id", "8e9e05c52164694d", "name", "default", "peerURLs", web.A{"http://localhost:2380"}, "clientURLs", web.A{"http://0.0.0.0:2379"}}}})
			}),
			web.On("POST", "/v3/kv/range", v3(func(r *web.Req) {
				l, k := within(r)
				r.Command("range "+event.Cut(k, 300), nil)
				in := r.In()
				o := web.O{"header", header(r)}
				n := len(l)
				if lim := web.Int(in, 0, 0, 1<<30, "limit"); lim > 0 && lim < n {
					l = l[:lim]
				}
				kvs := web.A{}
				for _, x := range l {
					kvs = append(kvs, show(x, !web.Bool(in, "keys_only")))
				}
				if len(kvs) > 0 && !web.Bool(in, "count_only") {
					o = append(o, "kvs", kvs)
				}
				if len(l) < n {
					o = append(o, "more", true)
				}
				if n > 0 {
					o = append(o, "count", fmt.Sprint(n))
				}
				r.JSON(200, o)
			})),
			web.On("POST", "/v3/kv/put", v3(func(r *web.Req) {
				k, v := key(r, "key"), key(r, "value")
				r.Command("put "+event.Cut(k, 300), map[string]any{"value": event.Cut(v, 4096)})
				if k == "" {
					fail(r, 400, 3, "etcdserver: key is not provided")
					return
				}
				if _, ok := notes.For(r).put(r, k, v); !ok {
					fail(r, 429, 8, "etcdserver: mvcc: database space exceeded")
					return
				}
				r.JSON(200, web.O{"header", header(r)})
			})),
			web.On("POST", "/v3/kv/deleterange", v3(func(r *web.Req) {
				l, k := within(r)
				r.Command("delete "+event.Cut(k, 300), map[string]any{"keys": len(l)})
				o := web.O{"header", header(r)}
				if len(l) > 0 {
					notes.For(r).del(l)
					o = web.O{"header", header(r), "deleted", fmt.Sprint(len(l))}
				}
				r.JSON(200, o)
			})),
			web.On("POST", "/v3/maintenance/status", v3(func(r *web.Req) {
				rev := num(etcdRev(r) + 4100)
				r.JSON(200, web.O{"header", header(r), "version", "3.5.21", "dbSize", "48214016", "leader", etcdMember, "raftIndex", rev, "raftTerm", "4", "raftAppliedIndex", rev, "dbSizeInUse", "21909504"})
			})),
			web.On("POST", "/v3/cluster/member/list", v3(func(r *web.Req) {
				r.JSON(200, web.O{"header", header(r), "members", web.A{web.O{"ID", etcdMember, "name", "default", "peerURLs", web.A{"http://localhost:2380"}, "clientURLs", web.A{"http://0.0.0.0:2379"}}}})
			})),
			web.On("POST", "/v3/auth/authenticate", v3(func(r *web.Req) {
				r.Login(web.Str(r.In(), "name"), web.Str(r.In(), "password"), "etcd")
				fail(r, 400, 9, "etcdserver: authentication is not enabled")
			})),
			web.On("POST", "/v3/auth/user/list", v3(func(r *web.Req) { r.JSON(200, web.O{"header", header(r)}) })),
			web.On("POST", "/v3/lease/grant", v3(func(r *web.Req) {
				r.JSON(200, web.O{"header", header(r), "ID", "7587" + r.M.Seed.Digits("lease/"+web.RandomHex(4), 15), "TTL", pick(web.Str(r.In(), "TTL") == "", "60", event.Cut(web.Str(r.In(), "TTL"), 20))})
			})),
		}}
}
