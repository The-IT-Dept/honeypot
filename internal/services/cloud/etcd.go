package cloud

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func init() { web.Register("etcd", etcd) } // 2379

// etcd's own numbers for a node with default settings.
const (
	etcdMember  = "10276657743932975437"
	etcdCluster = "14841639068965178418"
	etcdTerm    = 4
	etcdVersion = "3.5.21"
)

type etcdKey struct {
	key, value   string
	created, mod int64
	version      int64
	lease        uint64
}

// etcdNotes is what one source wrote.
type etcdNotes struct {
	mu   sync.Mutex
	made map[string]etcdKey
	gone map[string]bool
	n    int64 // writes
	size int
	// What etcdctl can set besides keys.
	leases map[uint64]etcdLease
	users  map[string]string
	roles  []string
	auth   int64 // changes of the users and roles
	locked bool  // nothing without a user any more
}

// pb is one length-delimited field of a protocol buffer.
func pb(field int, b string) string {
	h := binary.AppendUvarint(nil, uint64(field<<3|2)) //nolint:gosec // a number of ours
	return string(binary.AppendUvarint(h, uint64(len(b)))) + b
}

// etcdBase is the cluster's state as the API server stores it.
func etcdBase(v cluster.View) []etcdKey {
	var l []etcdKey
	for i, x := range cluster.Resources() {
		if x.Group == cluster.Measured || x.Name == "componentstatuses" || x.Group == "events.k8s.io" { // nowhere, or there already
			continue
		}
		for j, k := range v.All(x, "") {
			dir := x.Name
			if etcdDirs[dir] != "" {
				dir = etcdDirs[dir]
			}
			key := "/registry/" + dir
			if k.NS != "" {
				key += "/" + k.NS
			}
			rev := int64(300+40*i+j) + int64(v.Machine.Seed.Int("etcd/begun", 900))
			mod, version := rev, int64(1)
			if x.Name == "leases" { // renewed every ten seconds, and by far the most of what a quiet cluster writes
				ago := time.Duration((int(v.Now.Unix())+3*j)%10) * time.Second
				mod = max(rev, cluster.Rev(v.Machine, v.Now.Add(-ago)))
				version = 1 + int64(v.Now.Sub(v.Machine.Installed)/(10*time.Second))
			}
			l = append(l, etcdKey{key + "/" + k.Name, etcdValue(x, k), rev, mod, version, 0})
		}
	}
	return l
}

// etcdValue is an object as the API server stores it: in protobuf, but for the kinds of the servers that are built on it.
func etcdValue(x resource, k kobj) string {
	if strings.HasPrefix(x.Group, "api") {
		return web.Compact.JSON(k.Obj) + "\n"
	}
	return kubeStored(x.API(), x.Kind, k.Obj)
}

// etcdLast is what etcdBase said last: it takes some milliseconds, and a scan asks a hundred times in a second.
var etcdLast struct {
	sync.Mutex
	of   string
	keys []etcdKey
}

func etcdNow(r *web.Req) []etcdKey {
	v := view(r)
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%p %d %q", v.Machine, v.Now.Unix(), v.Did.Gone)
	for _, o := range v.Did.Made { // all of it: what one source wrote is not for another that wrote nearly the same
		_, _ = fmt.Fprintf(h, " %q %d %d %d %q", o.Key(), o.At, o.Done, o.Exit, o.Body)
	}
	of := string(h.Sum(nil))
	etcdLast.Lock()
	last, l := etcdLast.of, etcdLast.keys
	etcdLast.Unlock()
	if last == of {
		return l
	}
	budget.Work(r.Context(), time.Minute, func(context.Context) { l = etcdBase(v) }) // nobody waits for another's
	etcdLast.Lock()
	defer etcdLast.Unlock()
	etcdLast.of, etcdLast.keys = of, l
	return l
}

// all is what the source sees, in order.
func (n *etcdNotes) all(r *web.Req) []etcdKey {
	now := etcdNow(r)
	n.mu.Lock()
	defer n.mu.Unlock()
	var l []etcdKey
	for _, k := range now {
		if _, ok := n.made[k.key]; !ok && !n.gone[k.key] {
			l = append(l, k)
		}
	}
	for _, k := range n.made {
		if t, ok := n.leases[k.lease]; k.lease == 0 || ok && r.Now.Before(t.end) {
			l = append(l, k)
		}
	}
	slices.SortFunc(l, func(a, b etcdKey) int { return strings.Compare(a.key, b.key) })
	return l
}

// within is what the source sees of the keys from k up to end: only k if there is no end, and all after it if that is 0.
func (n *etcdNotes) within(r *web.Req, k, end string) (l []etcdKey) {
	for _, x := range n.all(r) {
		if x.key == k || end != "" && x.key >= k && (end == "\x00" || x.key < end) {
			l = append(l, x)
		}
	}
	return l
}

// put writes a key. old is what it was, with version 0 if it was not there.
func (n *etcdNotes) put(r *web.Req, key, value string, lease uint64) (old etcdKey, rev int64, ok bool) {
	if l := n.within(r, key, ""); len(l) > 0 {
		old = l[0]
	}
	kept := etcdPut(r, key, value)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.made == nil {
		n.made, n.gone = map[string]etcdKey{}, map[string]bool{}
	}
	if kept { // the cluster has it
		n.n++
		return old, etcdRev(r) + n.n, true
	}
	was := n.made[key]
	size := n.size + len(key) + len(value) - len(was.key) - len(was.value)
	if len(n.made) >= 256 || size > 256<<10 {
		return old, 0, false
	}
	n.n++
	rev = etcdRev(r) + n.n
	k := etcdKey{key: key, value: value, created: rev, mod: rev, version: old.version + 1, lease: lease}
	if old.version > 0 {
		k.created = old.created
	}
	n.size, n.made[key] = size, k
	return old, rev, true
}

// rev is the revision of the source's view of the store.
func (n *etcdNotes) rev(r *web.Req) int64 {
	n.mu.Lock()
	defer n.mu.Unlock()
	return etcdRev(r) + n.n
}

func (n *etcdNotes) del(r *web.Req, keys []etcdKey) {
	keys = slices.DeleteFunc(slices.Clone(keys), func(k etcdKey) bool { return etcdDelete(r, k.key) })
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

func etcdRev(r *web.Req) int64 { return cluster.Rev(world.Home(r.M), r.Now) }

func etcd(svc.Deps) *web.App {
	notes := &web.PerSource[etcdNotes]{Max: 64}
	header := func(r *web.Req) web.O {
		return web.O{"cluster_id", etcdCluster, "member_id", etcdMember, "revision", fmt.Sprint(notes.For(r).rev(r)), "raft_term", fmt.Sprint(etcdTerm)}
	}
	fail := func(r *web.Req, code, grpc int, msg string) {
		r.JSON(code, web.O{"error", msg, "code", grpc, "message", msg})
	}
	key := func(r *web.Req, name string) string {
		b, _ := base64.StdEncoding.DecodeString(web.Str(r.In(), name))
		return string(b)
	}
	within := func(r *web.Req) (l []etcdKey, k string) {
		k = key(r, "key")
		return notes.For(r).within(r, k, key(r, "range_end")), k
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
			_, rev, ok := n.put(r, p, v, 0)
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
			n.del(r, under)
			r.JSON(200, web.O{"action", "delete", "node", web.O{"key", p, "modifiedIndex", etcdRev(r), "createdIndex", under[0].created}})
		}
	}
	style := web.GoHTTP
	style.JSON = web.Go
	return &web.App{Style: style, MaxBody: 1 << 20, GRPC: etcdMethods(notes),
		Headers: [][2]string{{"Access-Control-Allow-Headers", "accept, content-type, authorization"}, {"Access-Control-Allow-Methods", "POST, GET, OPTIONS, PUT, DELETE"}, {"Access-Control-Allow-Origin", "*"}},
		Missing: func(r *web.Req) {
			r.Text(404, pick(strings.HasPrefix(r.URL.Path, "/v3/"), "Not Found\n", "404 page not found\n"))
		},
		WrongMethod: func(r *web.Req) { r.Text(405, "Method Not Allowed\n") },
		Routes: []web.Route{
			web.On("GET", "/version", func(r *web.Req) { r.JSON(200, web.O{"etcdserver", etcdVersion, "etcdcluster", "3.5.0"}) }),
			web.On("GET", "/health", func(r *web.Req) { r.Text(200, `{"health":"true","reason":""}`) }),
			web.On("GET", "/metrics", func(r *web.Req) {
				r.Metrics(etcdMetrics(r, notes.For(r)))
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
				if _, _, ok := notes.For(r).put(r, k, v, 0); !ok {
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
					notes.For(r).del(r, l)
					o = web.O{"header", header(r), "deleted", fmt.Sprint(len(l))}
				}
				r.JSON(200, o)
			})),
			web.On("POST", "/v3/maintenance/status", v3(func(r *web.Req) {
				n := notes.For(r)
				rev, all, used := num(n.rev(r)+4100), etcdSize(r), len(n.file(r))
				r.JSON(200, web.O{"header", header(r), "version", etcdVersion, "dbSize", fmt.Sprint(max(all, used)), "leader", etcdMember, "raftIndex", rev, "raftTerm", fmt.Sprint(etcdTerm), "raftAppliedIndex", rev, "dbSizeInUse", fmt.Sprint(used)})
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
