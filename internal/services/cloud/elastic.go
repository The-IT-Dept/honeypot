package cloud

import (
	"fmt"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/cloud/esquery"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() {
	web.Register("elasticsearch", elasticsearch) // 9200
	web.Register("kibana", kibana)               // 5601
}

const elasticVersion = "8.19.4"

// elasticPretty is Elasticsearch's ?pretty.
var elasticPretty = web.Format{Comma: ",", Colon: " : ", Indent: "  ", End: "\n"}

// index is an Elasticsearch index. The documents of the ones everybody finds are made on demand; what the source writes is
// kept, up to a point, and the rest of it only counted.
type index struct {
	name    string
	docs    int // in all, with what is only counted
	base    int // made on demand
	size    int64
	doc     func(m *identity.Machine, now time.Time, n int) web.O
	kept    []*esquery.Doc
	hidden  map[string]bool // of those made on demand, what was changed or deleted since
	mapping web.O           // as the source gave it
	seq     int
	at      time.Time // when it was made
	mine    bool
	copies  bool // it wants a replica, which a single node has nowhere to put
}

func (x *index) status() string   { return pick(x.copies, "yellow", "green") }
func (x *index) replicas() string { return pick(x.copies, "1", "0") }

// configure takes the settings of a client that matter to what is shown.
func (x *index) configure(settings any) {
	for _, at := range [][]string{{"number_of_replicas"}, {"index", "number_of_replicas"}, {"index.number_of_replicas"}} {
		if v := web.At(settings, at...); v != nil {
			x.copies = esText(v) != "0" && esText(v) != `"0"`
		}
	}
}

// library is what one source changed.
type library struct {
	mu      sync.Mutex
	made    []*index
	gone    map[string]bool
	docs    int // written in all
	bytes   int // of what is kept
	scrolls map[string]*scroll
}

const (
	maxDocs = 50000   // from one source; after it writing is refused
	maxText = 1 << 20 // of documents, kept for a source
	maxScan = 10000   // documents that a query looks at
)

var libraries = web.PerSource[library]{Max: 64}

func elasticBase(m *identity.Machine, now time.Time) []index {
	names := []string{"Priya", "Marco", "Yuki", "Elena", "Tom", "Amara", "Jonas", "Lucia", "Ravi", "Sofie", "Omar", "Hana"}
	last := []string{"Novak", "Fischer", "Tanaka", "Okafor", "Silva", "Larsen", "Moreau", "Haddad", "Kowalski", "Berg"}
	pickOf := func(l []string, label string) string { return m.Pick(label, l...) }
	staff := 300 + m.Seed.Int("es/staff", 1900)
	// The users are people of this organisation: an address anywhere else might be somebody's.
	person := func(n int) (string, string) {
		if n < len(m.Story.People) {
			p := m.Story.People[n]
			return p.Name(), p.Login + "@" + m.Domain
		}
		a, b := pickOf(names, fmt.Sprint("es/a", n)), pickOf(last, fmt.Sprint("es/b", n))
		return a + " " + b, strings.ToLower(a+"."+b) + strconv.Itoa(n) + "@" + m.Domain
	}
	bait := world.Bait(m)
	name := func(meaning string) string { return m.Story.Name(story.Index, meaning) }
	section := pickOf([]string{"operations", "safety", "network", "storage", "onboarding", "incident", "release"}, "es/book")
	l := []index{
		{name: name("users"), docs: staff, doc: func(m *identity.Machine, _ time.Time, n int) web.O {
			who, mail := person(n)
			return web.O{"name", who, "email", mail, "plan", pickOf([]string{"team", "enterprise", "trial"}, fmt.Sprint("es/plan", n)), "api_key", "sk-" + m.Seed.Hex(fmt.Sprint("es/key", n), 40), "created_at", m.Installed.Add(m.First.Sub(m.Installed) / time.Duration(staff) * time.Duration(n)).UTC().Format(time.RFC3339)}
		}},
		{name: name("deploy"), docs: 3, doc: func(_ *identity.Machine, _ time.Time, n int) web.O {
			return []web.O{{"service", "mlflow", "database_url", "postgresql://mlflow:" + bait.DBPassword + "@" + m.Story.Host("head") + ":5432/mlflow"}, {"service", "minio", "endpoint", "http://" + m.Story.Host("storage") + ":9000", "access_key", bait.S3ID, "secret_key", bait.S3Secret}, {"service", "registry", "username", "deploy", "password", bait.Registry}}[n%3]
		}},
		{name: name("documents"), docs: 12_840 + m.Seed.Int("es/rag", 290_000), doc: func(m *identity.Machine, _ time.Time, n int) web.O {
			return web.O{"doc_id", m.Seed.Hex(fmt.Sprint("es/doc", n), 16), "source", fmt.Sprintf("%s/section-%03d.md", section, n/40), "chunk", n % 40, "text", m.Story.Organisation + " " + section + " handbook, section " + strconv.Itoa(n/40) + "."}
		}},
	}
	// Requests come one in every so many seconds and have an index a month. What a request was depends on when it came,
	// never on when somebody looks.
	every := int64(20 + m.Seed.Int("es/every", 60))
	first := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	for back := range 3 {
		from, to := first.AddDate(0, -back, 0), min(first.AddDate(0, 1-back, 0).Unix(), now.Unix())
		if from.Before(m.Installed) {
			from = m.Installed
		}
		k := from.Unix()/every + 1
		if to/every <= k {
			continue
		}
		l = append(l, index{name: name("chats") + "-" + from.Format("2006.01"), docs: int(to/every - k), doc: func(m *identity.Machine, _ time.Time, n int) web.O {
			i := k + int64(n)
			of := func(what string, lo, n int) int { return lo + m.Seed.Int(fmt.Sprint("es/", what, "/", i), n) }
			_, mail := person(of("who", 0, 400) % staff)
			return web.O{"@timestamp", time.UnixMilli(i*every*1000 + int64(of("at", 0, int(every)*1000))).UTC().Format("2006-01-02T15:04:05.000Z"), "user", mail, "model", world.Served(m), "prompt_tokens", of("in", 200, 4000), "completion_tokens", of("out", 40, 900), "latency_ms", of("ms", 300, 5000), "status", 200}
		}})
	}
	for i := range l {
		l[i].base, l[i].at = l[i].docs, m.Installed
		l[i].size = int64(l[i].docs)*int64(280+m.Seed.Int("es/size/"+l[i].name, 1400)) + 9000
	}
	return l
}

// all lists the source's view, by name.
func (l *library) all(r *web.Req) []index {
	var out []index
	for _, x := range elasticBase(r.M, r.Now) {
		if !l.gone[x.name] {
			out = append(out, x)
		}
	}
	for _, x := range l.made {
		if i := slices.IndexFunc(out, func(o index) bool { return o.name == x.name }); i >= 0 {
			out[i].docs += x.docs
			out[i].kept, out[i].hidden, out[i].size, out[i].mapping, out[i].seq, out[i].copies = x.kept, x.hidden, out[i].size+x.size, x.mapping, x.seq, x.copies
		} else {
			out = append(out, *x)
		}
	}
	slices.SortFunc(out, func(a, b index) int { return strings.Compare(a.name, b.name) })
	return out
}

// pickIndices resolves a list of names and patterns. It returns the first plain name that does not exist.
func pickIndices(l []index, want string) (out []index, missing string) {
	if want == "" || want == "_all" || want == "*" {
		return l, ""
	}
	names := strings.Split(want, ",")
	for _, w := range names[:min(len(names), 32)] {
		hit := false
		for _, x := range l {
			if ok, _ := path.Match(w, x.name); ok || w == x.name {
				hit = true
				if !slices.ContainsFunc(out, func(o index) bool { return o.name == x.name }) {
					out = append(out, x)
				}
			}
		}
		if !hit && !strings.ContainsAny(w, "*?") && missing == "" {
			missing = w
		}
	}
	return out, missing
}

// own is the index that takes what the source writes, or nil when there is no room for another.
func (l *library) own(r *web.Req, name string) *index {
	for _, x := range l.made {
		if x.name == name {
			return x
		}
	}
	if len(l.made) >= 32 {
		return nil
	}
	x := &index{name: name, mine: true, copies: true, size: 227, at: r.Now}
	for _, b := range elasticBase(r.M, r.Now) { // there are documents before its own
		if b.name == name && !l.gone[name] {
			x.seq, x.copies = b.docs, false
		}
	}
	l.made = append(l.made, x)
	return x
}

func (l *library) drop(x index) {
	if l.gone == nil {
		l.gone = map[string]bool{}
	}
	if !x.mine {
		l.gone[x.name] = true
	}
	for _, d := range x.kept {
		l.bytes -= len(d.Text) + len(d.ID) + docCost
	}
	l.made = slices.DeleteFunc(l.made, func(o *index) bool { return o.name == x.name })
}

// shards counts the shards that are there and the replicas that no node has room for.
func (l *library) shards(r *web.Req) (primaries, copies int) {
	for _, x := range l.all(r) {
		primaries++
		if x.copies {
			copies++
		}
	}
	return primaries, copies
}

// esPercent is Java's way to write how much of the shards is active.
func esPercent(there, missing int) string {
	if missing == 0 {
		return "100.0"
	}
	s := strconv.FormatFloat(100*float64(there)/float64(there+missing), 'f', -1, 64)
	return s + pick(strings.Contains(s, "."), "", ".0")
}

func esSend(r *web.Req, code int, v any) {
	if _, ok := r.Query()["pretty"]; ok {
		r.Raw(code, elasticPretty.JSON(v))
		return
	}
	r.Raw(code, web.Compact.JSON(v))
}

func esError(r *web.Req, code int, typ, reason string, more ...any) {
	why := web.O{"type", typ, "reason", reason}.With(more...)
	esSend(r, code, web.O{"error", append(web.O{"root_cause", web.A{why}}, why...), "status", code})
}

func esMissing(r *web.Req, name string) {
	name = event.Cut(name, 200)
	esError(r, 404, "index_not_found_exception", "no such index ["+name+"]", "resource.type", "index_or_alias", "resource.id", name, "index_uuid", "_na_", "index", name)
}

func esID(m *identity.Machine, label string) string {
	return world.Token(m.Seed, "es/"+label, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 22)
}

// lib runs f on what the source sees, one request at a time.
func lib(f func(*web.Req, *library)) web.Handler {
	return func(r *web.Req) {
		l := libraries.For(r)
		l.mu.Lock()
		defer l.mu.Unlock()
		f(r, l)
	}
}

func elasticsearch(svc.Deps) *web.App {
	style := web.Style{Order: []string{"X-elastic-product", "*", "content-type", "content-length", "transfer-encoding"}, Fixed: map[string]string{"X-elastic-product": "Elasticsearch"}, Old: true, Quiet: true, JSON: web.Compact,
		Bad: "HTTP/1.1 400 Bad Request\r\nX-elastic-product: Elasticsearch\r\ncontent-type: application/json\r\ncontent-length: 0\r\n\r\n"}
	health := lib(func(r *web.Req, l *library) {
		n, copies := l.shards(r)
		esSend(r, 200, web.O{"cluster_name", "elasticsearch", "status", pick(copies > 0, "yellow", "green"), "timed_out", false, "number_of_nodes", 1, "number_of_data_nodes", 1, "active_primary_shards", n, "active_shards", n, "relocating_shards", 0, "initializing_shards", 0, "unassigned_shards", copies, "unassigned_primary_shards", 0, "delayed_unassigned_shards", 0, "number_of_pending_tasks", 0, "number_of_in_flight_fetch", 0, "task_max_waiting_in_queue_millis", 0, "active_shards_percent_as_number", web.Raw(esPercent(n, copies))})
	})
	nodes := func(r *web.Req) {
		id := esID(r.M, "node")
		x := telemetry.MemoryAt(r.M, r.Now)
		esSend(r, 200, web.O{"_nodes", web.O{"total", 1, "successful", 1, "failed", 0}, "cluster_name", "elasticsearch", "nodes", web.O{id, web.O{"name", r.M.Hostname, "transport_address", r.M.PrivateIP.String() + ":9300", "host", r.M.PrivateIP.String(), "ip", r.M.PrivateIP.String(), "version", elasticVersion, "build_flavor", "default", "build_type", "deb", "build_hash", "aa0a7826e719b392e7782716b323c4fb8fa3b392", "roles", web.A{"data", "ingest", "master", "ml"},
			"os", web.O{"name", "Linux", "pretty_name", "Ubuntu " + r.M.Versions.Ubuntu + " LTS", "arch", "amd64", "version", r.M.Versions.Kernel, "available_processors", r.M.CPUs, "allocated_processors", r.M.CPUs, "mem", web.O{"total_in_bytes", x.Total << 10}}, "jvm", web.O{"pid", 2211, "version", "24.0.2", "vm_name", "OpenJDK 64-Bit Server VM", "start_time_in_millis", r.M.Boot.Add(31 * time.Second).UnixMilli()}, "http", web.O{"bound_address", web.A{"[::]:9200"}, "publish_address", r.M.PrivateIP.String() + ":9200"}}}})
	}
	ack := func(r *web.Req) { esSend(r, 200, web.O{"acknowledged", true}) }
	missing := func(r *web.Req) {
		esSend(r, 400, web.O{"error", "no handler found for uri [" + event.Cut(r.RequestURI, 500) + "] and method [" + r.Method + "]"})
	}
	return &web.App{Style: style, MaxBody: 4 << 20, Missing: missing, WrongMethod: func(r *web.Req) {
		esSend(r, 405, web.O{"error", "Incorrect HTTP method for uri [" + event.Cut(r.RequestURI, 500) + "] and method [" + r.Method + "], allowed: [" + strings.ReplaceAll(r.Allowed(), ",", ", ") + "]", "status", 405})
	}, Routes: []web.Route{
		web.Icon("/favicon.ico", "elasticsearch.ico"),
		web.On("", "/_security/{path...}", missing), // with security off, nothing of it is there
		web.On("GET", "/", func(r *web.Req) {
			r.Raw(200, elasticPretty.JSON(web.O{"name", r.M.Hostname, "cluster_name", "elasticsearch", "cluster_uuid", esID(r.M, "cluster"), "version", web.O{"number", elasticVersion, "build_flavor", "default", "build_type", "deb", "build_hash", "aa0a7826e719b392e7782716b323c4fb8fa3b392", "build_date", "2025-09-16T22:06:03.940754111Z", "build_snapshot", false, "lucene_version", "9.12.2", "minimum_wire_compatibility_version", "7.17.0", "minimum_index_compatibility_version", "7.0.0"}, "tagline", "You Know, for Search"}))
		}),
		web.On("GET", "/_cat/indices", lib(esCat)), web.On("GET", "/_cat/indices/{index}", lib(esCat)),
		web.On("GET", "/_cat/health", lib(func(r *web.Req, l *library) {
			n, copies := l.shards(r)
			esColumns(r, "llllrrrrrrrrrrr", esHeaded(r, "epoch timestamp cluster status node.total node.data shards pri relo init unassign unassign.pri pending_tasks max_task_wait_time active_shards_percent",
				strconv.FormatInt(r.Now.Unix(), 10), r.Now.Format("15:04:05"), "elasticsearch", pick(copies > 0, "yellow", "green"), "1", "1", strconv.Itoa(n), strconv.Itoa(n), "0", "0", strconv.Itoa(copies), "0", "0", "-", fmt.Sprintf("%.1f%%", 100*float64(n)/float64(max(n+copies, 1)))))
		})),
		web.On("GET", "/_cat/nodes", func(r *web.Req) {
			l := box.JobOf(r.Deps, r.Sess.Src.Addr(), r.Now).Load(r.M, r.Now)
			load := func(x float64) string { return fmt.Sprintf("%.2f", x) }
			esColumns(r, "lrrrrrrlll", esHeaded(r, "ip heap.percent ram.percent cpu load_1m load_5m load_15m node.role master name", r.M.PrivateIP.String(), "41", "38", "9", load(l[0]), load(l[1]), load(l[2]), "cdfhilmrstw", "*", r.M.Hostname))
		}),
		web.On("GET", "/_cat", func(r *web.Req) {
			r.W.Send(200, "text/plain; charset=UTF-8", "=^.^=\n/_cat/allocation\n/_cat/shards\n/_cat/nodes\n/_cat/indices\n/_cat/indices/{index}\n/_cat/count\n/_cat/health\n/_cat/aliases\n")
		}),
		web.On("GET", "/_cat/count", lib(esCatCount)), web.On("GET", "/_cat/count/{index}", lib(esCatCount)),
		web.On("GET", "/_cat/{x}", func(r *web.Req) { r.W.Send(200, "text/plain; charset=UTF-8", "") }),
		web.On("GET", "/_cluster/health", health), web.On("GET", "/_cluster/health/{index}", health),
		web.On("GET", "/_cluster/settings", func(r *web.Req) { esSend(r, 200, web.O{"persistent", web.O{}, "transient", web.O{}}) }),
		web.On("PUT", "/_cluster/settings", func(r *web.Req) {
			r.Command("PUT _cluster/settings", map[string]any{"body": string(r.Body)})
			esSend(r, 200, web.O{"acknowledged", true, "persistent", web.O{}, "transient", web.O{}})
		}),
		web.On("GET", "/_cluster/state", func(r *web.Req) {
			esSend(r, 200, web.O{"cluster_name", "elasticsearch", "cluster_uuid", esID(r.M, "cluster"), "version", esVersion(r), "state_uuid", esID(r.M, "state"), "master_node", esID(r.M, "node")})
		}),
		web.On("GET", "/_cluster/stats", lib(func(r *web.Req, l *library) {
			_, copies := l.shards(r)
			esSend(r, 200, web.O{"_nodes", web.O{"total", 1, "successful", 1, "failed", 0}, "cluster_name", "elasticsearch", "cluster_uuid", esID(r.M, "cluster"), "timestamp", r.Now.UnixMilli(), "status", pick(copies > 0, "yellow", "green")})
		})),
		web.On("GET", "/_nodes", nodes), web.On("GET", "/_nodes/{x...}", nodes),
		web.On("GET", "/_stats", lib(esStats)), web.On("GET", "/_aliases", lib(esDescribe)), web.On("GET", "/_mapping", lib(esDescribe)), web.On("GET", "/_settings", lib(esDescribe)),
		web.On("GET", "/_license", func(r *web.Req) {
			esSend(r, 200, web.O{"license", web.O{"status", "active", "uid", r.M.Seed.UUID("es/licence"), "type", "basic", "issue_date", r.M.Installed.UTC().Format("2006-01-02T15:04:05.000Z"), "issued_to", "elasticsearch", "issuer", "elasticsearch", "start_date_in_millis", -1}})
		}),
		web.On("GET", "/_xpack", func(r *web.Req) {
			esSend(r, 200, web.O{"license", web.O{"type", "basic", "mode", "basic", "status", "active"}, "features", web.O{"security", web.O{"available", true, "enabled", false}}, "tagline", "You know, for X"})
		}),
		web.On("GET", "/_snapshot", func(r *web.Req) { esSend(r, 200, web.O{}) }), web.On("GET", "/_snapshot/{x...}", func(r *web.Req) { esSend(r, 200, web.O{}) }),
		web.On("PUT,POST", "/_snapshot/{x...}", func(r *web.Req) {
			r.Command("PUT _snapshot/"+event.Cut(r.Arg("x"), 200), map[string]any{"body": string(r.Body)})
			esError(r, 500, "repository_exception", "["+event.Cut(r.Arg("x"), 100)+"] location doesn't match any of the locations specified by path.repo because this setting is empty")
		}),
		web.On("POST,PUT", "/_bulk", lib(esBulk)), web.On("POST,PUT", "/{index}/_bulk", lib(esBulk)), web.On("POST,PUT", "/{index}/{type}/_bulk", lib(esBulk)),
		web.On("GET,POST", "/_search", lib(esSearch)), web.On("GET,POST", "/{index}/_search", lib(esSearch)), web.On("GET,POST", "/{index}/{type}/_search", lib(esSearch)),
		web.On("GET,POST", "/_search/scroll", lib(esScroll)), web.On("GET,POST", "/_search/scroll/{scroll}", lib(esScroll)), web.On("POST", "/_sql", lib(esSQL)),
		web.On("DELETE", "/_search/scroll", func(r *web.Req) { esSend(r, 200, web.O{"succeeded", true, "num_freed", 1}) }),
		web.On("GET,POST", "/_count", lib(esCount)), web.On("GET,POST", "/{index}/_count", lib(esCount)),
		web.On("GET", "/{index}/_stats", lib(esStats)), web.On("GET", "/{index}/_mapping", lib(esDescribe)), web.On("GET", "/{index}/_settings", lib(esDescribe)),
		web.On("POST", "/{index}/_refresh", ack), web.On("PUT", "/{index}/_settings", lib(esSettings)), web.On("PUT,POST", "/{index}/_mapping", lib(esMapping)), web.On("POST", "/{index}/_close", ack),
		web.On("POST", "/_aliases", ack), web.On("PUT", "/_template/{x}", ack), web.On("PUT", "/_index_template/{x}", ack),
		web.On("GET", "/{index}/_doc/{id}", lib(esGet)), web.On("GET", "/{index}/_source/{id}", lib(esGet)), web.On("DELETE", "/{index}/_doc/{id}", lib(esRemove)), web.On("POST", "/{index}/_update/{id}", lib(esUpdate)), web.On("POST", "/{index}/_delete_by_query", lib(esByQuery)), web.On("POST", "/{index}/_update_by_query", lib(esByQuery)),
		web.On("GET,POST", "/_mget", lib(esMany)), web.On("GET,POST", "/{index}/_mget", lib(esMany)),
		web.On("PUT,POST", "/{index}/_doc", lib(esWrite)), web.On("PUT,POST", "/{index}/{type}/{id}", lib(esWrite)), web.On("POST", "/{index}/{type}", lib(esWrite)),
		web.On("GET", "/{index}", lib(esDescribe)), web.On("PUT", "/{index}", lib(esCreate)), web.On("DELETE", "/{index}", lib(esDelete)),
	}}
}

// size prints bytes the way _cat does.
func esSize(n int64) string {
	v := float64(n)
	for _, u := range []string{"b", "kb", "mb"} {
		if v < 1024 {
			return strings.TrimSuffix(strconv.FormatFloat(v, 'f', 1, 64), ".0") + u
		}
		v /= 1024
	}
	return strings.TrimSuffix(strconv.FormatFloat(v, 'f', 1, 64), ".0") + "gb"
}

// indices resolves the request's index names, answering the request when one is missing.
func (l *library) indices(r *web.Req) ([]index, bool) {
	name := r.Arg("index")
	if strings.HasPrefix(name, "_") && name != "_all" {
		esError(r, 400, "invalid_index_name_exception", "Invalid index name ["+event.Cut(name, 200)+"], must not start with '_', '-', or '+'", "index_uuid", "_na_", "index", event.Cut(name, 200))
		return nil, false
	}
	hit, missing := pickIndices(l.all(r), name)
	if missing != "" && r.Q("ignore_unavailable") != "true" {
		esMissing(r, missing)
		return nil, false
	}
	return hit, true
}

func esCat(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	if r.Q("format") == "json" {
		out := web.A{}
		for _, x := range hit {
			s := esSize(x.size)
			out = append(out, web.O{"health", x.status(), "status", "open", "index", x.name, "uuid", esID(r.M, x.name), "pri", "1", "rep", x.replicas(), "docs.count", strconv.Itoa(x.docs), "docs.deleted", "0", "store.size", s, "pri.store.size", s, "dataset.size", s})
		}
		esSend(r, 200, out)
		return
	}
	rows := esHeaded(r, "health status index uuid pri rep docs.count docs.deleted store.size pri.store.size dataset.size")
	for _, x := range hit {
		s := esSize(x.size)
		rows = append(rows, []string{x.status(), "open", x.name, esID(r.M, x.name), "1", x.replicas(), strconv.Itoa(x.docs), "0", s, s, s})
	}
	esColumns(r, "llllrrrrrrr", rows)
}

// esHeaded starts a table with its heading, if the client wants one, and a row.
func esHeaded(r *web.Req, heading string, row ...string) (rows [][]string) {
	if r.Query().Has("v") {
		rows = append(rows, strings.Fields(heading))
	}
	if row != nil {
		rows = append(rows, row)
	}
	return rows
}

// esColumns writes what /_cat shows. The columns are as wide as what is in them; the heading counts only where it is asked for.
func esColumns(r *web.Req, align string, rows [][]string) {
	w := make([]int, len(align))
	for _, row := range rows {
		for i, c := range row {
			w[i] = max(w[i], len(c))
		}
	}
	var b strings.Builder
	for _, row := range rows {
		for i, c := range row {
			end := pick(i == len(row)-1, "\n", " ")
			switch {
			case align[i] == 'r':
				fmt.Fprintf(&b, "%*s%s", w[i], c, end)
			case end == "\n":
				b.WriteString(c + end)
			default:
				fmt.Fprintf(&b, "%-*s%s", w[i], c, end)
			}
		}
	}
	r.W.Send(200, "text/plain; charset=UTF-8", b.String())
}

func esStats(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	per, docs, size, copies := web.O{}, 0, int64(0), 0
	stat := func(n int, s int64) web.O {
		return web.O{"primaries", web.O{"docs", web.O{"count", n, "deleted", 0}, "store", web.O{"size_in_bytes", s}}, "total", web.O{"docs", web.O{"count", n, "deleted", 0}, "store", web.O{"size_in_bytes", s}}}
	}
	for _, x := range hit {
		docs += x.docs
		size += x.size
		if x.copies {
			copies++
		}
		per = append(per, x.name, append(web.O{"uuid", esID(r.M, x.name), "health", x.status(), "status", "open"}, stat(x.docs, x.size)...))
	}
	esSend(r, 200, web.O{"_shards", web.O{"total", len(hit) + copies, "successful", len(hit), "failed", 0}, "_all", stat(docs, size), "indices", per})
}

func esDescribe(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	out := web.O{}
	for _, x := range hit {
		props := x.properties(r)
		maps := web.O{"mappings", web.O{}}
		if len(props) > 0 {
			maps = web.O{"mappings", web.O{"properties", props}}
		}
		set := web.O{"settings", web.O{"index", web.O{"creation_date", fmt.Sprint(x.at.UnixMilli()), "number_of_shards", "1", "number_of_replicas", x.replicas(), "uuid", esID(r.M, x.name), "version", web.O{"created", "8536000"}, "provided_name", x.name}}}
		switch p := r.URL.Path; {
		case strings.HasSuffix(p, "_mapping"):
			out = append(out, x.name, maps)
		case strings.HasSuffix(p, "_settings"):
			out = append(out, x.name, set)
		case strings.HasSuffix(p, "_aliases"):
			out = append(out, x.name, web.O{"aliases", web.O{}})
		default:
			out = append(out, x.name, append(append(web.O{"aliases", web.O{}}, maps...), set...))
		}
	}
	esSend(r, 200, out)
}

// texts joins the strings in a JSON value.
func texts(v any, depth int) string {
	var b strings.Builder
	if depth > 16 {
		return ""
	}
	switch v := v.(type) {
	case string:
		return v + "\n"
	case []any:
		for _, x := range v {
			b.WriteString(texts(x, depth+1))
		}
	case web.O:
		for i := 1; i < len(v); i += 2 {
			b.WriteString(texts(v[i], depth+1))
		}
	case map[string]any:
		for _, x := range v {
			b.WriteString(texts(x, depth+1))
		}
	}
	return b.String()
}

func esFull(r *web.Req) {
	esError(r, 429, "es_rejected_execution_exception", "rejected execution of coordinating operation [coordinating_and_primary_bytes=53687091, replica_bytes=0, all_bytes=53687091, coordinating_operation_bytes=1048576, max_coordinating_and_primary_bytes=53687091]")
}

func esCreate(r *web.Req, l *library) {
	name := event.Cut(r.Arg("index"), 200)
	r.Command("create index "+name, map[string]any{"body": string(r.Body)})
	if strings.HasPrefix(name, "_") || strings.ToLower(name) != name {
		esError(r, 400, "invalid_index_name_exception", "Invalid index name ["+name+"], must be lowercase", "index_uuid", "_na_", "index", name)
		return
	}
	if slices.ContainsFunc(l.all(r), func(x index) bool { return x.name == name }) {
		esError(r, 400, "resource_already_exists_exception", "index ["+name+"/"+esID(r.M, name)+"] already exists", "index_uuid", esID(r.M, name), "index", name)
		return
	}
	x := l.own(r, name)
	if x == nil {
		esFull(r)
		return
	}
	v, _ := web.Parse(r.Body)
	x.describe(web.At(v, "mappings"))
	x.configure(web.At(v, "settings"))
	esSend(r, 200, web.O{"acknowledged", true, "shards_acknowledged", true, "index", name})
}

func esDelete(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	r.Log(event.Event{Kind: event.Command, Command: "delete index " + event.Cut(r.Arg("index"), 200), Data: map[string]any{"indices": len(hit)}, Tags: []string{"wiper"}})
	if !ok {
		return
	}
	r.Sess.Tag("wiper")
	for _, x := range hit {
		l.drop(x)
	}
	esSend(r, 200, web.O{"acknowledged", true})
}

func kibana(d svc.Deps) *web.App {
	es := elasticsearch(d)
	style := web.Node
	style.Order = append([]string{"x-content-type-options", "referrer-policy", "permissions-policy", "cross-origin-opener-policy", "content-security-policy", "kbn-name", "kbn-license-sig"}, "*", "content-type", "cache-control", "content-length", "Date", "Connection", "Keep-Alive", "Transfer-Encoding")
	style.Fixed = map[string]string{"x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin", "permissions-policy": "camera=(), display-capture=(), fullscreen=(self), geolocation=(), microphone=(), web-share=()", "cross-origin-opener-policy": "same-origin",
		"content-security-policy": "script-src 'report-sample' 'self'; worker-src 'report-sample' 'self' blob:; style-src 'report-sample' 'self' 'unsafe-inline'", "kbn-name": d.Machine.Hostname, "kbn-license-sig": d.Machine.Seed.Hex("kibana/licence", 64), "cache-control": "private, no-cache, no-store, must-revalidate"}
	app := func(r *web.Req) {
		meta := strings.NewReplacer(`"`, "&quot;", "&", "&amp;").Replace(web.Compact.JSON(web.O{"version", elasticVersion, "buildNumber", 90361, "branch", "8.19", "serverBasePath", "", "env", web.O{"mode", web.O{"name", "production", "dev", false, "prod", true}}, "clusterInfo", web.O{"cluster_uuid", esID(r.M, "cluster"), "cluster_name", "elasticsearch", "cluster_version", elasticVersion}}))
		r.HTML(200, `<!DOCTYPE html><html lang="en"><head><meta charSet="utf-8"/><meta http-equiv="X-UA-Compatible" content="IE=edge,chrome=1"/><meta name="viewport" content="width=device-width"/><title>Elastic</title></head><body><kbn-csp data="{&quot;strictCsp&quot;:false}"></kbn-csp><kbn-injected-metadata data="`+meta+`"></kbn-injected-metadata><div class="kbnWelcomeView" id="kbn_loading_message" style="display:none" data-test-subj="kbnLoadingMessage"><div class="kbnWelcomeText" data-error-message="Elastic did not load properly. Check the server output for more information.">Loading Elastic</div></div><script src="/90361/bundles/core/core.entry.js"></script></body></html>`)
	}
	return &web.App{Front: "kibana/" + elasticVersion, Style: style, MaxBody: 1 << 20,
		Missing: func(r *web.Req) {
			r.JSON(404, web.O{"statusCode", 404, "error", "Not Found", "message", "Not Found"})
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) { r.Redirect(302, "/app/home") }), web.On("GET", "/app/{x...}", app), web.On("GET", "/login", func(r *web.Req) { r.Redirect(302, "/app/home") }), web.On("GET", "/spaces/enter", func(r *web.Req) { r.Redirect(302, "/app/home") }),
			web.On("GET", "/api/status", func(r *web.Req) {
				ok := web.O{"level", "available", "summary", "All services and plugins are available"}
				r.JSON(200, web.O{"name", r.M.Hostname, "uuid", r.M.Seed.UUID("kibana"), "version", web.O{"number", elasticVersion, "build_hash", r.M.Story.Release("kibana").Commit, "build_number", 90361, "build_snapshot", false, "build_flavor", "traditional", "build_date", "2025-09-17T00:21:51.000Z"}, "status", web.O{"overall", ok, "core", web.O{"elasticsearch", web.O{"level", "available", "summary", "Elasticsearch is available"}, "savedObjects", web.O{"level", "available", "summary", "SavedObjects service has completed migrations and is available"}}},
					"metrics", web.O{"last_updated", r.Now.Add(-2 * time.Second).Format("2006-01-02T15:04:05.000Z"), "collection_interval_in_millis", 5000, "process", web.O{"pid", world.PIDOf(r.M, "kibana"), "uptime_in_millis", r.Now.Sub(r.M.Boot).Milliseconds() - 48211}}})
			}),
			web.On("GET", "/api/features", func(r *web.Req) { r.JSON(200, web.A{}) }),
			web.On("GET", "/api/spaces/space", func(r *web.Req) {
				r.JSON(200, web.A{web.O{"id", "default", "name", "Default", "description", "This is your default space!", "color", "#00bfb3", "disabledFeatures", web.A{}, "_reserved", true}})
			}),
			web.On("GET", "/api/saved_objects/_find", func(r *web.Req) {
				r.JSON(200, web.O{"page", 1, "per_page", 20, "total", 0, "saved_objects", web.A{}})
			}),
			web.On("POST", "/internal/security/login", func(r *web.Req) {
				if !r.Login(web.Str(r.In(), "params", "username"), web.Str(r.In(), "params", "password"), "kibana", "elastic") {
					r.JSON(401, web.O{"statusCode", 401, "error", "Unauthorized", "message", "Unauthorized"})
					return
				}
				r.JSON(200, web.O{"location", "/app/home"})
			}),
			web.On("POST", "/api/console/proxy", func(r *web.Req) { // the developer console, a way through to Elasticsearch
				p, q, _ := strings.Cut(r.Q("path"), "?")
				in := *r
				in.Request = r.WithContext(r.Context())
				u := *r.URL
				u.RawQuery = q
				in.URL = &u
				if m := strings.ToUpper(r.Q("method")); m != "" && len(m) < 10 {
					in.Method = m
				}
				es.Handle(&in, "/"+strings.TrimPrefix(p, "/"))
			}),
		}}
}

// esSettings is PUT /INDEX/_settings, with which people on a single node turn the replicas off.
func esSettings(r *web.Req, l *library) {
	r.Command("PUT "+r.URL.Path, map[string]any{"body": string(r.Body)})
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	v := r.In()
	for _, x := range hit {
		if y := l.own(r, x.name); y != nil {
			y.configure(v)
			y.configure(web.At(v, "settings"))
		}
	}
	esSend(r, 200, web.O{"acknowledged", true})
}

// esVersion counts what changed in the cluster: a mapping that grew, a shard that moved, an index made.
func esVersion(r *web.Req) int64 {
	return 60 + int64(r.M.Seed.Int("es/state", 900)) + r.M.Story.Counter("es/state", 1.0/5200, r.Now)
}
