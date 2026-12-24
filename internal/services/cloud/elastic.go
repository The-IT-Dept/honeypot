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

// index is an Elasticsearch index. The documents of the ones everybody finds are made on demand; of the source's own
// a few are kept, so that what it wrote can be read back.
type index struct {
	name string
	docs int
	size int64
	doc  func(m *identity.Machine, now time.Time, n int) web.O
	kept []web.O // whole hits
	mine bool
}

// library is what one source changed.
type library struct {
	mu   sync.Mutex
	made []*index
	gone map[string]bool
	docs int // written in all
}

const maxDocs = 50000 // from one source; after it writing is refused

var libraries = web.PerSource[library]{Max: 64}

func elasticBase(m *identity.Machine, now time.Time) []index {
	names := []string{"Priya", "Marco", "Yuki", "Elena", "Tom", "Amara", "Jonas", "Lucia", "Ravi", "Sofie", "Omar", "Hana"}
	last := []string{"Novak", "Fischer", "Tanaka", "Okafor", "Silva", "Larsen", "Moreau", "Haddad", "Kowalski", "Berg"}
	pickOf := func(l []string, label string) string { return l[m.Seed.Int(label, len(l))] }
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
			out[i].kept, out[i].size = x.kept, out[i].size+x.size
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

// add writes documents to an index of the source's own. It reports false when there is no room for more.
func (l *library) add(name string, hits []web.O, n int, size int64) bool {
	if l.docs+n > maxDocs {
		return false
	}
	i := slices.IndexFunc(l.made, func(x *index) bool { return x.name == name })
	if i < 0 {
		if len(l.made) >= 32 {
			return false
		}
		i = len(l.made)
		l.made = append(l.made, &index{name: name, mine: true})
	}
	x := l.made[i]
	l.docs += n
	x.docs += n
	x.size += size
	for _, h := range hits {
		if len(x.kept) < 4 && len(web.Compact.JSON(h)) < 4096 {
			x.kept = append(x.kept, h)
		}
	}
	return true
}

func (l *library) drop(x index) {
	if l.gone == nil {
		l.gone = map[string]bool{}
	}
	if !x.mine {
		l.gone[x.name] = true
	}
	l.made = slices.DeleteFunc(l.made, func(o *index) bool { return o.name == x.name })
}

func esSend(r *web.Req, code int, v any) {
	if _, ok := r.URL.Query()["pretty"]; ok {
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
	health := func(r *web.Req) {
		n := len(elasticBase(r.M, r.Now))
		esSend(r, 200, web.O{"cluster_name", "elasticsearch", "status", "green", "timed_out", false, "number_of_nodes", 1, "number_of_data_nodes", 1, "active_primary_shards", n, "active_shards", n, "relocating_shards", 0, "initializing_shards", 0, "unassigned_shards", 0, "unassigned_primary_shards", 0, "delayed_unassigned_shards", 0, "number_of_pending_tasks", 0, "number_of_in_flight_fetch", 0, "task_max_waiting_in_queue_millis", 0, "active_shards_percent_as_number", web.Raw("100.0")})
	}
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
		web.On("GET", "/_cat/health", func(r *web.Req) {
			head := pick(r.URL.Query().Has("v"), "epoch      timestamp cluster       status node.total node.data shards pri relo init unassign unassign.pri pending_tasks max_task_wait_time active_shards_percent\n", "")
			r.W.Send(200, "text/plain; charset=UTF-8", fmt.Sprintf("%s%d %s  elasticsearch green           1         1      4   4    0    0        0            0             0                  -                100.0%%\n", head, r.Now.Unix(), r.Now.Format("15:04:05")))
		}),
		web.On("GET", "/_cat/nodes", func(r *web.Req) {
			head := pick(r.URL.Query().Has("v"), "ip heap.percent ram.percent cpu load_1m load_5m load_15m node.role master name\n", "")
			l := box.JobOf(r.Deps, r.Sess.Src.Addr(), r.Now).Load(r.M, r.Now)
			r.W.Send(200, "text/plain; charset=UTF-8", fmt.Sprintf("%s%s 41 38 9 %.2f %.2f %.2f cdfhilmrstw * %s\n", head, r.M.PrivateIP, l[0], l[1], l[2], r.M.Hostname))
		}),
		web.On("GET", "/_cat", func(r *web.Req) {
			r.W.Send(200, "text/plain; charset=UTF-8", "=^.^=\n/_cat/allocation\n/_cat/shards\n/_cat/nodes\n/_cat/indices\n/_cat/indices/{index}\n/_cat/count\n/_cat/health\n/_cat/aliases\n")
		}),
		web.On("GET", "/_cat/{x}", func(r *web.Req) { r.W.Send(200, "text/plain; charset=UTF-8", "") }),
		web.On("GET", "/_cluster/health", health), web.On("GET", "/_cluster/health/{index}", health),
		web.On("GET", "/_cluster/settings", func(r *web.Req) { esSend(r, 200, web.O{"persistent", web.O{}, "transient", web.O{}}) }),
		web.On("PUT", "/_cluster/settings", func(r *web.Req) {
			r.Command("PUT _cluster/settings", map[string]any{"body": string(r.Body)})
			esSend(r, 200, web.O{"acknowledged", true, "persistent", web.O{}, "transient", web.O{}})
		}),
		web.On("GET", "/_cluster/state", func(r *web.Req) {
			esSend(r, 200, web.O{"cluster_name", "elasticsearch", "cluster_uuid", esID(r.M, "cluster"), "version", 412, "state_uuid", esID(r.M, "state"), "master_node", esID(r.M, "node")})
		}),
		web.On("GET", "/_cluster/stats", func(r *web.Req) {
			esSend(r, 200, web.O{"_nodes", web.O{"total", 1, "successful", 1, "failed", 0}, "cluster_name", "elasticsearch", "cluster_uuid", esID(r.M, "cluster"), "timestamp", r.Now.UnixMilli(), "status", "green"})
		}),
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
		web.On("GET,POST", "/_search/scroll", func(r *web.Req) {
			esSend(r, 200, web.O{"took", 1, "timed_out", false, "_scroll_id", web.Str(r.In(), "scroll_id"), "hits", web.O{"total", web.O{"value", 0, "relation", "eq"}, "hits", web.A{}}})
		}),
		web.On("DELETE", "/_search/scroll", func(r *web.Req) { esSend(r, 200, web.O{"succeeded", true, "num_freed", 1}) }),
		web.On("GET,POST", "/_count", lib(esCount)), web.On("GET,POST", "/{index}/_count", lib(esCount)),
		web.On("GET", "/{index}/_stats", lib(esStats)), web.On("GET", "/{index}/_mapping", lib(esDescribe)), web.On("GET", "/{index}/_settings", lib(esDescribe)),
		web.On("POST", "/{index}/_refresh", ack), web.On("PUT", "/{index}/_settings", ack), web.On("PUT", "/{index}/_mapping", ack), web.On("POST", "/{index}/_close", ack),
		web.On("POST", "/_aliases", ack), web.On("PUT", "/_template/{x}", ack), web.On("PUT", "/_index_template/{x}", ack),
		web.On("PUT,POST", "/{index}/_doc", lib(esWrite)), web.On("PUT,POST", "/{index}/{type}/{id}", lib(esWrite)), web.On("POST", "/{index}/{type}", lib(esWrite)),
		web.On("GET", "/{index}/_doc/{id}", lib(esGet)), web.On("POST", "/{index}/_delete_by_query", lib(esEmpty)),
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
			out = append(out, web.O{"health", "green", "status", "open", "index", x.name, "uuid", esID(r.M, x.name), "pri", "1", "rep", "0", "docs.count", strconv.Itoa(x.docs), "docs.deleted", "0", "store.size", s, "pri.store.size", s, "dataset.size", s})
		}
		esSend(r, 200, out)
		return
	}
	rows := [][]string{}
	if r.URL.Query().Has("v") {
		rows = append(rows, strings.Fields("health status index uuid pri rep docs.count docs.deleted store.size pri.store.size dataset.size"))
	}
	for _, x := range hit {
		s := esSize(x.size)
		rows = append(rows, []string{"green", "open", x.name, esID(r.M, x.name), "1", "0", strconv.Itoa(x.docs), "0", s, s, s})
	}
	w := make([]int, 11)
	for _, row := range rows {
		for i, c := range row {
			w[i] = max(w[i], len(c))
		}
	}
	var b strings.Builder
	for _, row := range rows {
		for i, c := range row {
			switch {
			case i == 10:
				fmt.Fprintf(&b, "%*s\n", w[i], c)
			case i < 4:
				fmt.Fprintf(&b, "%-*s ", w[i], c)
			default:
				fmt.Fprintf(&b, "%*s ", w[i], c)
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
	per, docs, size := web.O{}, 0, int64(0)
	stat := func(n int, s int64) web.O {
		return web.O{"primaries", web.O{"docs", web.O{"count", n, "deleted", 0}, "store", web.O{"size_in_bytes", s}}, "total", web.O{"docs", web.O{"count", n, "deleted", 0}, "store", web.O{"size_in_bytes", s}}}
	}
	for _, x := range hit {
		docs += x.docs
		size += x.size
		per = append(per, x.name, append(web.O{"uuid", esID(r.M, x.name), "health", "green", "status", "open"}, stat(x.docs, x.size)...))
	}
	esSend(r, 200, web.O{"_shards", web.O{"total", len(hit), "successful", len(hit), "failed", 0}, "_all", stat(docs, size), "indices", per})
}

func esDescribe(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	out := web.O{}
	for _, x := range hit {
		props := web.O{}
		var sample web.O
		if x.doc != nil {
			sample = x.doc(r.M, r.Now, 0)
		} else if len(x.kept) > 0 {
			sample, _ = x.kept[0].Get("_source").(web.O)
		}
		for i := 0; i+1 < len(sample); i += 2 {
			k, _ := sample[i].(string)
			var t any = web.O{"type", "text", "fields", web.O{"keyword", web.O{"type", "keyword", "ignore_above", 256}}}
			if _, isInt := sample[i+1].(int); isInt {
				t = web.O{"type", "long"}
			} else if k == "@timestamp" || k == "created_at" {
				t = web.O{"type", "date"}
			}
			props = append(props, k, t)
		}
		maps := web.O{"mappings", web.O{"properties", props}}
		set := web.O{"settings", web.O{"index", web.O{"creation_date", fmt.Sprint(r.M.Installed.UnixMilli()), "number_of_shards", "1", "number_of_replicas", "0", "uuid", esID(r.M, x.name), "version", web.O{"created", "8536000"}, "provided_name", x.name}}}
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

func esSearch(r *web.Req, l *library) {
	in := r.In()
	if in == nil && r.Q("source") != "" {
		in, _ = web.Parse([]byte(r.Q("source")))
	}
	d := map[string]any{"index": r.Arg("index"), "query": event.Cut(string(r.Body)+r.Q("source")+r.Q("q"), 8192)}
	r.Command("search "+r.Arg("index"), d)
	if s := web.At(in, "script_fields"); s != nil { // the remote code execution of ten years ago, still sent
		text := web.Compact.JSON(s)
		cmds := javaCommands(texts(s, 0))
		r.Log(event.Event{Kind: event.Command, Command: strings.Join(cmds, "\n"), Data: map[string]any{"script": event.Cut(text, 8192), "outcome": "refused"}, Tags: []string{"exploit"}})
		esError(r, 400, "illegal_argument_exception", "script_lang not supported [groovy]")
		return
	}
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	q := func(k string, def, hi int) int {
		if n, err := strconv.Atoi(r.Q(k)); err == nil && n >= 0 && n <= hi {
			return n
		}
		return web.Int(in, def, 0, hi, k)
	}
	size, from := min(q("size", 10, 10000), 200), q("from", 0, 10000)
	hits, total := web.A{}, 0
	for _, x := range hit {
		for n := max(from-total, 0); n < x.docs && len(hits) < size; n++ {
			switch mine := n - (x.docs - len(x.kept)); {
			case x.doc != nil && mine < 0:
				hits = append(hits, web.O{"_index", x.name, "_id", world.Token(r.M.Seed, fmt.Sprint("es/id/", x.name, n), "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_", 20), "_score", web.Raw("1.0"), "_source", x.doc(r.M, r.Now, n)})
			case x.doc == nil && n < len(x.kept):
				hits = append(hits, x.kept[n])
			case x.doc != nil:
				hits = append(hits, x.kept[mine])
			default:
				n = x.docs
			}
		}
		total += x.docs
	}
	var score any = web.Raw("1.0")
	if len(hits) == 0 {
		score = nil
	}
	o := web.O{}
	if r.Q("scroll") != "" {
		o = web.O{"_scroll_id", "FGluY2x1ZGVfY29udGV4dF91dWlkDXF1ZXJ5QW5kRmV0Y2gB" + web.RandomToken(48) + "=="}
	}
	esSend(r, 200, append(o, "took", 2+total%7, "timed_out", false, "_shards", web.O{"total", len(hit), "successful", len(hit), "skipped", 0, "failed", 0}, "hits", web.O{"total", web.O{"value", min(total, 10000), "relation", pick(total > 10000, "gte", "eq")}, "max_score", score, "hits", hits}))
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

func esCount(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	n := 0
	for _, x := range hit {
		n += x.docs
	}
	esSend(r, 200, web.O{"count", n, "_shards", web.O{"total", len(hit), "successful", len(hit), "skipped", 0, "failed", 0}})
}

func esFull(r *web.Req) {
	esError(r, 429, "es_rejected_execution_exception", "rejected execution of coordinating operation [coordinating_and_primary_bytes=53687091, replica_bytes=0, all_bytes=53687091, coordinating_operation_bytes=1048576, max_coordinating_and_primary_bytes=53687091]")
}

func esWrite(r *web.Req, l *library) {
	name, id := r.Arg("index"), r.Arg("id")
	if strings.HasPrefix(name, "_") || strings.HasPrefix(r.Arg("type"), "_") && !slices.Contains([]string{"_doc", "_create", "_update"}, r.Arg("type")) {
		r.App.Missing(r)
		return
	}
	v, err := web.Parse(r.Body)
	doc, ok := v.(web.O)
	r.Command("index "+event.Cut(name, 200), map[string]any{"document": string(r.Body)})
	if err != nil || !ok {
		esError(r, 400, "document_parsing_exception", "[1:1] failed to parse")
		return
	}
	if id == "" {
		id = web.RandomToken(20)
	}
	if !l.add(event.Cut(name, 200), []web.O{{"_index", name, "_id", event.Cut(id, 200), "_score", web.Raw("1.0"), "_source", doc}}, 1, int64(len(r.Body))+4200) {
		esFull(r)
		return
	}
	esSend(r, 201, web.O{"_index", name, "_id", event.Cut(id, 200), "_version", 1, "result", "created", "_shards", web.O{"total", 1, "successful", 1, "failed", 0}, "_seq_no", l.docs, "_primary_term", 1})
}

func esGet(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	for _, x := range hit {
		for _, h := range x.kept {
			if h.Get("_id") == r.Arg("id") {
				esSend(r, 200, web.O{"_index", x.name, "_id", h.Get("_id"), "_version", 1, "_seq_no", 0, "_primary_term", 1, "found", true, "_source", h.Get("_source")})
				return
			}
		}
	}
	esSend(r, 404, web.O{"_index", r.Arg("index"), "_id", event.Cut(r.Arg("id"), 200), "found", false})
}

// esBulk counts what is sent and drops nearly all of it.
func esBulk(r *web.Req, l *library) {
	items, failed := web.A{}, false
	var op string
	n := 0
	for line := range strings.Lines(string(r.Body)) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		v, err := web.Parse([]byte(line))
		o, _ := v.(web.O)
		if err != nil || len(o) == 0 {
			esError(r, 400, "illegal_argument_exception", fmt.Sprintf("Malformed action/metadata line [%d], expected START_OBJECT but found [VALUE_STRING]", n+1))
			return
		}
		n++
		if n > 20000 {
			break
		}
		if op == "" {
			op, _ = o[0].(string)
			name := pick(web.Str(o, op, "_index") == "", r.Arg("index"), web.Str(o, op, "_index"))
			id := pick(web.Str(o, op, "_id") == "", web.RandomToken(20), event.Cut(web.Str(o, op, "_id"), 200))
			items = append(items, web.O{op, web.O{"_index", event.Cut(name, 200), "_id", id, "_version", 1, "result", pick(op == "delete", "deleted", "created"), "_shards", web.O{"total", 1, "successful", 1, "failed", 0}, "_seq_no", l.docs, "_primary_term", 1, "status", pick(op == "delete", 200, 201)}})
			if op == "delete" {
				op = ""
			}
			continue
		}
		it, _ := items[len(items)-1].(web.O)[1].(web.O)
		if !l.add(web.Str(it, "_index"), []web.O{{"_index", web.Str(it, "_index"), "_id", web.Str(it, "_id"), "_score", web.Raw("1.0"), "_source", o}}, 1, int64(len(line))+90) {
			failed = true
			items[len(items)-1] = web.O{op, web.O{"_index", web.Str(it, "_index"), "_id", web.Str(it, "_id"), "status", 429, "error", web.O{"type", "es_rejected_execution_exception", "reason", "rejected execution of primary operation"}}}
		}
		op = ""
	}
	if n == 0 {
		esError(r, 400, "parse_exception", "request body is required")
		return
	}
	sum, _ := r.Deps.Quarantine.Put(r.Body)
	r.Log(event.Event{Kind: event.Command, Command: "bulk " + r.Arg("index"), SHA256: sum, Size: int64(len(r.Body)), Data: map[string]any{"items": len(items), "sample": event.Cut(string(r.Body), 2048)}})
	esSend(r, 200, web.O{"errors", failed, "took", 4 + len(items)/9, "items", items})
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
	if !l.add(name, nil, 0, 227) {
		esFull(r)
		return
	}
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

// esEmpty is _delete_by_query, which bots use with match_all.
func esEmpty(r *web.Req, l *library) {
	r.Command("delete by query "+event.Cut(r.Arg("index"), 200), map[string]any{"query": string(r.Body)})
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	n := 0
	for _, x := range hit {
		n += x.docs
		l.drop(x)
		l.add(x.name, nil, 0, 227)
	}
	esSend(r, 200, web.O{"took", 214, "timed_out", false, "total", n, "deleted", n, "batches", n/1000 + 1, "version_conflicts", 0, "noops", 0, "retries", web.O{"bulk", 0, "search", 0}, "throttled_millis", 0, "requests_per_second", web.Raw("-1.0"), "throttled_until_millis", 0, "failures", web.A{}})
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
	front := web.Front{Title: "Elastic", Heading: "Welcome to Elastic", Colour: "#0077cc", Login: "/internal/security/login", Headers: web.O{"kbn-xsrf", "true"}, User: "Username", Pass: "Password", Button: "Log in", Wrong: "Username or password is incorrect. Please try again.", Check: "/api/spaces/space",
		Body: web.O{"providerType", "basic", "providerName", "basic", "currentURL", "/login?next=%2F", "params", web.O{"username", "{user}", "password", "{pass}"}},
		Tabs: []web.Tab{{Name: "Spaces", Path: "/api/spaces/space"}, {Name: "Status", Path: "/api/status", At: "status.core"}}}
	return &web.App{Style: style, MaxBody: 1 << 20,
		Missing: func(r *web.Req) {
			r.JSON(404, web.O{"statusCode", 404, "error", "Not Found", "message", "Not Found"})
		},
		Routes: []web.Route{
			web.Assets("/90361/bundles/core/", []string{"*core.entry.js"}, front)[0],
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
