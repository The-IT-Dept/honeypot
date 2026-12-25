package cloud

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/story"
)

// TestElasticKeeps writes, changes and deletes documents, and finds what is left.
func TestElasticKeeps(t *testing.T) {
	c := webtest.New(t, "elasticsearch")
	do := func(code int, method, path, in string, want ...string) string {
		t.Helper()
		res, b := c.Do(method, path, in)
		if res.StatusCode != code {
			t.Errorf("%s %s: %d %s", method, path, res.StatusCode, b)
		}
		has(t, method+" "+path, b, want...)
		return b
	}
	do(201, "PUT", "/x/_doc/1", `{"s":"hello world","n":5}`, `"result":"created"`, `"_version":1`, `"_seq_no":0`)
	do(201, "PUT", "/x/_doc/2", `{"s":"bye world","n":7,"at":"2026-01-02"}`, `"_seq_no":1`)
	do(200, "POST", "/x/_update/1", `{"doc":{"n":6}}`, `"result":"updated"`, `"_version":2`)
	do(200, "POST", "/x/_update/1", `{"doc":{"n":6}}`, `"result":"noop"`)
	do(200, "POST", "/x/_update/1", `{"script":{"source":"ctx._source.n += params.by; ctx._source.tag = 'a'","params":{"by":2}}}`, `"_version":3`)
	do(200, "GET", "/x/_doc/1", "", `"_version":3`, `"_source":{"s":"hello world","n":8,"tag":"a"}`)
	do(404, "POST", "/x/_update/9", `{"doc":{"n":6}}`, "[9]: document missing")
	do(409, "PUT", "/x/_create/1", `{}`, "document already exists (current version [3])")
	do(200, "GET", "/x/_mapping", "", `"n":{"type":"long"}`, `"at":{"type":"date"}`, `"s":{"type":"text","fields":{"keyword"`)
	do(404, "DELETE", "/x/_doc/9", "", `"result":"not_found"`)
	b := do(200, "POST", "/_bulk", `{"delete":{"_index":"x","_id":"9"}}`+"\n"+`{"index":{"_index":"x","_id":"3"}}`+"\n"+`{"s":"three"}`+"\n"+`{"update":{"_index":"x","_id":"3"}}`+"\n"+`{"doc":{"n":1}}`+"\n"+`{"create":{"_index":"x","_id":"3"}}`+"\n{}\n",
		`"result":"not_found"`, `"status":404`, `"result":"updated"`, `"_version":2`, `"status":409`, `"errors":true`)
	lacks(t, "bulk", b, "root_cause")
	do(200, "GET", "/x/_mget", `{"ids":["3","9"]}`, `"n":1`, `"found":false`)
	do(200, "DELETE", "/x/_doc/3", "", `"result":"deleted"`, `"_version":3`)
	do(200, "GET", "/x/_count", "", `"count":2`)
	do(200, "POST", "/x/_delete_by_query", `{"query":{"term":{"n":7}}}`, `"deleted":1`)
	do(200, "GET", "/_cat/count/x", "", " 1\n")
	do(404, "GET", "/x/_doc/2", "", `"found":false`)

	// An index of its own wants a replica, for which a single node has no room; the ones that were there do without.
	do(200, "GET", "/_cat/indices/x", "", "yellow open x ", " 1 1 1 0 ")
	do(200, "GET", "/_cluster/health", "", `"status":"yellow"`, `"unassigned_shards":1`)
	do(200, "GET", "/_cat/health?v", "", "epoch      timestamp cluster       status node.total", " elasticsearch yellow          1         1 ")
	do(201, "PUT", "/x/_doc/8", `{}`, `"_shards":{"total":2,"successful":1,"failed":0}`)
	do(200, "PUT", "/x/_settings", `{"index":{"number_of_replicas":0}}`)
	do(200, "GET", "/_cat/indices/x", "", "green open x ", " 1 0 2 0 ")
	do(200, "GET", "/_cat/health", "", " elasticsearch green 1 1 ", " 0 0 0 0 0 - 100.0%\n")
	do(200, "PUT", "/y", `{"settings":{"number_of_replicas":"0"}}`)
	do(200, "GET", "/y/_settings", "", `"number_of_replicas":"0"`)
	do(200, "GET", "/_cluster/health", "", `"status":"green"`, `"active_shards_percent_as_number":100.0`)
	do(200, "DELETE", "/x/_doc/8", "")

	// A document that was there before anybody came can be opened, changed and deleted too.
	users := c.Deps.Machine.Story.Name(story.Index, "users")
	first := func() any { return web.At(c.JSON(200, "GET", "/"+users+"/_search?size=1", ""), "hits", "hits", "0") }
	id := web.Str(first(), "_id")
	total := web.Int(c.JSON(200, "GET", "/"+users+"/_count", ""), 0, 0, 1<<30, "count")
	do(200, "GET", "/"+users+"/_doc/"+id, "", `"email"`)
	do(200, "POST", "/"+users+"/_update/"+id, `{"doc":{"plan":"mine"}}`, `"_version":2`)
	do(200, "GET", "/"+users+"/_doc/"+id, "", `"plan":"mine"`, `"email"`)
	do(200, "GET", "/"+users+"/_count", "", fmt.Sprintf(`"count":%d,`, total))
	do(200, "DELETE", "/"+users+"/_doc/"+id, "")
	do(200, "GET", "/"+users+"/_count", "", fmt.Sprintf(`"count":%d,`, total-1))
	if web.Str(first(), "_id") == id {
		t.Error("it was deleted")
	}
}

// TestElasticSearches asks what clients ask.
func TestElasticSearches(t *testing.T) {
	c := webtest.New(t, "elasticsearch")
	c.JSON(200, "POST", "/_bulk", `{"index":{"_index":"x","_id":"1"}}`+"\n"+`{"s":"hello world","n":5}`+"\n"+`{"index":{"_index":"x","_id":"2"}}`+"\n"+`{"s":"bye world","n":7}`+"\n")
	ids := func(v any) (out string) {
		for _, h := range web.List(v, "hits", "hits") {
			out += web.Str(h, "_id")
		}
		return out
	}
	for q, want := range map[string]string{"q=hello": "1", "q=n:%5B6+TO+*%5D": "2", "q=s:world+AND+NOT+hello": "2", "q=nothing": "", "sort=n:desc": "21"} {
		if got := ids(c.JSON(200, "GET", "/x/_search?"+q, "")); got != want {
			t.Errorf("%s found %q", q, got)
		}
	}
	v := c.JSON(200, "GET", "/x/_search", `{"query":{"match":{"s":"hello"}},"aggs":{"n":{"avg":{"field":"n"}},"w":{"terms":{"field":"s.keyword"}}}}`)
	if s := fmt.Sprint(web.At(v, "hits", "max_score")); !strings.HasPrefix(s, "0.693147") {
		t.Errorf("score %s", s)
	}
	if web.Str(v, "aggregations", "w", "buckets", "0", "key") != "hello world" || fmt.Sprint(web.At(v, "aggregations", "n", "value")) != "5" {
		t.Errorf("%v", v)
	}
	_, b := c.Do("GET", "/x/_search", `{"query":{"range":{"n":{"gte":6}}},"_source":["n"]}`)
	has(t, "range", b, `"_id":"2","_score":1.0,"_source":{"n":7}`)
	_, b = c.Do("GET", "/x/_search", `{"query":{"nope":{}}}`)
	has(t, "unknown", b, "unknown query [nope]")
	_, b = c.Do("GET", "/x/_search", `{"size":0,"aggs":{"n":{"terms":{"field":"s"}}}}`)
	has(t, "fielddata", b, "Fielddata is disabled on [s] in [x]")
	_, b = c.Do("GET", "/x/_search", `{"from":9999,"size":10}`)
	has(t, "window", b, "but was [10009]")

	_, b = c.Do("POST", "/_sql?format=txt", `{"query":"SELECT s, n FROM x WHERE n > 5 ORDER BY n LIMIT 3"}`)
	if want := "       s       |       n       \n---------------+---------------\nbye world      |7              \n"; b != want {
		t.Errorf("%q", b)
	}
	c.JSON(400, "POST", "/_sql", `{"query":"nonsense"}`)

	// Whoever takes everything reads on with a scroll until there is no more.
	users := c.Deps.Machine.Story.Name(story.Index, "users")
	v = c.JSON(200, "POST", "/"+users+"/_search?scroll=1m&size=500", `{"sort":["_doc"]}`)
	total, seen := web.Int(v, 0, 0, 1<<30, "hits", "total", "value"), map[string]bool{}
	for len(web.List(v, "hits", "hits")) > 0 {
		for _, h := range web.List(v, "hits", "hits") {
			seen[web.Str(h, "_id")] = true
		}
		v = c.JSON(200, "POST", "/_search/scroll", `{"scroll":"1m","scroll_id":"`+web.Str(v, "_scroll_id")+`"}`)
	}
	if len(seen) != total || total < 100 {
		t.Errorf("%d of %d documents", len(seen), total)
	}
	if res, _ := c.Do("POST", "/_search/scroll", `{"scroll_id":"zz"}`); res.StatusCode != http.StatusNotFound {
		t.Error("a scroll that there never was")
	}
}
