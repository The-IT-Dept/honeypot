package ai

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("qdrant", qdrant) // 6333
	web.Register("chroma", chroma) // 8000
}

// collections is what is in of a vector database as one source sees them. Points are counted, not kept.
type collections struct {
	mu   sync.Mutex
	made []collection
	gone map[string]bool
}

type collection struct {
	name, id string
	points   int
	width    int
}

func (c *collections) list(r *web.Req) []collection {
	s := r.M.Seed
	width := world.OllamaModels(r.M)[0].Width // of the embedder this machine has
	var l []collection
	for i, name := range r.M.Story.Names(story.Collection, 2+s.Int("vec/n", 4)) {
		l = append(l, collection{name, s.UUID(fmt.Sprint("vec/", i)), 900 + s.Int(fmt.Sprint("vec/points/", i), 20000)*(1+s.Int(fmt.Sprint("vec/scale/", i), 12)), width})
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	l = append(l, c.made...)
	return slices.DeleteFunc(l, func(x collection) bool { return c.gone[x.name] })
}

func (c *collections) find(r *web.Req, name string) (collection, bool) {
	for _, x := range c.list(r) {
		if x.name == name || x.id == name {
			return x, true
		}
	}
	return collection{}, false
}

func (c *collections) add(name string, width int) collection {
	c.mu.Lock()
	defer c.mu.Unlock()
	x := collection{name: event.Cut(name, 200), id: web.UUID(), width: width}
	if len(c.made) < 64 {
		c.made = append(c.made, x)
	}
	delete(c.gone, x.name)
	return x
}

func (c *collections) drop(name string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := len(c.made)
	if c.made = slices.DeleteFunc(c.made, func(x collection) bool { return x.name == name }); len(c.made) == n {
		if c.gone == nil {
			c.gone = map[string]bool{}
		}
		if len(c.gone) < 64 {
			c.gone[name] = true
		}
	}
}

var qdrantSources, chromaSources web.PerSource[collections]

var vecTexts = []string{"If a node drops out of the fabric, drain it first, then check the switch port and the cable.", "Restart the inference container after changing the model path. Loading takes about nine minutes.", "Checkpoints older than thirty days are moved to the archive on the first of the month.",
	"Ask the storage team before raising a quota. The file system is shared.", "GPU 3 on this chassis was replaced in the spring. The serial number in the inventory is the new one."}

func qdrant(svc.Deps) *web.App {
	style := web.Rust
	reply := func(r *web.Req, code int, result any, status any) {
		v := web.O{}
		if result != nil {
			v = append(v, "result", result)
		}
		r.JSON(code, append(v, "status", status, "time", float64(4+r.Now.Nanosecond()%900)/1e6))
	}
	with := func(h func(*web.Req, collection)) web.Handler {
		return func(r *web.Req) {
			c, ok := qdrantSources.For(r).find(r, r.Arg("name"))
			if !ok {
				reply(r, 404, nil, web.O{"error", "Not found: Collection `" + event.Cut(r.Arg("name"), 200) + "` doesn't exist!"})
				return
			}
			h(r, c)
		}
	}
	points := func(score bool) web.Handler {
		return with(func(r *web.Req, c collection) {
			n := min(web.Int(r.In(), 10, 1, 100, "limit"), c.points, 50)
			l := web.A{}
			for i := range n {
				p := web.O{"id", r.M.Seed.UUID(fmt.Sprintf("vec/%s/%d", c.name, i))}
				if score {
					p = append(p, "version", 3, "score", 0.91-float64(i)*0.013)
				}
				l = append(l, append(p, "payload", web.O{"text", vecTexts[i%len(vecTexts)], "source", c.name + "/" + strconv.Itoa(100+i) + ".md"}))
			}
			if score {
				reply(r, 200, l, "ok")
				return
			}
			var next any
			if n < c.points {
				next = r.M.Seed.UUID(fmt.Sprintf("vec/%s/%d", c.name, n))
			}
			reply(r, 200, web.O{"points", l, "next_page_offset", next}, "ok")
		})
	}
	done := with(func(r *web.Req, c collection) {
		r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), nil)
		reply(r, 200, web.O{"operation_id", 1 + r.Now.Second(), "status", "acknowledged"}, "ok")
	})
	text := func(s string) web.Handler { return func(r *web.Req) { r.Text(200, s) } }
	files := web.Bundle("qdrant", "1.21.0")
	dash := func(r *web.Req) {
		r.HTML(200, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><link rel="icon" href="/dashboard/favicon.ico" /><meta name="viewport" content="width=device-width, initial-scale=1" /><meta name="theme-color" content="#000000" /><meta name="description" content="Qdrant Web UI" /><title>UI | Qdrant</title>`+web.Tags(files, `<script type="module" crossorigin src="/dashboard/assets/%"></script>`, `<link rel="stylesheet" crossorigin href="/dashboard/assets/%">`)+`</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`)
	}
	return &web.App{Style: style, MaxBody: 4 << 20, Missing: func(r *web.Req) { r.W.WriteHeader(404) }, Routes: append(web.Assets("/dashboard/assets/", files, web.Front{Title: "Qdrant", Colour: "#dc244c", Tabs: []web.Tab{{Name: "Collections", Path: "/collections", At: "result.collections"}, {Name: "Cluster", Path: "/cluster", At: "result"}, {Name: "Telemetry", Path: "/telemetry", At: "result"}}}),
		web.On("GET", "/", func(r *web.Req) {
			r.JSON(200, web.O{"title", "qdrant - vector search engine", "version", "1.21.0", "commit", r.M.Story.Release("qdrant").Commit})
		}),
		web.On("GET", "/healthz", text("healthz check passed")), web.On("GET", "/livez", text("healthz check passed")), web.On("GET", "/readyz", text("all shards are ready")),
		web.Icon("/dashboard/favicon.ico", "qdrant.ico"), web.On("GET", "/dashboard", dash), web.On("GET", "/dashboard/", dash),
		web.On("GET", "/telemetry", func(r *web.Req) {
			reply(r, 200, web.O{"id", r.M.Seed.UUID("qdrant/id"), "app", web.O{"name", "qdrant", "version", "1.21.0", "startup", r.M.Boot.Add(140e9).Format("2006-01-02T15:04:05.000000000Z")}, "collections", web.O{"number_of_collections", len(qdrantSources.For(r).list(r))}}, "ok")
		}),
		web.On("GET", "/metrics", func(r *web.Req) {
			var b web.Metrics
			b.One("app_info", "gauge", "information about qdrant server", 1, "name", "qdrant", "version", "1.21.0")
			b.One("collections_total", "gauge", "number of collections", float64(len(qdrantSources.For(r).list(r))))
			r.Text(200, b.String())
		}),
		web.On("GET", "/collections", func(r *web.Req) {
			l := web.A{}
			for _, c := range qdrantSources.For(r).list(r) {
				l = append(l, web.O{"name", c.name})
			}
			reply(r, 200, web.O{"collections", l}, "ok")
		}),
		web.On("GET", "/collections/{name}", with(func(r *web.Req, c collection) {
			reply(r, 200, web.O{"status", "green", "optimizer_status", "ok", "indexed_vectors_count", c.points, "points_count", c.points, "segments_count", 8, "config", web.O{"params", web.O{"vectors", web.O{"size", c.width, "distance", "Cosine"}, "shard_number", 1, "replication_factor", 1, "write_consistency_factor", 1, "on_disk_payload", true}}, "payload_schema", web.O{}}, "ok")
		})),
		web.On("PUT", "/collections/{name}", func(r *web.Req) {
			r.Command("create collection "+event.Cut(r.Arg("name"), 200), nil)
			qdrantSources.For(r).add(r.Arg("name"), web.Int(r.In(), 768, 1, 65536, "vectors", "size"))
			reply(r, 200, true, "ok")
		}),
		web.On("DELETE", "/collections/{name}", with(func(r *web.Req, c collection) {
			r.Command("delete collection "+c.name, nil)
			qdrantSources.For(r).drop(c.name)
			reply(r, 200, true, "ok")
		})),
		web.On("POST", "/collections/{name}/points/scroll", points(false)), web.On("POST", "/collections/{name}/points/search", points(true)), web.On("POST", "/collections/{name}/points/query", points(true)),
		web.On("POST", "/collections/{name}/points/count", with(func(r *web.Req, c collection) { reply(r, 200, web.O{"count", c.points}, "ok") })),
		web.On("PUT", "/collections/{name}/points", done), web.On("POST", "/collections/{name}/points/delete", done), web.On("PUT", "/collections/{name}/snapshots/recover", func(r *web.Req) {
			loc := web.Str(r.In(), "location")
			r.Log(event.Event{Kind: event.Download, URL: loc, Data: map[string]any{"outcome": "refused", "tool": "qdrant snapshot"}})
			reply(r, 500, nil, web.O{"error", "Service internal error: Failed to download snapshot: error sending request"})
		}),
		web.On("GET", "/collections/{name}/snapshots", with(func(r *web.Req, _ collection) { reply(r, 200, web.A{}, "ok") })),
		web.On("GET", "/cluster", func(r *web.Req) { reply(r, 200, web.O{"status", "disabled"}, "ok") }), web.On("GET", "/aliases", func(r *web.Req) { reply(r, 200, web.O{"aliases", web.A{}}, "ok") }),
	)}
}

func chroma(svc.Deps) *web.App {
	const base = "/api/v2/tenants/{tenant}/databases/{db}/collections"
	show := func(r *web.Req, c collection) web.O {
		return web.O{"id", c.id, "name", c.name, "configuration_json", web.O{"hnsw", web.O{"space", "l2", "ef_construction", 100, "max_neighbors", 16}, "spann", nil, "embedding_function", nil}, "schema", nil, "metadata", nil, "dimension", c.width, "tenant", event.Cut(r.Arg("tenant"), 100), "database", event.Cut(r.Arg("db"), 100), "log_position", 0, "version", 0}
	}
	fail := func(r *web.Req, code int, kind, msg string) { r.JSON(code, web.O{"error", kind, "message", msg}) }
	with := func(h func(*web.Req, collection)) web.Handler {
		return func(r *web.Req) {
			c, ok := chromaSources.For(r).find(r, r.Arg("name"))
			if !ok {
				fail(r, 404, "NotFoundError", "Collection ["+event.Cut(r.Arg("name"), 200)+"] does not exist")
				return
			}
			h(r, c)
		}
	}
	get := func(nested bool) web.Handler {
		return with(func(r *web.Req, c collection) {
			ids, docs, metas := web.A{}, web.A{}, web.A{}
			for i := range min(web.Int(r.In(), 10, 1, 50, "limit"), c.points) {
				ids, docs, metas = append(ids, r.M.Seed.UUID(fmt.Sprintf("vec/%s/%d", c.name, i))), append(docs, vecTexts[i%len(vecTexts)]), append(metas, web.O{"source", c.name + "/" + strconv.Itoa(100+i) + ".md"})
			}
			if nested {
				r.JSON(200, web.O{"ids", web.A{ids}, "embeddings", nil, "documents", web.A{docs}, "uris", nil, "metadatas", web.A{metas}, "distances", web.A{slices.Repeat(web.A{0.41}, len(ids))}, "include", web.A{"metadatas", "documents", "distances"}})
				return
			}
			r.JSON(200, web.O{"ids", ids, "embeddings", nil, "documents", docs, "uris", nil, "metadatas", metas, "include", web.A{"metadatas", "documents"}})
		})
	}
	write := with(func(r *web.Req, _ collection) {
		r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), nil)
		r.JSON(201, web.O{})
	})
	return &web.App{Style: web.Rust, MaxBody: 4 << 20, WrongMethod: func(r *web.Req) { r.W.WriteHeader(405) }, Missing: func(r *web.Req) {
		if strings.HasPrefix(r.URL.Path, "/api/v1") {
			fail(r, 410, "Unimplemented", "The v1 API is deprecated. Please use /v2 apis")
			return
		}
		r.W.WriteHeader(404)
	}, Routes: []web.Route{
		web.On("GET", "/api/v2/heartbeat", func(r *web.Req) { r.JSON(200, web.O{"nanosecond heartbeat", r.Now.UnixNano()}) }), web.On("GET", "/api/v2", func(r *web.Req) { r.JSON(200, web.O{"nanosecond heartbeat", r.Now.UnixNano()}) }),
		web.On("GET", "/api/v2/version", func(r *web.Req) { r.Raw(200, `"1.0.0"`) }), web.On("GET", "/api/v2/healthcheck", func(r *web.Req) { r.JSON(200, web.O{"is_executor_ready", true, "is_log_client_ready", true}) }),
		web.On("GET", "/api/v2/pre-flight-checks", func(r *web.Req) { r.JSON(200, web.O{"max_batch_size", 5461, "supports_base64_encoding", true}) }),
		web.On("GET", "/api/v2/auth/identity", func(r *web.Req) {
			r.JSON(200, web.O{"user_id", "", "tenant", "default_tenant", "databases", web.A{"default_database"}})
		}),
		web.On("POST", "/api/v2/reset", func(r *web.Req) {
			r.Command("reset", nil)
			fail(r, 403, "PermissionDenied", "Reset is disabled by config")
		}),
		web.On("GET", "/api/v2/tenants/{tenant}", func(r *web.Req) { r.JSON(200, web.O{"name", event.Cut(r.Arg("tenant"), 100)}) }),
		web.On("GET", "/api/v2/tenants/{tenant}/databases", func(r *web.Req) {
			r.JSON(200, web.A{web.O{"id", "00000000-0000-0000-0000-000000000000", "name", "default_database", "tenant", "default_tenant"}})
		}),
		web.On("GET", "/api/v2/tenants/{tenant}/databases/{db}", func(r *web.Req) {
			r.JSON(200, web.O{"id", "00000000-0000-0000-0000-000000000000", "name", event.Cut(r.Arg("db"), 100), "tenant", event.Cut(r.Arg("tenant"), 100)})
		}),
		web.On("GET", base, func(r *web.Req) {
			l := web.A{}
			for _, c := range chromaSources.For(r).list(r) {
				l = append(l, show(r, c))
			}
			r.JSON(200, l)
		}),
		web.On("POST", base, func(r *web.Req) {
			n := web.Str(r.In(), "name")
			r.Command("create collection "+event.Cut(n, 200), nil)
			c, ok := chromaSources.For(r).find(r, n)
			if !ok {
				c = chromaSources.For(r).add(n, 384)
			}
			r.JSON(200, show(r, c))
		}),
		web.On("GET", base+"_count", func(r *web.Req) { r.Raw(200, itoa(len(chromaSources.For(r).list(r)))) }),
		web.On("GET", base+"/{name}", with(func(r *web.Req, c collection) { r.JSON(200, show(r, c)) })),
		web.On("DELETE", base+"/{name}", with(func(r *web.Req, c collection) {
			r.Command("delete collection "+c.name, nil)
			chromaSources.For(r).drop(c.name)
			r.JSON(200, web.O{})
		})),
		web.On("GET", base+"/{name}/count", with(func(r *web.Req, c collection) { r.Raw(200, itoa(c.points)) })),
		web.On("POST", base+"/{name}/get", get(false)), web.On("POST", base+"/{name}/query", get(true)),
		web.On("POST", base+"/{name}/add", write), web.On("POST", base+"/{name}/upsert", write), web.On("POST", base+"/{name}/delete", write),
	}}
}
