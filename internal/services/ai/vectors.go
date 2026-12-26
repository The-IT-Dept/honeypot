package ai

import (
	"cmp"
	"encoding/json"
	"fmt"
	"iter"
	"math"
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
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() {
	web.Register("qdrant", qdrant) // 6333
	web.Register("chroma", chroma) // 8000
}

// collections is what is in a vector database as one source sees it. mu is held for a whole request.
type collections struct {
	mu    sync.Mutex
	l     []*collection
	began bool
	bytes int // of the points that the source brought
}

// collection has points that everybody finds, made on demand and numbered from one, and those that the source brought.
type collection struct {
	name, id string
	points   int
	width    int // of the vectors of those that are made
	kinds    []vectorKind
	own      []*point
	hidden   map[string]bool // of those that are made, what was changed or deleted since
	ops      int             // changes so far
	made     time.Time
	fields   web.O // indexes on the payload
}

// vectorKind is one sort of vector that a point has, without a name when there is only one.
type vectorKind struct {
	name, distance string
	size           int
}

// point is a point as it is kept: what comes with the vector is JSON.
type point struct {
	id      string
	payload string
	doc     string // Chroma's document
	vecs    map[string][]float32
	op      int
}

const maxPoints = 1 << 20 // bytes of them, from one source

func (p *point) cost() int {
	n := 200 + len(p.id) + len(p.payload) + len(p.doc)
	for k, v := range p.vecs {
		n += len(k) + 4*len(v)
	}
	return n
}

// use runs f with the source's collections, one request at a time.
func use(all *web.PerSource[collections], f func(*web.Req, *collections)) web.Handler {
	return func(r *web.Req) {
		c := all.For(r)
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.began {
			c.began, c.l = true, planted(r.M, all == &chromaSources)
		}
		f(r, c)
	}
}

// planted are the collections that everybody finds. Chroma has small ones, for what is in them is all in its file.
func planted(m *identity.Machine, small bool) (l []*collection) {
	s := m.Seed
	width := world.OllamaModels(m)[0].Width // of the embedder this machine has
	for i, name := range m.Story.Names(story.Collection, 2+s.Int("vec/n", 4)) {
		n := 900 + s.Int(fmt.Sprint("vec/points/", i), 20000)*(1+s.Int(fmt.Sprint("vec/scale/", i), 12))
		if small {
			n, width = 24+n%77, 384 // the embedder that comes with it
		}
		l = append(l, &collection{name: name, id: s.UUID(fmt.Sprint("vec/", i)), points: n, width: width, kinds: []vectorKind{{"", "Cosine", width}}, ops: n/100 + 1,
			made: m.Installed.Add(time.Duration(1+s.Int(fmt.Sprint("vec/made/", i), 240)) * time.Hour).UTC()})
	}
	return l
}

func (c *collections) find(name string) *collection {
	for _, x := range c.l {
		if x.name == name || x.id == name {
			return x
		}
	}
	return nil
}

func (c *collections) add(r *web.Req, name string, kinds []vectorKind) *collection {
	x := &collection{name: event.Cut(name, 200), id: web.UUID(), kinds: kinds, made: r.Now.UTC()}
	if len(c.l) < 64 {
		c.l = append(c.l, x)
	}
	return x
}

func (c *collections) drop(x *collection) {
	for _, p := range x.own {
		c.bytes -= p.cost()
	}
	c.l = slices.DeleteFunc(c.l, func(o *collection) bool { return o == x })
}

// count is how many points a collection has.
func (x *collection) count() int { return x.points - len(x.hidden) + len(x.own) }

// remove takes a point away.
func (c *collections) remove(x *collection, id string) bool {
	if i := slices.IndexFunc(x.own, func(p *point) bool { return p.id == id }); i >= 0 {
		c.bytes -= x.own[i].cost()
		x.own = slices.Delete(x.own, i, i+1)
		return true
	}
	if !x.was(id) || len(x.hidden) >= 20000 {
		return false
	}
	if x.hidden == nil {
		x.hidden = map[string]bool{}
	}
	x.hidden[id] = true
	return true
}

// put keeps a point in place of the one with its ID. What is past the room for a source is let go.
func (c *collections) put(x *collection, p *point) {
	c.remove(x, p.id)
	if n := p.cost(); c.bytes+n <= maxPoints {
		x.own = append(x.own, p)
		c.bytes += n
	}
}

// was reports whether an ID is that of a point that is made and still there.
func (x *collection) was(id string) bool {
	n, err := strconv.Atoi(id)
	return err == nil && n > 0 && n <= x.points && strconv.Itoa(n) == id && !x.hidden[id]
}

// sample is a point that is made.
func (x *collection) sample(n int) *point {
	return &point{id: strconv.Itoa(n), op: (n-1)/100 + 1, doc: vecTexts[n%len(vecTexts)], payload: web.Compact.JSON(web.O{"text", vecTexts[n%len(vecTexts)], "source", x.name + "/" + strconv.Itoa(99+n) + ".md"})}
}

// get is the point with an ID, or nil.
func (x *collection) get(id string) *point {
	for _, p := range x.own {
		if p.id == id {
			return p
		}
	}
	if n, _ := strconv.Atoi(id); x.was(id) {
		return x.sample(n)
	}
	return nil
}

// vector is what a point has under a name. A point that is made has one of no meaning, always the same.
func (x *collection) vector(m *identity.Machine, p *point, k vectorKind) []float32 {
	if p.vecs != nil {
		return p.vecs[k.name]
	}
	rng, v := m.Seed.Rand("vec/"+x.name+"/"+p.id), make([]float32, k.size)
	for i := range v {
		v[i] = float32(rng.NormFloat64())
	}
	unit(v)
	return v
}

// unit gives a vector the length of one.
func unit(v []float32) {
	var sum float64
	for _, x := range v {
		sum += float64(x) * float64(x)
	}
	if sum > 0 {
		for i := range v {
			v[i] = float32(float64(v[i]) / math.Sqrt(sum))
		}
	}
}

// near is how close two vectors are, as a kind of distance has it.
func near(distance string, a, b []float32) float64 {
	var sum float64
	for i := range min(len(a), len(b)) {
		x, y := float64(a[i]), float64(b[i])
		switch distance {
		case "Euclid", "l2":
			sum += (x - y) * (x - y)
		case "Manhattan":
			sum += math.Abs(x - y)
		default:
			sum += x * y
		}
	}
	if distance == "Euclid" {
		return math.Sqrt(sum)
	}
	return sum
}

// floats reads a vector.
func floats(v any) []float32 {
	l, _ := v.([]any)
	out := make([]float32, 0, len(l))
	for _, x := range l {
		n, ok := x.(json.Number)
		f, err := n.Float64()
		if !ok || err != nil {
			return nil
		}
		out = append(out, float32(f))
	}
	return out
}

var qdrantSources, chromaSources = web.PerSource[collections]{Max: 64}, web.PerSource[collections]{Max: 64}

var vecTexts = []string{"If a node drops out of the fabric, drain it first, then check the switch port and the cable.", "Restart the inference container after changing the model path. Loading takes about nine minutes.", "Checkpoints older than thirty days are moved to the archive on the first of the month.",
	"Ask the storage team before raising a quota. The file system is shared.", "GPU 3 on this chassis was replaced in the spring. The serial number in the inventory is the new one."}

func chroma(svc.Deps) *web.App {
	const base = "/api/v2/tenants/{tenant}/databases/{db}/collections"
	show := func(r *web.Req, c *collection) web.O {
		width := any(c.kinds[0].size)
		if c.kinds[0].size == 0 { // until the first point comes
			width = nil
		}
		return web.O{"id", c.id, "name", c.name, "configuration_json", web.O{"hnsw", web.O{"space", "l2", "ef_construction", 100, "max_neighbors", 16}, "spann", nil, "embedding_function", nil}, "schema", nil, "metadata", nil, "dimension", width, "tenant", event.Cut(r.Arg("tenant"), 100), "database", event.Cut(r.Arg("db"), 100), "log_position", 0, "version", 0}
	}
	fail := func(r *web.Req, code int, kind, msg string) { r.JSON(code, web.O{"error", kind, "message", msg}) }
	with := func(h func(*web.Req, *collections, *collection)) web.Handler {
		return use(&chromaSources, func(r *web.Req, l *collections) {
			c := l.find(r.Arg("name"))
			if c == nil {
				fail(r, 404, "NotFoundError", "Collection ["+event.Cut(r.Arg("name"), 200)+"] does not exist")
				return
			}
			h(r, l, c)
		})
	}
	// columns are points as Chroma gives them: a list for each part of them that was asked for.
	columns := func(r *web.Req, c *collection, l []*point, include []string) web.O {
		cols := map[string]web.A{"ids": {}, "embeddings": {}, "documents": {}, "metadatas": {}}
		for _, p := range l {
			meta, _ := web.Parse([]byte(p.payload))
			if o, ok := meta.(web.O); ok && p.vecs == nil {
				meta = web.O{"source", o.Get("source")}
			}
			var doc any = p.doc
			if p.doc == "" {
				doc = nil
			}
			vec := web.A{}
			if slices.Contains(include, "embeddings") {
				for _, f := range c.vector(r.M, p, c.kinds[0]) {
					vec = append(vec, rustFloat(float64(f)))
				}
			}
			cols["ids"], cols["documents"], cols["metadatas"], cols["embeddings"] = append(cols["ids"], p.id), append(cols["documents"], doc), append(cols["metadatas"], meta), append(cols["embeddings"], vec)
		}
		o := web.O{"ids", cols["ids"]}
		for _, k := range []string{"embeddings", "documents", "uris", "metadatas"} {
			var v any
			if x, ok := cols[k]; ok && slices.Contains(include, k) {
				v = x
			}
			o = append(o, k, v)
		}
		return o
	}
	each := func(c *collection) iter.Seq[*point] {
		return func(yield func(*point) bool) {
			for n := 1; n <= c.points; n++ {
				if !c.hidden[strconv.Itoa(n)] && !yield(c.sample(n)) {
					return
				}
			}
			for _, p := range c.own {
				if !yield(p) {
					return
				}
			}
		}
	}
	get := with(func(r *web.Req, _ *collections, c *collection) {
		in, _ := web.Parse(r.Body)
		include := web.Strs(in, "include")
		if web.At(in, "include") == nil {
			include = []string{"metadatas", "documents"}
		}
		ids, where := web.Strs(in, "ids"), web.At(in, "where")
		skip, limit := web.Int(in, 0, 0, 1<<30, "offset"), web.Int(in, 1000, 0, 1000, "limit")
		var l []*point
		seen := 0
		for p := range each(c) {
			if seen++; len(l) >= limit || seen > look(r) {
				break
			}
			if len(ids) > 0 && !slices.Contains(ids, p.id) || !chromaFits(p, where) {
				continue
			}
			if skip--; skip < 0 {
				l = append(l, p)
			}
		}
		shown := web.A{}
		for _, k := range include {
			shown = append(shown, k)
		}
		r.JSON(200, append(columns(r, c, l, include), "include", shown))
	})
	query := with(func(r *web.Req, _ *collections, c *collection) {
		in, _ := web.Parse(r.Body)
		include := web.Strs(in, "include")
		if web.At(in, "include") == nil {
			include = []string{"metadatas", "documents", "distances"}
		}
		cols := map[string]web.A{"ids": {}, "embeddings": {}, "documents": {}, "metadatas": {}, "distances": {}}
		asked, left := web.List(in, "query_embeddings"), look(r)
		for _, q := range asked[:min(len(asked), 16)] {
			v := floats(q)
			if size := c.kinds[0].size; size != 0 && len(v) != size {
				fail(r, 400, "InvalidArgumentError", fmt.Sprintf("Collection expecting embedding with dimension of %d, got %d", size, len(v)))
				return
			}
			l := c.closest(v, c.kinds[0], "l2", web.Int(in, 10, 0, 300, "n_results"), r, func(p *point) bool {
				left--
				return left > 0 && chromaFits(p, web.At(in, "where"))
			})
			ps, far := []*point(nil), web.A{}
			for _, x := range l {
				ps, far = append(ps, x.p), append(far, rustFloat(x.score))
			}
			part := columns(r, c, ps, include).With("distances", far)
			for k, had := range cols {
				cols[k] = append(had, part.Get(k))
			}
		}
		shown := web.A{}
		for _, k := range include {
			shown = append(shown, k)
		}
		o := web.O{"ids", cols["ids"]}
		for _, k := range []string{"embeddings", "documents", "uris", "metadatas", "distances"} {
			var v any
			if l, ok := cols[k]; ok && slices.Contains(include, k) {
				v = l
			}
			o = append(o, k, v)
		}
		r.JSON(200, append(o, "include", shown))
	})
	write := func(code int, add bool) web.Handler {
		return with(func(r *web.Req, l *collections, c *collection) {
			r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"body": event.Cut(string(r.Body), 8192)})
			in, _ := web.Parse(r.Body)
			ids := web.Strs(in, "ids")
			vecs, docs, metas := web.List(in, "embeddings"), web.List(in, "documents"), web.List(in, "metadatas")
			at := func(l []any, i int) any {
				if i < len(l) {
					return l[i]
				}
				return nil
			}
			for i, id := range ids {
				p := &point{id: event.Cut(id, 512), payload: "null", vecs: map[string][]float32{"": floats(at(vecs, i))}}
				size := len(p.vecs[""])
				if k := &c.kinds[0]; k.size == 0 {
					k.size = size
				} else if size != k.size {
					fail(r, 400, "InvalidArgumentError", fmt.Sprintf("Collection expecting embedding with dimension of %d, got %d", k.size, size))
					return
				}
				if m := at(metas, i); m != nil {
					p.payload = web.Compact.JSON(m)
				}
				p.doc, _ = at(docs, i).(string)
				if add && c.get(p.id) != nil { // which add leaves as it is
					continue
				}
				l.put(c, p)
			}
			r.JSON(code, web.O{})
		})
	}
	remove := with(func(r *web.Req, l *collections, c *collection) {
		r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"body": event.Cut(string(r.Body), 8192)})
		in, _ := web.Parse(r.Body)
		ids, where := web.Strs(in, "ids"), web.At(in, "where")
		if len(ids) == 0 && where != nil {
			left := look(r)
			for p := range each(c) {
				if left--; left < 0 {
					break
				}
				if chromaFits(p, where) {
					ids = append(ids, p.id)
				}
			}
		}
		for _, id := range ids {
			l.remove(c, id)
		}
		r.JSON(200, web.O{})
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
		web.On("GET", base, use(&chromaSources, func(r *web.Req, all *collections) {
			l := web.A{}
			for _, c := range all.l {
				l = append(l, show(r, c))
			}
			r.JSON(200, l)
		})),
		web.On("POST", base, use(&chromaSources, func(r *web.Req, l *collections) {
			n := web.Str(r.In(), "name")
			about := map[string]any{}
			if conf := web.Compact.JSON(web.O{"configuration", web.At(r.In(), "configuration"), "metadata", web.At(r.In(), "metadata")}); len(conf) > 40 {
				if about["request"] = event.Cut(conf, 8192); strings.Contains(conf, "trust_remote_code") {
					r.Sess.Tag("code-execution") // CVE-2026-45829: a model whose own code the server would fetch and run
				}
			}
			r.Command("create collection "+event.Cut(n, 200), about)
			c := l.find(n)
			switch {
			case c == nil:
				c = l.add(r, n, []vectorKind{{"", "l2", 0}})
			case !web.Bool(r.In(), "get_or_create"):
				fail(r, 409, "UniqueConstraintError", "Collection ["+event.Cut(n, 200)+"] already exists")
				return
			}
			r.JSON(200, show(r, c))
		})),
		web.On("GET", base+"_count", use(&chromaSources, func(r *web.Req, l *collections) { r.Raw(200, itoa(len(l.l))) })),
		web.On("GET", base+"/{name}", with(func(r *web.Req, _ *collections, c *collection) { r.JSON(200, show(r, c)) })),
		web.On("DELETE", base+"/{name}", with(func(r *web.Req, l *collections, c *collection) {
			r.Command("delete collection "+c.name, nil)
			l.drop(c)
			r.JSON(200, web.O{})
		})),
		web.On("GET", base+"/{name}/count", with(func(r *web.Req, _ *collections, c *collection) { r.Raw(200, itoa(c.count())) })),
		web.On("POST", base+"/{name}/get", get), web.On("POST", base+"/{name}/query", query),
		web.On("POST", base+"/{name}/add", write(201, true)), web.On("POST", base+"/{name}/upsert", write(200, false)), web.On("POST", base+"/{name}/update", write(200, false)), web.On("POST", base+"/{name}/delete", remove),
	}}
}

// chromaFits says whether a point's metadata are what "where" asks for: values, comparisons with $ in front, $and and $or.
func chromaFits(p *point, where any) bool {
	o, _ := where.(web.O)
	if len(o) == 0 {
		return true
	}
	meta, _ := web.Parse([]byte(p.payload))
	return chromaTest(meta, o, 0)
}

func chromaTest(meta any, o web.O, depth int) bool {
	for i := 0; i+1 < len(o) && depth < 8; i += 2 {
		k, _ := o[i].(string)
		if k == "$and" || k == "$or" {
			l, _ := o[i+1].([]any)
			one := func(v any) bool { x, _ := v.(web.O); return chromaTest(meta, x, depth+1) }
			if k == "$or" && !slices.ContainsFunc(l, one) || k == "$and" && slices.ContainsFunc(l, func(v any) bool { return !one(v) }) {
				return false
			}
			continue
		}
		tests, ok := o[i+1].(web.O)
		if !ok {
			tests = web.O{"$eq", o[i+1]}
		}
		have := web.At(meta, k)
		for j := 0; j+1 < len(tests); j += 2 {
			c := compareJSON(have, tests[j+1])
			in, _ := tests[j+1].([]any)
			among := slices.ContainsFunc(in, func(v any) bool { return compareJSON(have, v) == 0 })
			if !map[any]bool{"$eq": c == 0, "$ne": c != 0, "$gt": c == 1, "$gte": c == 1 || c == 0, "$lt": c == -1, "$lte": c == -1 || c == 0, "$in": among, "$nin": !among}[tests[j]] {
				return false
			}
		}
	}
	return true
}

// compareJSON puts two values in order, or says 2 when they are of different kinds.
func compareJSON(a, b any) int {
	switch x := a.(type) {
	case json.Number:
		if y, ok := b.(json.Number); ok {
			f, _ := x.Float64()
			g, _ := y.Float64()
			return cmp.Compare(f, g)
		}
	case string:
		if y, ok := b.(string); ok {
			return strings.Compare(x, y)
		}
	case bool:
		if y, ok := b.(bool); ok && x == y {
			return 0
		}
	}
	return 2
}

type nearby struct {
	p     *point
	score float64
}

// closest are the points nearest to a vector. Those that are made are as near as those of a good search are.
func (x *collection) closest(v []float32, k vectorKind, distance string, n int, r *web.Req, fits func(*point) bool) []nearby {
	far := distance == "l2" || distance == "Euclid" || distance == "Manhattan"
	var l []nearby
	for _, p := range x.own {
		if have := p.vecs[k.name]; len(have) == len(v) && fits(p) {
			l = append(l, nearby{p, near(distance, have, v)})
		}
	}
	if x.points > 0 && x.width == len(v) {
		label := fmt.Sprintf("vec/%s/%v", x.name, v[:min(len(v), 8)])
		at, best := r.M.Seed.Int(label, x.points), 0.62+float64(r.M.Seed.Int(label+"/best", 3000))/1e4
		for i := range min(2*n, 200) {
			if p := x.sample(1 + (at+i*7919)%x.points); !x.hidden[p.id] && fits(p) {
				s := best * math.Pow(0.985, float64(i)) * (1 - float64(r.M.Seed.Int(label+p.id, 60))/1e4)
				l = append(l, nearby{p, float64(float32(pick(far, 1-s, s)))})
			}
		}
	}
	slices.SortStableFunc(l, func(a, b nearby) int {
		if far {
			return cmp.Compare(a.score, b.score)
		}
		return cmp.Compare(b.score, a.score)
	})
	return l[:min(n, len(l))]
}

// rustFloat writes a 32-bit number as serde does.
func rustFloat(f float64) web.Raw {
	s := strconv.FormatFloat(f, 'f', -1, 32)
	if a := math.Abs(f); a >= 1e16 || a > 0 && a < 1e-5 {
		s = strings.NewReplacer("e-0", "e-", "e+", "e").Replace(strconv.FormatFloat(f, 'e', -1, 32))
	} else if !strings.Contains(s, ".") {
		s += ".0"
	}
	return web.Raw(s)
}
