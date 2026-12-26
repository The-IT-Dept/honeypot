package ai

import (
	"cmp"
	"encoding/json"
	"fmt"
	"iter"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
)

var pointUUID = regexp.MustCompile(`^(?i:[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12})$`)

// pointID reads an ID, which is a number or a UUID.
func pointID(v any) (string, error) {
	switch t := v.(type) {
	case json.Number:
		if n, err := strconv.ParseUint(t.String(), 10, 64); err == nil {
			return strconv.FormatUint(n, 10), nil
		}
		return "", fmt.Errorf("Format error in JSON body: value %s is not a valid point ID, valid values are either an unsigned integer or a UUID", t) //nolint:staticcheck // Qdrant's text
	case string:
		if pointUUID.MatchString(t) {
			t = strings.ToLower(strings.ReplaceAll(t, "-", ""))
			return t[:8] + "-" + t[8:12] + "-" + t[12:16] + "-" + t[16:20] + "-" + t[20:], nil
		}
		return "", fmt.Errorf("Format error in JSON body: value %s is not a valid point ID, valid values are either an unsigned integer or a UUID", event.Cut(t, 200)) //nolint:staticcheck // Qdrant's text
	}
	return "", errPoint
}

var errPoint = fmt.Errorf("Format error in JSON body: data did not match any variant of untagged enum ExtendedPointId") //nolint:staticcheck // Qdrant's text

// showID is an ID as it is given: a number, or a string.
func showID(id string) any {
	if _, err := strconv.ParseUint(id, 10, 64); err == nil {
		return web.Raw(id)
	}
	return id
}

// before says which of two IDs comes first: the numbers by their size, then the UUIDs.
func before(a, b string) int {
	x, e1 := strconv.ParseUint(a, 10, 64)
	y, e2 := strconv.ParseUint(b, 10, 64)
	switch {
	case e1 == nil && e2 == nil:
		return cmp.Compare(x, y)
	case e1 == nil:
		return -1
	case e2 == nil:
		return 1
	}
	return strings.Compare(a, b)
}

// from gives the points in the order of their IDs, beginning with one.
func (x *collection) from(first string) iter.Seq[*point] {
	own := slices.SortedFunc(slices.Values(x.own), func(a, b *point) int { return before(a.id, b.id) })
	if first != "" {
		i, _ := slices.BinarySearchFunc(own, first, func(p *point, id string) int { return before(p.id, id) })
		own = own[i:]
	}
	n := 1
	if first != "" {
		v, err := strconv.ParseUint(first, 10, 62)
		if err != nil {
			v = 1 << 62
		}
		n = int(max(v, 1)) //nolint:gosec // of 62 bits
	}
	return func(yield func(*point) bool) {
		for ; n <= x.points; n++ {
			id := strconv.Itoa(n)
			for len(own) > 0 && before(own[0].id, id) < 0 {
				if !yield(own[0]) {
					return
				}
				own = own[1:]
			}
			if !x.hidden[id] && !yield(x.sample(n)) {
				return
			}
		}
		for _, p := range own {
			if !yield(p) {
				return
			}
		}
	}
}

// under are the values that a payload has at a path, those in arrays one by one.
func under(v any, at string) (out []any) {
	if l, ok := v.([]any); ok {
		for _, x := range l {
			out = append(out, under(x, at)...)
		}
		return out
	}
	if at == "" {
		return []any{v}
	}
	k, rest, _ := strings.Cut(at, ".")
	if v = web.At(v, strings.TrimSuffix(k, "[]")); v == nil {
		return nil
	}
	return under(v, rest)
}

// pointFits says whether a point is one that a filter lets through.
func pointFits(p *point, payload, f any, depth int) bool {
	each := func(name string) (l []any) {
		switch v := web.At(f, name).(type) {
		case []any:
			return v
		case nil:
			return nil
		default:
			return []any{v}
		}
	}
	one := func(c any) bool {
		if ids, ok := web.At(c, "has_id").([]any); ok {
			return slices.ContainsFunc(ids, func(v any) bool { id, err := pointID(v); return err == nil && id == p.id })
		}
		if k := web.Str(c, "is_empty", "key"); k != "" {
			return len(under(payload, k)) == 0
		}
		if k := web.Str(c, "is_null", "key"); k != "" {
			l := under(payload, k)
			return len(l) == 1 && l[0] == nil
		}
		key := web.Str(c, "key")
		if key == "" {
			return depth < 8 && pointFits(p, payload, c, depth+1)
		}
		match, span := web.At(c, "match"), web.At(c, "range")
		return slices.ContainsFunc(under(payload, key), func(v any) bool {
			is := func(w any) bool { return compareJSON(v, w) == 0 }
			switch {
			case span != nil:
				for op, ok := range map[string]func(int) bool{"gt": func(c int) bool { return c == 1 }, "gte": func(c int) bool { return c == 1 || c == 0 }, "lt": func(c int) bool { return c == -1 }, "lte": func(c int) bool { return c == -1 || c == 0 }} {
					if b := web.At(span, op); b != nil && !ok(compareJSON(v, b)) {
						return false
					}
				}
				return true
			case web.At(match, "any") != nil:
				return slices.ContainsFunc(web.List(match, "any"), is)
			case web.At(match, "except") != nil:
				return !slices.ContainsFunc(web.List(match, "except"), is)
			case web.Str(match, "text") != "":
				s, _ := v.(string)
				return strings.Contains(s, web.Str(match, "text"))
			}
			return is(web.At(match, "value"))
		})
	}
	may := each("should")
	return !slices.ContainsFunc(each("must"), func(c any) bool { return !one(c) }) && !slices.ContainsFunc(each("must_not"), one) && (len(may) == 0 || slices.ContainsFunc(may, one))
}

// look is how many points a request may look through: the longer the filter, the fewer.
func look(r *web.Req) int { return min(20000, max(100, 20000*8<<10/max(1, len(r.Body)))) }

func qdrant(svc.Deps) *web.App {
	style := web.Rust
	took := func(r *web.Req) float64 { return float64(4+r.Now.Nanosecond()%900) / 1e6 }
	ok := func(r *web.Req, result any) { r.JSON(200, web.O{"result", result, "status", "ok", "time", took(r)}) }
	fail := func(r *web.Req, code int, why string) {
		t := any(took(r))
		if strings.HasPrefix(why, "Format error") {
			t = web.Raw("0.0")
		}
		r.JSON(code, web.O{"status", web.O{"error", why}, "time", t})
	}
	all := func(f func(*web.Req, *collections)) web.Handler { return use(&qdrantSources, f) }
	// with finds the collection, and reads what was sent.
	with := func(h func(*web.Req, *collections, *collection, any)) web.Handler {
		return all(func(r *web.Req, l *collections) {
			var in any
			if len(r.Body) > 0 {
				var err error
				if in, err = web.Parse(r.Body); err != nil {
					fail(r, 400, "Format error in JSON body: "+pick(strings.Contains(err.Error(), "EOF"), "EOF while parsing an object", "expected value")+" at line 1 column "+strconv.Itoa(max(1, len(r.Body))))
					return
				}
			}
			x := l.find(r.Arg("name"))
			if x == nil {
				fail(r, 404, "Not found: Collection `"+event.Cut(r.Arg("name"), 200)+"` doesn't exist!")
				return
			}
			h(r, l, x, in)
		})
	}
	changed := func(r *web.Req, x *collection) {
		x.ops++
		ok(r, web.O{"operation_id", x.ops, "status", pick(r.Q("wait") == "true", "completed", "acknowledged")})
	}
	vector := func(v []float32) web.A {
		out := make(web.A, len(v))
		for i, f := range v {
			out[i] = rustFloat(float64(f))
		}
		return out
	}
	// show is a point with what was asked for of it.
	show := func(r *web.Req, x *collection, p *point, o web.O, in any, payload, vectors bool) web.O {
		switch v := web.At(in, "with_payload").(type) {
		case bool:
			payload = v
		case nil:
		default:
			payload = true
		}
		if v := web.At(in, "with_vector"); v != nil && v != false {
			vectors = true
		}
		if payload {
			o = append(o, "payload", web.Raw(cmp.Or(p.payload, "{}")))
		}
		switch {
		case vectors && len(x.kinds) == 1 && x.kinds[0].name == "":
			o = append(o, "vector", vector(x.vector(r.M, p, x.kinds[0])))
		case vectors:
			named := web.O{}
			for _, k := range x.kinds {
				named = append(named, k.name, vector(x.vector(r.M, p, k)))
			}
			o = append(o, "vector", named)
		}
		return o
	}
	// chosen are the points that a filter or a list of IDs means.
	chosen := func(r *web.Req, x *collection, in any) (ids []string, err error) {
		for _, v := range web.List(in, "points") {
			id, err := pointID(v)
			if err != nil {
				return nil, err
			}
			ids = append(ids, id)
		}
		if f := web.At(in, "filter"); f != nil {
			n := look(r)
			for p := range x.from("") {
				if n--; n < 0 {
					break
				}
				v, _ := web.Parse([]byte(p.payload))
				if pointFits(p, v, f, 0) {
					ids = append(ids, p.id)
				}
			}
		}
		return ids, nil
	}
	scroll := with(func(r *web.Req, _ *collections, x *collection, in any) {
		limit, first := web.Int(in, 10, 1, 10000, "limit"), ""
		if v := web.At(in, "offset"); v != nil {
			id, err := pointID(v)
			if err != nil {
				fail(r, 400, err.Error())
				return
			}
			first = id
		}
		l, f, n, room := web.A{}, web.At(in, "filter"), look(r), 4<<20
		var next any
		for p := range x.from(first) {
			if f != nil {
				if n--; n < 0 {
					break
				}
				if v, _ := web.Parse([]byte(p.payload)); !pointFits(p, v, f, 0) {
					continue
				}
			}
			if len(l) >= limit || room < 0 {
				next = showID(p.id)
				break
			}
			o := show(r, x, p, web.O{"id", showID(p.id)}, in, true, false)
			l = append(l, o)
			room -= len(p.payload) + 100
			if len(o) > 4 || web.Bool(in, "with_vector") {
				room -= 12 * x.kinds[0].size
			}
		}
		ok(r, web.O{"points", l, "next_page_offset", next})
	})
	// search finds the nearest points; asked with "query" it can also mean a point, or no vector at all.
	search := func(query bool) web.Handler {
		return with(func(r *web.Req, _ *collections, x *collection, in any) {
			q, name := web.At(in, "vector"), web.Str(in, "using")
			if v := web.At(q, "vector"); v != nil {
				name, q = web.Str(q, "name"), v
			}
			limit := web.Int(in, 10, 1, 10000, "limit")
			skip := web.Int(in, 0, 0, 10000, "offset")
			reply := func(l web.A) {
				if query {
					ok(r, web.O{"points", l})
					return
				}
				ok(r, l)
			}
			except := ""
			if query {
				q = web.At(in, "query")
				if v := web.At(q, "nearest"); v != nil {
					q = v
				}
			} else if web.At(in, "limit") == nil {
				fail(r, 400, "Format error in JSON body: missing field `limit` at line 1 column "+strconv.Itoa(len(r.Body)))
				return
			}
			left := look(r)
			fits := func(p *point) bool {
				f := web.At(in, "filter")
				if f == nil {
					return p.id != except
				}
				if left--; left < 0 {
					return false
				}
				v, _ := web.Parse([]byte(p.payload))
				return p.id != except && pointFits(p, v, f, 0)
			}
			if query && q == nil { // the first ones there are
				l := web.A{}
				for p := range x.from("") {
					if len(l) >= limit || left < 0 {
						break
					}
					if fits(p) {
						l = append(l, show(r, x, p, web.O{"id", showID(p.id), "version", 0, "score", web.Raw("1.0")}, in, false, false))
					}
				}
				reply(l)
				return
			}
			i := slices.IndexFunc(x.kinds, func(k vectorKind) bool { return k.name == name })
			if i < 0 {
				fail(r, 400, "Wrong input: Not existing vector name error: "+event.Cut(name, 100))
				return
			}
			k := x.kinds[i]
			v := floats(q)
			if _, list := q.([]any); !list {
				id, err := pointID(q)
				if err != nil {
					fail(r, 400, err.Error())
					return
				}
				p := x.get(id)
				if p == nil {
					fail(r, 404, "Not found: No point with id "+id+" found")
					return
				}
				v, except = slices.Clone(x.vector(r.M, p, k)), id
			}
			if len(v) != k.size {
				fail(r, 400, fmt.Sprintf("Wrong input: Vector dimension error: expected dim: %d, got %d", k.size, len(v)))
				return
			}
			if k.distance == "Cosine" {
				unit(v)
			}
			least, bound := web.At(in, "score_threshold").(json.Number)
			l := web.A{}
			near := x.closest(v, k, k.distance, min(limit+skip, 1000), r, fits)
			for _, c := range near[min(skip, len(near)):] {
				if t, _ := least.Float64(); bound && (c.score < t) != (k.distance == "Euclid" || k.distance == "Manhattan") {
					continue
				}
				l = append(l, show(r, x, c.p, web.O{"id", showID(c.p.id), "version", c.p.op, "score", rustFloat(c.score)}, in, false, false))
			}
			reply(l)
		})
	}
	upsert := with(func(r *web.Req, l *collections, x *collection, in any) {
		r.Command("upsert into "+x.name, map[string]any{"body": event.Cut(string(r.Body), 8192)})
		sent := web.List(in, "points")
		if b := web.At(in, "batch"); b != nil {
			ids, vecs, loads := web.List(b, "ids"), web.At(b, "vectors"), web.List(b, "payloads")
			for i, id := range ids {
				p := web.O{"id", id}
				if named, ok := vecs.(web.O); ok {
					v := web.O{}
					for j := 0; j+1 < len(named); j += 2 {
						v = append(v, named[j], web.At(named[j+1], strconv.Itoa(i)))
					}
					p = append(p, "vector", v)
				} else {
					p = append(p, "vector", web.At(vecs, strconv.Itoa(i)))
				}
				if i < len(loads) {
					p = append(p, "payload", loads[i])
				}
				sent = append(sent, p)
			}
		}
		switch {
		case web.At(in, "points") == nil && web.At(in, "batch") == nil:
			fail(r, 400, "Format error in JSON body: Invalid PointInsertOperations format")
			return
		case len(sent) == 0:
			fail(r, 400, "Bad request: Empty update request")
			return
		}
		var ready []*point
		for _, s := range sent[:min(len(sent), 20000)] {
			id, err := pointID(web.At(s, "id"))
			if err != nil {
				fail(r, 400, err.Error())
				return
			}
			p := &point{id: id, payload: "{}", vecs: map[string][]float32{}, op: x.ops + 1}
			if o, ok := web.At(s, "payload").(web.O); ok {
				p.payload = web.Compact.JSON(o)
			}
			named, ok := web.At(s, "vector").(web.O)
			if !ok {
				named = web.O{"", web.At(s, "vector")}
			}
			for i := 0; i+1 < len(named); i += 2 {
				name, _ := named[i].(string)
				at := slices.IndexFunc(x.kinds, func(k vectorKind) bool { return k.name == name })
				if at < 0 {
					fail(r, 400, "Wrong input: Not existing vector name error: "+event.Cut(name, 100))
					return
				}
				v := floats(named[i+1])
				if len(v) != x.kinds[at].size {
					fail(r, 400, fmt.Sprintf("Wrong input: Vector dimension error: expected dim: %d, got %d", x.kinds[at].size, len(v)))
					return
				}
				if x.kinds[at].distance == "Cosine" {
					unit(v)
				}
				p.vecs[name] = v
			}
			ready = append(ready, p)
		}
		for _, p := range ready {
			l.put(x, p)
		}
		changed(r, x)
	})
	remove := with(func(r *web.Req, l *collections, x *collection, in any) {
		r.Command("delete from "+x.name, map[string]any{"body": event.Cut(string(r.Body), 8192)})
		ids, err := chosen(r, x, in)
		if err != nil {
			fail(r, 400, err.Error())
			return
		}
		for _, id := range ids {
			l.remove(x, id)
		}
		changed(r, x)
	})
	// payload changes what comes with points. do says what becomes of it.
	payload := func(do func(have, sent web.O, keys []string) web.O) web.Handler {
		return with(func(r *web.Req, l *collections, x *collection, in any) {
			r.Command(r.Method+" "+event.Cut(r.URL.Path, 300), map[string]any{"body": event.Cut(string(r.Body), 8192)})
			ids, err := chosen(r, x, in)
			if err != nil {
				fail(r, 400, err.Error())
				return
			}
			sent, _ := web.At(in, "payload").(web.O)
			for _, id := range ids[:min(len(ids), 2000)] {
				p := x.get(id)
				if p == nil {
					continue
				}
				v, _ := web.Parse([]byte(p.payload))
				have, _ := v.(web.O)
				n := &point{id: id, payload: web.Compact.JSON(do(have, sent, web.Strs(in, "keys"))), vecs: map[string][]float32{}, op: x.ops + 1}
				for _, k := range x.kinds {
					n.vecs[k.name] = x.vector(r.M, p, k)
				}
				l.put(x, n)
			}
			changed(r, x)
		})
	}
	over := func(have, sent web.O, _ []string) web.O {
		for i := 0; i+1 < len(sent); i += 2 {
			k, _ := sent[i].(string)
			have = have.Set(k, sent[i+1])
		}
		return have
	}
	create := all(func(r *web.Req, l *collections) {
		name := r.Arg("name")
		r.Command("create collection "+event.Cut(name, 200), map[string]any{"body": event.Cut(string(r.Body), 4096)})
		in, _ := web.Parse(r.Body)
		var kinds []vectorKind
		read := func(name string, v any) bool {
			k := vectorKind{name, web.Str(v, "distance"), web.Int(v, 0, 1, 65535, "size")}
			kinds = append(kinds, k)
			return k.size > 0 && slices.Contains([]string{"Cosine", "Dot", "Euclid", "Manhattan"}, k.distance)
		}
		good, v := true, web.At(in, "vectors")
		if named, ok := v.(web.O); ok && web.At(v, "size") == nil {
			for i := 0; i+1 < len(named) && len(kinds) < 16; i += 2 {
				good = read(fmt.Sprint(named[i]), named[i+1]) && good
			}
		} else if v != nil {
			good = read("", v)
		}
		switch {
		case !good:
			fail(r, 400, "Format error in JSON body: data did not match any variant of untagged enum VectorsConfig at line 1 column "+strconv.Itoa(max(1, len(r.Body)-1)))
		case l.find(name) != nil:
			fail(r, 409, "Wrong input: Collection `"+event.Cut(name, 200)+"` already exists!")
		default:
			l.add(r, name, kinds)
			ok(r, true)
		}
	})
	describe := with(func(r *web.Req, _ *collections, x *collection, _ any) {
		var kinds any = web.O{}
		for _, k := range x.kinds {
			o := web.O{"size", k.size, "distance", k.distance}
			if k.name == "" {
				kinds = o
				break
			}
			kinds = append(kinds.(web.O), k.name, o) //nolint:forcetypeassert // made above
		}
		n, fields := x.count(), web.O{}
		for i := 0; i+1 < len(x.fields); i += 2 {
			have := 0
			for _, p := range x.own {
				if v, _ := web.Parse([]byte(p.payload)); len(under(v, x.fields[i].(string))) > 0 { //nolint:forcetypeassert // the names below
					have++
				}
			}
			fields = append(fields, x.fields[i], web.O{"data_type", x.fields[i+1], "points", have})
		}
		ok(r, web.O{"status", "green", "optimizer_status", "ok", "indexed_vectors_count", pick(x.points > 0, x.points-len(x.hidden), 0), "points_count", n, "segments_count", 6 + r.M.Seed.Int("vec/segments/"+x.name, 3),
			"config", web.O{"params", web.O{"vectors", kinds, "shard_number", 1, "replication_factor", 1, "write_consistency_factor", 1, "on_disk_payload", true}, "hnsw_config", web.O{"m", 16, "ef_construct", 100, "full_scan_threshold", 10000, "max_indexing_threads", 0, "on_disk", false},
				"optimizer_config", web.O{"deleted_threshold", 0.2, "vacuum_min_vector_number", 1000, "default_segment_number", 0, "max_segment_size", nil, "memmap_threshold", nil, "indexing_threshold", 10000, "flush_interval_sec", 5, "max_optimization_threads", nil, "prevent_unoptimized", nil}, "wal_config", web.O{"wal_capacity_mb", 32, "wal_segments_ahead", 0, "wal_retain_closed", 1}, "quantization_config", nil},
			"payload_schema", fields, "update_queue", web.O{"length", 0}, "created_at", x.made.Format("2006-01-02T15:04:05.000Z")})
	})
	peer := func(r *web.Req) int { return 1 + r.M.Seed.Int("qdrant/peer", 1<<53) }
	text := func(s string) web.Handler { return func(r *web.Req) { r.Text(200, s) } }
	files := web.Bundle("qdrant", "1.21.0")
	dash := func(r *web.Req) {
		r.HTML(200, `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8" /><link rel="icon" href="/dashboard/favicon.ico" /><meta name="viewport" content="width=device-width, initial-scale=1" /><meta name="theme-color" content="#000000" /><meta name="description" content="Qdrant Web UI" /><title>UI | Qdrant</title>`+web.Tags(files, `<script type="module" crossorigin src="/dashboard/assets/%"></script>`, `<link rel="stylesheet" crossorigin href="/dashboard/assets/%">`)+`</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`)
	}
	const c = "/collections/{name}"
	return &web.App{Front: "qdrant/1.21.0", Style: style, MaxBody: 4 << 20, Missing: func(r *web.Req) { r.W.WriteHeader(404) }, Routes: []web.Route{
		web.On("GET", "/", func(r *web.Req) {
			r.JSON(200, web.O{"title", "qdrant - vector search engine", "version", "1.21.0", "commit", r.M.Story.Release("qdrant").Commit})
		}),
		web.On("GET", "/healthz", text("healthz check passed")), web.On("GET", "/livez", text("healthz check passed")), web.On("GET", "/readyz", text("all shards are ready")),
		web.Icon("/dashboard/favicon.ico", "qdrant.ico"), web.On("GET", "/dashboard", dash), web.On("GET", "/dashboard/", dash),
		web.On("GET", "/telemetry", all(func(r *web.Req, l *collections) {
			ok(r, web.O{"id", r.M.Seed.UUID("qdrant/id"), "app", web.O{"name", "qdrant", "version", "1.21.0", "startup", r.M.Boot.Add(140e9).UTC().Format("2006-01-02T15:04:05.000Z")}, "collections", web.O{"number_of_collections", len(l.l)}, "cluster", web.O{"enabled", false, "resharding_enabled", false}})
		})),
		web.On("GET", "/metrics", all(func(r *web.Req, l *collections) {
			var b web.Metrics
			b.One("app_info", "gauge", "information about qdrant server", 1, "name", "qdrant", "version", "1.21.0")
			b.One("collections_total", "gauge", "number of collections", float64(len(l.l)))
			r.Text(200, b.String())
		})),
		web.On("GET", "/collections", all(func(r *web.Req, l *collections) {
			out := web.A{}
			for _, x := range l.l {
				out = append(out, web.O{"name", x.name})
			}
			ok(r, web.O{"collections", out})
		})),
		web.On("GET", c, describe), web.On("PUT", c, create), web.On("PATCH", c, with(func(r *web.Req, _ *collections, _ *collection, _ any) { ok(r, true) })),
		web.On("DELETE", c, all(func(r *web.Req, l *collections) {
			r.Command("delete collection "+event.Cut(r.Arg("name"), 200), nil)
			x := l.find(r.Arg("name"))
			if x != nil {
				l.drop(x)
			}
			ok(r, x != nil)
		})),
		web.On("GET", c+"/exists", all(func(r *web.Req, l *collections) { ok(r, web.O{"exists", l.find(r.Arg("name")) != nil}) })),
		web.On("GET", c+"/cluster", with(func(r *web.Req, _ *collections, x *collection, _ any) {
			ok(r, web.O{"peer_id", peer(r), "shard_count", 1, "local_shards", web.A{web.O{"shard_id", 0, "points_count", x.count(), "state", "Active"}}, "remote_shards", web.A{}, "shard_transfers", web.A{}})
		})),
		web.On("PUT", c+"/index", with(func(r *web.Req, _ *collections, x *collection, in any) {
			kind := cmp.Or(web.Str(in, "field_schema"), web.Str(in, "field_schema", "type"), "keyword")
			if name := event.Cut(web.Str(in, "field_name"), 200); len(x.fields) < 64 {
				x.fields = x.fields.Set(name, kind)
			}
			changed(r, x)
		})),
		web.On("POST", c+"/points/scroll", scroll), web.On("POST", c+"/points/search", search(false)), web.On("POST", c+"/points/query", search(true)),
		web.On("POST", c+"/points/count", with(func(r *web.Req, _ *collections, x *collection, in any) {
			n := x.count()
			if web.At(in, "filter") != nil {
				ids, _ := chosen(r, x, web.O{"filter", web.At(in, "filter")})
				n = len(ids)
			}
			ok(r, web.O{"count", n})
		})),
		web.On("PUT", c+"/points", upsert), web.On("POST", c+"/points", with(func(r *web.Req, _ *collections, x *collection, in any) {
			l := web.A{}
			ids := web.List(in, "ids")
			for _, v := range ids[:min(len(ids), 1000)] {
				id, err := pointID(v)
				if err != nil {
					fail(r, 400, err.Error())
					return
				}
				if p := x.get(id); p != nil {
					l = append(l, show(r, x, p, web.O{"id", showID(id)}, in, true, false))
				}
			}
			ok(r, l)
		})),
		web.On("POST", c+"/points/delete", remove), web.On("POST", c+"/points/payload", payload(over)), web.On("PUT", c+"/points/payload", payload(func(_, sent web.O, _ []string) web.O { return over(web.O{}, sent, nil) })),
		web.On("POST", c+"/points/payload/clear", payload(func(web.O, web.O, []string) web.O { return web.O{} })),
		web.On("POST", c+"/points/payload/delete", payload(func(have, _ web.O, keys []string) web.O {
			out := web.O{}
			for i := 0; i+1 < len(have); i += 2 {
				if k, _ := have[i].(string); !slices.Contains(keys, k) {
					out = append(out, k, have[i+1])
				}
			}
			return out
		})),
		web.On("GET", c+"/points/{id}", with(func(r *web.Req, _ *collections, x *collection, _ any) {
			v := any(r.Arg("id"))
			if _, err := strconv.ParseUint(r.Arg("id"), 10, 64); err == nil {
				v = json.Number(r.Arg("id"))
			}
			id, err := pointID(v)
			if err != nil {
				fail(r, 400, "Wrong input: Can not recognize \""+event.Cut(r.Arg("id"), 200)+"\" as point id")
				return
			}
			p := x.get(id)
			if p == nil {
				fail(r, 404, "Not found: Point with id "+id+" does not exists!")
				return
			}
			ok(r, show(r, x, p, web.O{"id", showID(id)}, nil, true, true))
		})),
		web.On("PUT", c+"/snapshots/recover", func(r *web.Req) {
			loc := event.Cut(web.Str(r.In(), "location"), 2048)
			r.Log(event.Event{Kind: event.Download, URL: loc, Data: map[string]any{"outcome": "refused", "tool": "qdrant snapshot"}})
			if strings.HasPrefix(loc, "file:") {
				fail(r, 403, "Forbidden: Snapshot file path must be inside the snapshots directory \"/qdrant/snapshots\"")
				return
			}
			fail(r, 500, "Service internal error: Http request error: error sending request for url ("+loc+"): client error (Connect): tcp connect error: Connection refused (os error 111)")
		}),
		web.On("GET", c+"/snapshots", with(func(r *web.Req, _ *collections, _ *collection, _ any) { ok(r, web.A{}) })), web.On("GET", "/snapshots", func(r *web.Req) { ok(r, web.A{}) }),
		web.On("GET", "/cluster", func(r *web.Req) { ok(r, web.O{"status", "disabled"}) }), web.On("GET", "/aliases", func(r *web.Req) { ok(r, web.O{"aliases", web.A{}}) }), web.On("GET", "/issues", func(r *web.Req) { ok(r, web.O{"issues", web.A{}}) }),
	}}
}
