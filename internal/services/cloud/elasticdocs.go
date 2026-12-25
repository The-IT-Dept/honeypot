package cloud

import (
	"cmp"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"iter"
	"maps"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/cloud/esquery"
)

// esDocID is the ID that Elasticsearch makes for a document that came without one: a count, the time and the machine's
// address, shuffled.
func esDocID(m *identity.Machine, seq int, at time.Time) string {
	t, mac := at.UnixMilli(), m.Seed.Hex("es/mac", 12)
	b := []byte{byte(seq), byte(seq >> 16), byte(t >> 16), byte(t >> 24), byte(t >> 32), byte(t >> 40), 0, 0, 0, 0, 0, 0, byte(t >> 8), byte(seq >> 8), byte(t)}
	for i := range 6 {
		n, _ := strconv.ParseUint(mac[2*i:2*i+2], 16, 8)
		b[6+i] = byte(n)
	}
	return base64.URLEncoding.EncodeToString(b)
}

// id is that of a document that is made on demand, and which tells its place again.
func (x *index) id(m *identity.Machine, n int) string {
	return esDocID(m, m.Seed.Int("es/seq/"+x.name, 1<<24)+n, m.Installed.Add(time.Duration(m.Seed.Int("es/at/"+x.name, 90*86400))*time.Second+time.Duration(n/900)*time.Millisecond))
}

func (x *index) place(m *identity.Machine, id string) (int, bool) {
	b, err := base64.URLEncoding.DecodeString(id)
	if err != nil || len(b) != 15 || x.hidden[id] {
		return 0, false
	}
	n := (int(b[0]) | int(b[13])<<8 | int(b[1])<<16) - m.Seed.Int("es/seq/"+x.name, 1<<24)&(1<<24-1)
	n &= 1<<24 - 1
	return n, n < x.base && x.id(m, n) == id
}

func (x *index) made(r *web.Req, n int) *esquery.Doc {
	return &esquery.Doc{Index: x.name, ID: x.id(r.M, n), Source: x.doc(r.M, r.Now, n), Mapping: x.mapping, Version: 1, Seq: n}
}

// open is a document that was kept, to be looked at.
func (x *index) open(d *esquery.Doc) *esquery.Doc {
	v, _ := web.Parse([]byte(d.Text))
	src, _ := v.(web.O)
	return &esquery.Doc{Index: x.name, ID: d.ID, Text: d.Text, Source: src, Mapping: x.mapping, Version: d.Version, Seq: d.Seq}
}

// find is the document with an ID, or nil.
func (x *index) find(r *web.Req, id string) *esquery.Doc {
	for _, d := range x.kept {
		if d.ID == id {
			return x.open(d)
		}
	}
	if n, ok := x.place(r.M, id); ok {
		return x.made(r, n)
	}
	return nil
}

// from gives the documents after so many.
func (x *index) from(r *web.Req, skip int) iter.Seq[*esquery.Doc] {
	return func(yield func(*esquery.Doc) bool) {
		for n := 0; n < x.base; n++ {
			if len(x.hidden) > 0 && x.hidden[x.id(r.M, n)] {
				continue
			}
			if skip > 0 {
				skip--
			} else if !yield(x.made(r, n)) {
				return
			}
		}
		for _, d := range x.kept[min(skip, len(x.kept)):] {
			if !yield(x.open(d)) {
				return
			}
		}
	}
}

// see is an index as the source sees it.
func (l *library) see(r *web.Req, name string) index {
	for _, x := range l.all(r) {
		if x.name == name {
			return x
		}
	}
	return index{name: name}
}

const docCost = 200 // of what is kept beside a document's text

// put writes a document in place of the one that had its ID, whose version was. It reports false when there is no room for
// more; past what is kept for a source documents are only counted.
func (l *library) put(r *web.Req, name, id, text string, was int) (d *esquery.Doc, ok bool) {
	x := l.own(r, name)
	if x == nil || l.docs >= maxDocs {
		return nil, false
	}
	l.docs++
	x.seq++
	d = &esquery.Doc{ID: id, Text: text, Version: was + 1, Seq: x.seq - 1}
	if was > 0 {
		l.remove(r, name, id)
	}
	x.docs++
	x.size += int64(len(text)) + 4200/int64(1+x.docs/8)
	if cost := len(text) + len(id) + docCost; l.bytes+cost <= maxText {
		x.kept = append(x.kept, d)
		l.bytes += cost
	}
	return d, true
}

// remove takes a document away, whether the source wrote it or not.
func (l *library) remove(r *web.Req, name, id string) {
	x := l.own(r, name)
	if x == nil {
		return
	}
	if i := slices.IndexFunc(x.kept, func(d *esquery.Doc) bool { return d.ID == id }); i >= 0 {
		l.bytes -= len(x.kept[i].Text) + len(id) + docCost
		x.kept = slices.Delete(x.kept, i, i+1)
		x.docs--
	} else if len(x.hidden) < maxScan {
		if x.hidden == nil {
			x.hidden = map[string]bool{}
		}
		x.hidden[id] = true
		x.docs--
	}
}

func esText(v any) string { return web.Compact.JSON(v) }

// written is the answer to a change of one document.
func (l *library) written(name, id, result string, version, seq int) web.O {
	copies := slices.ContainsFunc(l.made, func(x *index) bool { return x.name == name && x.copies })
	return web.O{"_index", name, "_id", id, "_version", version, "result", result, "_shards", web.O{"total", pick(copies, 2, 1), "successful", 1, "failed", 0}, "_seq_no", seq, "_primary_term", 1}
}

func esConflict(id string, have int) (kind, reason string) {
	return "version_conflict_engine_exception", "[" + id + "]: version conflict, document already exists (current version [" + strconv.Itoa(have) + "])"
}

func esWrite(r *web.Req, l *library) {
	name, id := event.Cut(r.Arg("index"), 200), event.Cut(r.Arg("id"), 200)
	if strings.HasPrefix(name, "_") || strings.HasPrefix(r.Arg("type"), "_") && !slices.Contains([]string{"_doc", "_create"}, r.Arg("type")) {
		r.App.Missing(r)
		return
	}
	v, err := web.Parse(r.Body)
	doc, ok := v.(web.O)
	r.Command("index "+name, map[string]any{"document": string(r.Body)})
	if err != nil || !ok {
		esError(r, 400, "document_parsing_exception", "[1:1] failed to parse")
		return
	}
	was := 0
	if id == "" {
		id = esDocID(r.M, l.docs+r.M.Seed.Int("es/count", 1<<24), r.Now)
	} else {
		x := l.see(r, name)
		if d := x.find(r, id); d != nil {
			was = d.Version
		}
	}
	if was > 0 && (r.Arg("type") == "_create" || r.Q("op_type") == "create") {
		kind, reason := esConflict(id, was)
		esError(r, 409, kind, reason, "index_uuid", esID(r.M, name), "shard", "0", "index", name)
		return
	}
	d, ok := l.put(r, name, id, esText(doc), was)
	if !ok {
		esFull(r)
		return
	}
	if was == 0 {
		r.W.Set("Location", "/"+name+"/_doc/"+url.PathEscape(id))
	}
	esSend(r, pick(was > 0, 200, 201), l.written(name, id, pick(was > 0, "updated", "created"), d.Version, d.Seq))
}

func esGet(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	source := strings.Contains(r.URL.Path, "/_source/")
	for _, x := range hit {
		if d := x.find(r, r.Arg("id")); d != nil {
			if source {
				esSend(r, 200, d.Source)
				return
			}
			esSend(r, 200, web.O{"_index", x.name, "_id", d.ID, "_version", d.Version, "_seq_no", d.Seq, "_primary_term", 1, "found", true, "_source", d.Source})
			return
		}
	}
	id := event.Cut(r.Arg("id"), 200)
	if source {
		esError(r, 404, "resource_not_found_exception", "Document not found ["+r.Arg("index")+"]/["+id+"]")
		return
	}
	esSend(r, 404, web.O{"_index", r.Arg("index"), "_id", id, "found", false})
}

// esMany is _mget.
func esMany(r *web.Req, l *library) {
	v, _ := web.Parse(r.Body)
	want := web.List(v, "docs")
	for _, id := range web.Strs(v, "ids") {
		want = append(want, web.O{"_id", id})
	}
	if len(want) == 0 {
		esError(r, 400, "action_request_validation_exception", "Validation Failed: 1: no documents to get;")
		return
	}
	docs := web.A{}
	for _, w := range want[:min(len(want), 500)] {
		name, id := event.Cut(cmp.Or(web.Str(w, "_index"), r.Arg("index")), 200), event.Cut(web.Str(w, "_id"), 200)
		x := l.see(r, name)
		if d := x.find(r, id); d != nil {
			docs = append(docs, web.O{"_index", name, "_id", id, "_version", d.Version, "_seq_no", d.Seq, "_primary_term", 1, "found", true, "_source", d.Source})
		} else {
			docs = append(docs, web.O{"_index", name, "_id", id, "found", false})
		}
	}
	esSend(r, 200, web.O{"docs", docs})
}

func esRemove(r *web.Req, l *library) {
	name, id := event.Cut(r.Arg("index"), 200), event.Cut(r.Arg("id"), 200)
	r.Command("delete "+name+"/"+id, nil)
	if _, ok := l.indices(r); !ok {
		return
	}
	x := l.see(r, name)
	d := x.find(r, id)
	if d == nil {
		esSend(r, 404, l.written(name, id, "not_found", 1, x.seq))
		return
	}
	l.remove(r, name, id)
	esSend(r, 200, l.written(name, id, "deleted", d.Version+1, l.next(r, name)))
}

// next counts a change of an index that leaves nothing to keep.
func (l *library) next(r *web.Req, name string) int {
	if x := l.own(r, name); x != nil {
		x.seq++
	}
	x := l.see(r, name)
	return x.seq - 1
}

var (
	esSets  = regexp.MustCompile(`ctx\._source\.([\w.]+)\s*(\+?=)\s*(?:params\.(\w+)|'([^']*)'|"([^"]*)"|(-?\d+(?:\.\d+)?)|(true|false))\s*(?:;|$)`)
	errNoop = errors.New("nothing changed")
)

// esChange works out what an update makes of a document, which is nil when there is none.
func esChange(r *web.Req, src web.O, in any) (web.O, error) {
	part, _ := web.At(in, "doc").(web.O)
	script := web.At(in, "script")
	if src == nil {
		up, ok := web.At(in, "upsert").(web.O)
		switch {
		case web.Bool(in, "doc_as_upsert") && part != nil:
			return part, nil
		case ok:
			return up, nil
		}
		return nil, &esquery.Fault{Kind: "document_missing_exception", Reason: "document missing"}
	}
	if part != nil {
		out := esMerge(src, part, 0)
		if esText(out) == esText(src) {
			return src, errNoop
		}
		return out, nil
	}
	if script == nil {
		return nil, &esquery.Fault{Kind: "action_request_validation_exception", Reason: "Validation Failed: 1: script or doc is missing;"}
	}
	text := cmp.Or(web.Str(script), web.Str(script, "source"), web.Str(script, "inline"))
	r.Log(event.Event{Kind: event.Command, Command: strings.Join(javaCommands(text), "\n"), Data: map[string]any{"script": event.Cut(text, 8192), "outcome": "pretended"}})
	out := src
	for _, m := range esSets.FindAllStringSubmatch(text, 32) {
		var v any
		switch {
		case m[3] != "":
			v = web.At(script, "params", m[3])
		case m[6] != "":
			v = web.Raw(m[6])
		case m[7] != "":
			v = web.Raw(m[7])
		default:
			v = m[4] + m[5]
		}
		if m[2] == "+=" {
			a, ok := esquery.Number(web.At(out, m[1]))
			if b, ok2 := esquery.Number(v); ok && ok2 {
				v = web.Raw(strconv.FormatFloat(a+b, 'f', -1, 64))
			} else {
				v = fmt.Sprint(web.At(out, m[1])) + fmt.Sprint(v)
			}
		}
		out = altered(out, m[1], v)
	}
	return out, nil
}

// esMerge lays the fields of one document over another's, those of objects in it too.
func esMerge(a, b web.O, depth int) web.O {
	a = slices.Clone(a)
	at := make(map[string]int, len(a)/2)
	for i := len(a) - 2; i >= 0; i -= 2 { // the first of two with the same name counts
		k, _ := a[i].(string)
		at[k] = i + 1
	}
	for i := 0; i+1 < len(b); i += 2 {
		k, _ := b[i].(string)
		v := b[i+1]
		j, ok := at[k]
		if !ok {
			a = append(a, k, v)
			at[k] = len(a) - 1
			continue
		}
		x, ok := a[j].(web.O)
		if y, ok2 := v.(web.O); ok && ok2 && depth < 64 {
			v = esMerge(x, y, depth+1)
		}
		a[j] = v
	}
	return a
}

func esUpdate(r *web.Req, l *library) {
	name, id := event.Cut(r.Arg("index"), 200), event.Cut(r.Arg("id"), 200)
	r.Command("update "+name+"/"+id, map[string]any{"document": string(r.Body)})
	in, err := web.Parse(r.Body)
	if _, ok := in.(web.O); err != nil || !ok {
		esError(r, 400, "x_content_parse_exception", "[1:1] [UpdateRequest] failed to parse object")
		return
	}
	code, o := l.update(r, name, id, in)
	esSend(r, code, o)
}

func (l *library) update(r *web.Req, name, id string, in any) (int, web.O) {
	x := l.see(r, name)
	d := x.find(r, id)
	was, src := 0, web.O(nil)
	if d != nil {
		was, src = d.Version, d.Source
	}
	out, err := esChange(r, src, in)
	if errors.Is(err, errNoop) {
		o := l.written(name, id, "noop", was, d.Seq)
		return 200, o.Set("_shards", web.O{"total", 0, "successful", 0, "failed", 0})
	}
	if f := (*esquery.Fault)(nil); errors.As(err, &f) {
		code := 400
		why := web.O{"type", f.Kind, "reason", f.Reason}
		if f.Kind == "document_missing_exception" {
			code = 404
			why = web.O{"type", f.Kind, "reason", "[" + id + "]: document missing", "index_uuid", pick(x.docs > 0 || x.mine, esID(r.M, name), "_na_"), "shard", "0", "index", name}
		}
		return code, web.O{"error", append(web.O{"root_cause", web.A{why}}, why...), "status", code}
	}
	n, ok := l.put(r, name, id, esText(out), was)
	if !ok {
		why := web.O{"type", "es_rejected_execution_exception", "reason", "rejected execution of primary operation"}
		return 429, web.O{"error", append(web.O{"root_cause", web.A{why}}, why...), "status", 429}
	}
	return pick(was > 0, 200, 201), l.written(name, id, pick(was > 0, "updated", "created"), n.Version, n.Seq)
}

// esBulk does what is on the lines that were sent, one after the other.
func esBulk(r *web.Req, l *library) {
	items, failed := web.A{}, false
	var op, name, id string
	seen := map[string]index{}
	n := 0
	done := func(code int, o web.O) {
		if e, ok := o.Get("error").(web.O); ok {
			failed = true
			o = web.O{"_index", name, "_id", id, "status", code, "error", e[2:]}
		} else {
			o = append(o, "status", code)
		}
		items = append(items, web.O{op, o})
		op = ""
	}
	// see is what has an ID, without working out the whole view for each line.
	see := func() *esquery.Doc {
		x, ok := seen[name]
		if !ok {
			x = l.see(r, name)
			seen[name] = x
		}
		if own := l.own(r, name); own != nil {
			x.kept, x.hidden = own.kept, own.hidden
		}
		return x.find(r, id)
	}
	for line := range strings.Lines(string(r.Body)) {
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		v, err := web.Parse([]byte(line))
		o, _ := v.(web.O)
		if n++; err != nil || op == "" && len(o) == 0 {
			esError(r, 400, "illegal_argument_exception", fmt.Sprintf("Malformed action/metadata line [%d], expected START_OBJECT but found [VALUE_STRING]", n))
			return
		}
		if n > 20000 {
			break
		}
		if op == "" {
			op, _ = o[0].(string)
			if !slices.Contains([]string{"index", "create", "update", "delete"}, op) {
				esError(r, 400, "illegal_argument_exception", fmt.Sprintf("Malformed action/metadata line [%d], expected field [create], [delete], [index] or [update] but found [%s]", n, event.Cut(op, 100)))
				return
			}
			name = event.Cut(cmp.Or(web.Str(o, op, "_index"), r.Arg("index")), 200)
			id = event.Cut(web.Str(o, op, "_id"), 200)
			if op == "delete" {
				if d := see(); d != nil {
					l.remove(r, name, id)
					done(200, l.written(name, id, "deleted", d.Version+1, d.Seq+1))
				} else {
					done(404, l.written(name, id, "not_found", 1, n))
				}
			}
			continue
		}
		if op == "update" {
			done(l.update(r, name, id, o))
			continue
		}
		was := 0
		if id == "" {
			id = esDocID(r.M, l.docs+r.M.Seed.Int("es/count", 1<<24), r.Now)
		} else if d := see(); d != nil {
			was = d.Version
		}
		if was > 0 && op == "create" {
			kind, reason := esConflict(id, was)
			done(409, web.O{"error", web.O{"root_cause", nil, "type", kind, "reason", reason, "index_uuid", esID(r.M, name), "shard", "0", "index", name}})
			continue
		}
		d, ok := l.put(r, name, id, esText(o), was)
		if !ok {
			done(429, web.O{"error", web.O{"root_cause", nil, "type", "es_rejected_execution_exception", "reason", "rejected execution of primary operation"}})
			continue
		}
		done(pick(was > 0, 200, 201), l.written(name, id, pick(was > 0, "updated", "created"), d.Version, d.Seq))
	}
	if n == 0 {
		esError(r, 400, "parse_exception", "request body is required")
		return
	}
	sum, _ := r.Deps.Quarantine.Put(r.Body)
	r.Log(event.Event{Kind: event.Command, Command: "bulk " + r.Arg("index"), SHA256: sum, Size: int64(len(r.Body)), Data: map[string]any{"items": len(items), "sample": event.Cut(string(r.Body), 2048)}})
	esSend(r, 200, web.O{"errors", failed, "took", 4 + len(items)/9, "items", items})
}

// describe takes what a client says of its fields.
func (x *index) describe(m any) {
	given, _ := web.At(m, "properties").(web.O)
	if given == nil {
		return
	}
	have, _ := x.mapping.Get("properties").(web.O)
	if all := (web.O{"properties", esMerge(have, given, 0)}); len(esText(all)) < 16<<10 {
		x.mapping = all
	}
}

func esMapping(r *web.Req, l *library) {
	r.Command("PUT "+event.Cut(r.URL.Path, 300), map[string]any{"body": string(r.Body)})
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	v, _ := web.Parse(r.Body)
	for _, h := range hit {
		if x := l.own(r, h.name); x != nil {
			x.describe(v)
		}
	}
	esSend(r, 200, web.O{"acknowledged", true})
}

// properties are the fields of an index: those that were given, and what the first documents add to them.
func (x *index) properties(r *web.Req) web.O {
	out, _ := x.mapping.Get("properties").(web.O)
	n := 0
	for d := range x.from(r, max(0, x.base-1)) {
		if n++; n > 200 {
			break
		}
		out = esMerge(esFields(d, d.Source, "", 0), out, 0)
	}
	return bySorted(out)
}

func bySorted(o web.O) web.O {
	m := map[string]any{}
	for i := 0; i+1 < len(o); i += 2 {
		k, _ := o[i].(string)
		v := o[i+1]
		if in, ok := web.At(v, "properties").(web.O); ok {
			v = altered(v.(web.O), "properties", bySorted(in)) //nolint:forcetypeassert // it had a field
		}
		m[k] = v
	}
	out := web.O{}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		out = append(out, k, m[k])
	}
	return out
}

func esFields(d *esquery.Doc, src web.O, at string, depth int) (out web.O) {
	for i := 0; i+1 < len(src) && len(out) < 400 && depth < 20; i += 2 {
		k, _ := src[i].(string)
		v := src[i+1]
		if l, ok := v.([]any); ok && len(l) > 0 {
			v = l[0]
		}
		if in, ok := v.(web.O); ok {
			out = append(out, k, web.O{"properties", esFields(d, in, at+k+".", depth+1)})
			continue
		}
		switch kind := d.Kind(at + k); kind {
		case "":
		case "text":
			out = append(out, k, web.O{"type", "text", "fields", web.O{"keyword", web.O{"type", "keyword", "ignore_above", 256}}})
		default:
			out = append(out, k, web.O{"type", kind})
		}
	}
	return out
}

func esCatCount(r *web.Req, l *library) {
	hit, ok := l.indices(r)
	if !ok {
		return
	}
	n := 0
	for _, x := range hit {
		n += x.docs
	}
	r.W.Send(200, "text/plain; charset=UTF-8", fmt.Sprintf("%s%d %s %d\n", pick(r.Query().Has("v"), "epoch      timestamp count\n", ""), r.Now.Unix(), r.Now.UTC().Format("15:04:05"), n))
}

// scroll is a search that a client reads on.
type scroll struct {
	ask esAsk
	at  int
}

// esAsk is a search: where, for what and which part of it.
type esAsk struct {
	index      string
	in         any
	q          url.Values
	from, size int
}

// found is what a search comes to.
type found struct {
	docs  []*esquery.Doc // the part that was asked for
	total int
	top   any
	aggs  web.O
	names []index
}

// search works a request out. The first documents of an index stand for the rest when there are too many to look at.
func (l *library) search(r *web.Req, hit []index, a esAsk) (f found, err error) {
	q := esquery.New(r.Now)
	what := web.At(a.in, "query")
	fits, err := q.Compile(what)
	if err != nil {
		return f, err
	}
	if s := a.q.Get("q"); s != "" {
		if fits, err = q.Text(s, a.q.Get("df"), strings.EqualFold(a.q.Get("default_operator"), "and")); err != nil {
			return f, err
		}
		what = s
	}
	f.names = hit
	sort, aggs := web.At(a.in, "sort"), web.At(a.in, "aggs")
	if s := a.q.Get("sort"); s != "" {
		by := web.A{}
		for _, k := range strings.Split(s, ",") {
			by = append(by, k)
		}
		sort = by
	}
	if aggs == nil {
		aggs = web.At(a.in, "aggregations")
	}
	if _, plain := web.At(what, "match_all").(web.O); (what == nil || plain) && sort == nil && aggs == nil {
		skip := a.from
		for _, x := range hit {
			f.total += x.docs
			if len(f.docs) < a.size {
				for d := range x.from(r, skip) {
					if len(f.docs) >= a.size {
						break
					}
					d.Score = 1
					f.docs = append(f.docs, d)
				}
			}
			skip = max(0, skip-x.docs)
		}
		f.top = pick[any](len(f.docs) > 0, web.Raw("1.0"), nil)
		return f, nil
	}
	left, more := maxScan*20/max(20, q.Parts()), 0.0
	ctx := r.Context()
	scan := func(yield func(*esquery.Doc) bool) {
		for _, x := range hit {
			n := 0
			for d := range x.from(r, 0) {
				if left <= 0 || budget.Rest(ctx) != nil || !yield(d) {
					break
				}
				left--
				n++
			}
			if n > 0 && n < x.docs && len(x.kept) < n {
				more = float64(x.docs) / float64(n)
			}
		}
	}
	var all []*esquery.Doc
	var meter budget.Meter // it pays for what the answer is made of, until the request is over
	budget.Work(r.Context(), 5*time.Second, func(c context.Context) {
		ctx = c
		q.Room = func(n int) bool { return budget.Rest(ctx) == nil && meter.Take(ctx, n) }
		if all = q.Run(scan, fits); aggs != nil {
			if f.aggs, err = q.Aggregate(aggs, all); err != nil {
				return
			}
		}
		err = q.Order(all, sort)
	})
	if err != nil {
		return f, err
	}
	if f.total = len(all); more > 0 {
		f.total = int(float64(f.total) * more)
	}
	if len(all) > 0 && sort == nil && a.size > 0 {
		f.top = esquery.Float(float64(all[0].Score), 32)
	}
	all = all[min(a.from, len(all)):]
	f.docs = all[:min(a.size, len(all))]
	return f, nil
}

// esSift leaves in a source what _source asks for.
func esSift(o web.O, at string, in, out []string) web.O {
	fits := func(l []string, name string) bool {
		return slices.ContainsFunc(l, func(p string) bool {
			ok, _ := path.Match(p, name)
			return ok || strings.HasPrefix(name, p+".")
		})
	}
	res := web.O{}
	for i := 0; i+1 < len(o); i += 2 {
		name := at + fmt.Sprint(o[i])
		if fits(out, name) {
			continue
		}
		if x, ok := o[i+1].(web.O); ok && !fits(in, name) {
			if x = esSift(x, name+".", in, out); len(x) > 0 || len(in) == 0 {
				res = append(res, o[i], x)
			}
		} else if len(in) == 0 || fits(in, name) {
			res = append(res, o[i], o[i+1])
		}
	}
	return res
}

// answer writes what was found as the hits of a search.
func (f *found) answer(a esAsk) web.O {
	in, out, show := []string(nil), []string(nil), true
	switch v := web.At(a.in, "_source").(type) {
	case bool:
		show = v
	case web.O:
		in, out = web.Strs(v, "includes"), web.Strs(v, "excludes")
	default:
		in = web.Strs(a.in, "_source")
	}
	if s := a.q.Get("_source"); s == "false" {
		show = false
	} else if s = cmp.Or(a.q.Get("_source_includes"), s); s != "" && s != "true" {
		in = strings.Split(s, ",")
	}
	if s := a.q.Get("_source_excludes"); s != "" {
		out = strings.Split(s, ",")
	}
	hits, room := web.A{}, 4<<20
	for _, d := range f.docs {
		var score any = esquery.Float(float64(d.Score), 32)
		if d.Sort != nil {
			score = nil
		}
		h := web.O{"_index", d.Index, "_id", d.ID, "_score", score}
		if src := d.Source; show {
			if in != nil || out != nil {
				src = esSift(src, "", in, out)
			}
			h = append(h, "_source", src)
			room -= len(esText(src))
		}
		if d.Sort != nil {
			h = append(h, "sort", d.Sort)
		}
		if hits = append(hits, h); room < 0 {
			break
		}
	}
	o := web.O{"total", web.O{"value", f.total, "relation", "eq"}, "max_score", f.top, "hits", hits}
	if v := web.At(a.in, "track_total_hits"); f.total > 10000 && v != true && a.q.Get("track_total_hits") != "true" && a.q.Get("scroll") == "" {
		o[1] = web.O{"value", 10000, "relation", "gte"}
	}
	res := web.O{"took", 1 + f.total%7, "timed_out", false, "_shards", web.O{"total", len(f.names), "successful", len(f.names), "skipped", 0, "failed", 0}, "hits", o}
	if f.aggs != nil {
		res = append(res, "aggregations", f.aggs)
	}
	return res
}

// esRefuse answers a query that is wrong. What only a shard can see is wrapped in what the shards said.
func esRefuse(r *web.Req, name string, err error) {
	f := &esquery.Fault{Kind: "illegal_argument_exception", Reason: "failed"}
	_ = errors.As(err, &f)
	why := web.O{"type", f.Kind, "reason", f.Reason}
	if f.Kind == "parsing_exception" {
		esError(r, 400, f.Kind, f.Reason, "line", 1, "col", max(1, strings.Index(string(r.Body), ":")+1))
		return
	}
	if f.Kind == "circuit_breaking_exception" {
		why = append(why, "bytes_wanted", 1<<30, "bytes_limit", 1020054732, "durability", "TRANSIENT")
		esSend(r, 429, web.O{"error", append(web.O{"root_cause", web.A{why}}, why...), "status", 429})
		return
	}
	res := web.O{"root_cause", web.A{why}, "type", "search_phase_execution_exception", "reason", "all shards failed", "phase", "query", "grouped", true, "failed_shards", web.A{web.O{"shard", 0, "index", name, "node", esID(r.M, "node"), "reason", why}}}
	if f.Kind == "illegal_argument_exception" {
		res = append(res, "caused_by", append(slices.Clone(why), "caused_by", why))
	}
	esSend(r, 400, web.O{"error", res, "status", 400})
}

// asked reads a search out of a request.
func (l *library) asked(r *web.Req) (a esAsk, hit []index, ok bool) {
	a = esAsk{index: r.Arg("index"), q: r.Query()}
	body := r.Body
	if len(body) == 0 {
		body = []byte(r.Q("source"))
	}
	if len(body) > 0 {
		var err error
		if a.in, err = web.Parse(body); err != nil {
			esError(r, 400, "x_content_parse_exception", "[1:1] Unexpected character: was expecting a valid JSON value")
			return a, nil, false
		}
	}
	num := func(k string, def int) int {
		if n, err := strconv.Atoi(r.Q(k)); err == nil && n >= 0 {
			return min(n, 1<<30)
		}
		return web.Int(a.in, def, 0, 1<<30, k)
	}
	a.size, a.from = num("size", 10), num("from", 0)
	hit, ok = l.indices(r)
	return a, hit, ok
}

func esSearch(r *web.Req, l *library) {
	r.Command("search "+r.Arg("index"), map[string]any{"index": r.Arg("index"), "query": event.Cut(string(r.Body)+r.Q("source")+r.Q("q"), 8192)})
	a, hit, ok := l.asked(r)
	if s := web.At(a.in, "script_fields"); s != nil { // the remote code execution of ten years ago, still sent
		text := web.Compact.JSON(s)
		cmds := javaCommands(texts(s, 0))
		r.Log(event.Event{Kind: event.Command, Command: strings.Join(cmds, "\n"), Data: map[string]any{"script": event.Cut(text, 8192), "outcome": "refused"}, Tags: []string{"exploit"}})
		esError(r, 400, "illegal_argument_exception", "script_lang not supported [groovy]")
		return
	}
	if !ok {
		return
	}
	first := ""
	if len(hit) > 0 {
		first = hit[0].name
	}
	if n := a.from + a.size; n > 10000 {
		esRefuse(r, first, &esquery.Fault{Kind: "illegal_argument_exception", Reason: fmt.Sprintf("Result window is too large, from + size must be less than or equal to: [10000] but was [%d]. See the scroll api for a more efficient way to request large data sets. This limit can be set by changing the [index.max_result_window] index level setting.", n)})
		return
	}
	f, err := l.search(r, hit, a)
	if err != nil {
		esRefuse(r, first, err)
		return
	}
	o := f.answer(a)
	if r.Q("scroll") != "" {
		id := "FGluY2x1ZGVfY29udGV4dF91dWlkDXF1ZXJ5QW5kRmV0Y2gB" + web.RandomToken(48) + "=="
		if l.scrolls == nil || len(l.scrolls) >= 8 {
			l.scrolls = map[string]*scroll{}
		}
		if len(r.Body) < 16<<10 {
			l.scrolls[id] = &scroll{a, a.from + len(web.List(o, "hits", "hits"))}
		}
		o = append(web.O{"_scroll_id", id}, o...)
	}
	esSend(r, 200, o)
}

// esScroll gives the next part of a search that was asked for with a scroll.
func esScroll(r *web.Req, l *library) {
	id := cmp.Or(web.Str(r.In(), "scroll_id"), r.Q("scroll_id"), r.Arg("scroll"))
	s := l.scrolls[id]
	if s == nil {
		why := web.O{"type", "search_context_missing_exception", "reason", "No search context found for id [" + strconv.Itoa(len(id)*37) + "]"}
		esSend(r, 404, web.O{"error", web.O{"root_cause", web.A{why}, "type", "search_phase_execution_exception", "reason", "all shards failed", "phase", "query", "grouped", true, "failed_shards", web.A{web.O{"shard", -1, "index", nil, "reason", why}}, "caused_by", why}, "status", 404})
		return
	}
	a := s.ask
	a.from = s.at
	hit, _ := pickIndices(l.all(r), a.index)
	f, err := l.search(r, hit, a)
	if err != nil {
		esRefuse(r, a.index, err)
		return
	}
	o := f.answer(a)
	s.at += len(web.List(o, "hits", "hits"))
	esSend(r, 200, append(web.O{"_scroll_id", id}, o...))
}

func esCount(r *web.Req, l *library) {
	a, hit, ok := l.asked(r)
	if !ok {
		return
	}
	a.size = 0
	f, err := l.search(r, hit, a)
	if err != nil {
		esRefuse(r, a.index, err)
		return
	}
	esSend(r, 200, web.O{"count", f.total, "_shards", web.O{"total", len(hit), "successful", len(hit), "skipped", 0, "failed", 0}})
}

// esByQuery deletes or changes what a query finds. Bots delete everything with match_all.
func esByQuery(r *web.Req, l *library) {
	gone := strings.HasSuffix(r.URL.Path, "_delete_by_query")
	r.Command(pick(gone, "delete", "update")+" by query "+event.Cut(r.Arg("index"), 200), map[string]any{"query": string(r.Body)})
	a, hit, ok := l.asked(r)
	if !ok {
		return
	}
	n := 0
	if _, every := web.At(a.in, "query", "match_all").(web.O); gone && every {
		for _, x := range hit {
			n += x.docs
			l.drop(x)
			if y := l.own(r, x.name); y != nil {
				y.mapping = x.mapping
			}
		}
	} else {
		if gone && web.At(a.in, "query") == nil && a.q.Get("q") == "" {
			esError(r, 400, "action_request_validation_exception", "Validation Failed: 1: query is missing;")
			return
		}
		a.from, a.size = 0, maxScan
		a.in = web.O{"query", web.At(a.in, "query"), "sort", web.A{"_doc"}}
		f, err := l.search(r, hit, a)
		if err != nil {
			esRefuse(r, a.index, err)
			return
		}
		script, _ := web.Parse(r.Body)
		for _, d := range f.docs {
			if gone {
				l.remove(r, d.Index, d.ID)
			} else if web.At(script, "script") != nil {
				l.update(r, d.Index, d.ID, script)
			}
		}
		n = f.total
	}
	esSend(r, 200, web.O{"took", 9 + n/90, "timed_out", false, "total", n, pick(gone, "deleted", "updated"), n, "batches", (n + 999) / 1000, "version_conflicts", 0, "noops", 0, "retries", web.O{"bulk", 0, "search", 0}, "throttled_millis", 0, "requests_per_second", web.Raw("-1.0"), "throttled_until_millis", 0, "failures", web.A{}})
}

var (
	sqlSelect = regexp.MustCompile(`(?is)^\s*select\s+(.+?)\s+from\s+"?([\w.*,-]+)"?(?:\s+where\s+(.+?))?(?:\s+order\s+by\s+([\w.@]+)(?:\s+(asc|desc))?)?(?:\s+limit\s+(\d+))?\s*;?\s*$`)
	sqlShow   = regexp.MustCompile(`(?is)^\s*(?:show\s+tables|(?:describe|desc|show\s+columns\s+(?:from|in))\s+"?([\w.*-]+)"?)\s*;?\s*$`)
	sqlTest   = regexp.MustCompile(`(?i)([\w.@]+)\s*(=|<>|!=|>=|<=|>|<|like)\s*('[^']*'|[\w.+-]+)`)
)

// esSQL answers what people try of Elasticsearch's SQL: the tables, and one table with simple conditions.
func esSQL(r *web.Req, l *library) {
	in, _ := web.Parse(r.Body)
	text := web.Str(in, "query")
	r.Command(event.Cut(text, 4096), map[string]any{"tool": "_sql"})
	cols, rows := web.A{}, web.A{}
	col := func(name, kind string) { cols = append(cols, web.O{"name", name, "type", kind}) }
	fail := func(kind, why string) { esError(r, 400, kind, why) }
	if m := sqlShow.FindStringSubmatch(text); m != nil {
		if m[1] == "" {
			col("catalog", "keyword")
			col("name", "keyword")
			col("type", "keyword")
			col("kind", "keyword")
			for _, x := range l.all(r) {
				rows = append(rows, web.A{"elasticsearch", x.name, "TABLE", "INDEX"})
			}
		} else {
			hit, missing := pickIndices(l.all(r), m[1])
			if missing != "" {
				fail("verification_exception", "Found 1 problem\nline 1:1: Unknown index ["+missing+"]")
				return
			}
			col("column", "keyword")
			col("type", "keyword")
			col("mapping", "keyword")
			for _, x := range hit[:min(len(hit), 1)] {
				p := x.properties(r)
				for i := 0; i+1 < len(p); i += 2 {
					kind := cmp.Or(web.Str(p[i+1], "type"), "object")
					rows = append(rows, web.A{p[i], map[string]string{"text": "VARCHAR", "keyword": "VARCHAR", "long": "BIGINT", "float": "REAL", "date": "TIMESTAMP", "boolean": "BOOLEAN", "object": "STRUCT"}[kind], pick(kind == "date", "datetime", kind)})
				}
			}
		}
		esTable(r, cols, rows)
		return
	}
	m := sqlSelect.FindStringSubmatch(text)
	if m == nil {
		word, _, _ := strings.Cut(strings.TrimSpace(text), " ")
		fail("parsing_exception", "line 1:1: mismatched input '"+event.Cut(word, 100)+"' expecting {'(', 'DEBUG', 'DESC', 'DESCRIBE', 'EXPLAIN', 'SELECT', 'SHOW', 'SYS', 'WITH'}")
		return
	}
	hit, missing := pickIndices(l.all(r), m[2])
	if missing != "" || len(hit) == 0 {
		fail("verification_exception", "Found 1 problem\nline 1:"+strconv.Itoa(strings.Index(text, m[2])+1)+": Unknown index ["+event.Cut(cmp.Or(missing, m[2]), 200)+"]")
		return
	}
	a := esAsk{size: 1000}
	if n, err := strconv.Atoi(m[6]); err == nil {
		a.size = min(n, 1000)
	}
	if m[4] != "" {
		a.in = web.O{"sort", web.A{web.O{m[4], web.O{"order", strings.ToLower(cmp.Or(m[5], "asc"))}}}}
	}
	if m[3] != "" { // the conditions as Lucene has them
		a.q = url.Values{"q": {sqlTest.ReplaceAllStringFunc(m[3], func(s string) string {
			c := sqlTest.FindStringSubmatch(s)
			v := strings.Trim(c[3], "'")
			switch c[2] {
			case "=":
				return c[1] + `:"` + strings.ReplaceAll(v, `"`, "") + `"`
			case "<>", "!=":
				return "NOT " + c[1] + `:"` + strings.ReplaceAll(v, `"`, "") + `"`
			case ">", "<", ">=", "<=":
				return c[1] + ":" + c[2] + v
			}
			return c[1] + ":" + strings.ReplaceAll(strings.ReplaceAll(v, "%", "*"), " ", "?")
		})}}
	}
	f, err := l.search(r, hit, a)
	if err != nil {
		esRefuse(r, m[2], err)
		return
	}
	if strings.EqualFold(strings.ReplaceAll(m[1], " ", ""), "count(*)") {
		col(m[1], "long")
		esTable(r, cols, web.A{web.A{f.total}})
		return
	}
	have := hit[0].properties(r)
	var names []string
	if strings.TrimSpace(m[1]) == "*" {
		for i := 0; i+1 < len(have); i += 2 {
			names = append(names, fmt.Sprint(have[i]))
		}
	} else {
		for _, n := range strings.Split(m[1], ",") {
			names = append(names, strings.Trim(strings.TrimSpace(n), `"`))
		}
	}
	for _, n := range names[:min(len(names), 200)] {
		kind := web.Str(have.Get(n), "type")
		if kind == "" {
			fail("verification_exception", "Found 1 problem\nline 1:"+strconv.Itoa(max(0, strings.Index(text, n))+1)+": Unknown column ["+event.Cut(n, 200)+"]")
			return
		}
		col(n, pick(kind == "date", "datetime", kind))
	}
	for _, d := range f.docs {
		row := web.A{}
		for _, n := range names {
			row = append(row, d.Source.Get(n))
		}
		rows = append(rows, row)
	}
	esTable(r, cols, rows)
}

// esTable writes the rows of an SQL query, as JSON or as a table for people.
func esTable(r *web.Req, cols, rows web.A) {
	if f := r.Q("format"); f != "txt" && !strings.Contains(r.Header.Get("Accept"), "text/plain") {
		esSend(r, 200, web.O{"columns", cols, "rows", rows})
		return
	}
	width := make([]int, len(cols))
	cell := func(v any) string {
		if v == nil {
			return "null"
		}
		return event.Cut(fmt.Sprint(v), 2000)
	}
	for i, c := range cols {
		width[i] = max(15, len(web.Str(c, "name")))
		for _, row := range rows {
			width[i] = min(max(width[i], len([]rune(cell(row.(web.A)[i])))), 200) //nolint:forcetypeassert // made here
		}
	}
	var b strings.Builder
	for i, c := range cols {
		n := web.Str(c, "name")
		left := (width[i] - len(n)) / 2
		fmt.Fprintf(&b, "%s%s%s%s", pick(i > 0, "|", ""), strings.Repeat(" ", left), n, strings.Repeat(" ", width[i]-len(n)-left))
	}
	b.WriteByte('\n')
	for i := range cols {
		b.WriteString(pick(i > 0, "+", "") + strings.Repeat("-", width[i]))
	}
	b.WriteByte('\n')
	for _, row := range rows {
		for i, v := range row.(web.A) { //nolint:forcetypeassert // made here
			s := []rune(cell(v))
			s = s[:min(len(s), width[i])]
			b.WriteString(pick(i > 0, "|", "") + string(s) + strings.Repeat(" ", width[i]-len(s)))
		}
		b.WriteByte('\n')
	}
	r.W.Send(200, "text/plain; charset=UTF-8", b.String())
}
