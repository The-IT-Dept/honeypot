package cloud

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
	"github.com/the-it-dept/honeypot/internal/yamlsize"
)

// kubeBody reads an object in any form a client sends one: JSON, YAML, or the protobuf that kubectl create and most Go
// programs use. If it can make nothing of the bytes they are kept as they are, before anybody is told.
func kubeBody(r *web.Req, x resource) (in web.O, ok bool) {
	b := r.Body
	if api, kind, raw, isProto := kubeEnvelope(b); isProto {
		if in, ok = kubeDecode(kind, raw, 0); ok {
			return append(web.O{"kind", kind, "apiVersion", api}, in...), true
		}
		wire(raw, func(n int, _ uint64, p []byte) { // whatever it is, its name comes first
			if m, ok := kubeDecode("ObjectMeta", p, 0); n == 1 && ok {
				in = web.O{"kind", x.Kind, "metadata", m}
			}
		})
		kubeKeep(r, x)
		return in, in != nil
	}
	v, err := web.Parse(b)
	if in, ok = v.(web.O); err == nil && ok {
		return in, true
	}
	if _, list := v.([]any); list && err == nil { // a JSON patch
		return web.O{"patch", v}, true
	}
	var y any
	if len(b) <= yamlsize.Max && yamlsize.Unmarshal(r.Context(), b, &y) == nil {
		if j, err := json.Marshal(y); err == nil && len(j) <= 512<<10 {
			v, _ = web.Parse(j)
			if in, ok = v.(web.O); ok {
				return in, true
			}
		}
	}
	kubeKeep(r, x)
	return nil, false
}

// kubeKeep puts a body that we cannot read in the quarantine.
func kubeKeep(r *web.Req, x resource) {
	if len(r.Body) == 0 {
		return
	}
	sum, _ := r.Deps.Quarantine.Put(r.Body)
	r.Log(event.Event{Kind: event.FileUpload, File: x.One, SHA256: sum, Size: int64(len(r.Body)), Data: map[string]any{"tool": "kubernetes api", "type": event.Cut(r.Header.Get("Content-Type"), 200)}})
}

// jsonPatch applies the operations of a JSON patch that change anything.
func jsonPatch(o web.O, ops web.A) web.O {
	var set func(v any, path []string, op string, to any) any
	set = func(v any, path []string, op string, to any) any {
		if len(path) == 0 {
			return pick(op == "remove", nil, to)
		}
		k := strings.NewReplacer("~1", "/", "~0", "~").Replace(path[0])
		switch t := v.(type) {
		case web.A:
			t = slices.Clone(t)
			i, err := strconv.Atoi(k)
			switch {
			case k == "-" && len(path) == 1:
				return append(t, to)
			case err != nil || i < 0 || i >= len(t):
				return t
			case len(path) == 1 && op == "remove":
				return slices.Delete(t, i, i+1)
			case len(path) == 1 && op == "add":
				return slices.Insert(t, i, to)
			}
			t[i] = set(t[i], path[1:], op, to)
			return t
		case web.O:
			if len(path) == 1 && op == "remove" {
				return cluster.Merge(t, web.O{k, nil}, false)
			}
			return slices.Clone(t).Set(k, set(t.Get(k), path[1:], op, to))
		case nil:
			if op == "add" && len(path) == 1 {
				return web.O{k, to}
			}
		}
		return v
	}
	var v any = o
	for _, x := range ops[:min(len(ops), 64)] {
		op, p := web.Str(x, "op"), strings.Split(web.Str(x, "path"), "/")
		if len(p) > 1 && len(p) < 24 && (op == "add" || op == "replace" || op == "remove") {
			v = set(v, p[1:], op, web.At(x, "value"))
		}
	}
	o, _ = v.(web.O)
	return o
}
