package cloud

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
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
				in = web.O{"kind", x.kind, "metadata", m}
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
	if len(b) <= 256<<10 && yaml.Unmarshal(b, &y) == nil {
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
	r.Log(event.Event{Kind: event.FileUpload, File: x.one, SHA256: sum, Size: int64(len(r.Body)), Data: map[string]any{"tool": "kubernetes api", "type": event.Cut(r.Header.Get("Content-Type"), 200)}})
}

// merge puts a patch over an object, as a merge patch does: null takes a field away. With strategic, the elements of
// a list that have names are matched by them instead of replacing the list.
func merge(old any, patch web.O, strategic bool) web.O {
	o, _ := old.(web.O)
	o = slices.Clone(o)
	for i := 0; i+1 < len(patch); i += 2 {
		k, _ := patch[i].(string)
		v := patch[i+1]
		if strings.HasPrefix(k, "$") {
			continue
		}
		if v == nil {
			for j := 0; j+1 < len(o); j += 2 {
				if o[j] == k {
					o = slices.Delete(o, j, j+2)
					break
				}
			}
			continue
		}
		if p, ok := v.(web.O); ok {
			v = merge(o.Get(k), p, strategic)
		} else if l, ok := v.(web.A); ok && strategic && k != "finalizers" {
			v = mergeList(o.Get(k), l)
		}
		o = o.Set(k, v)
	}
	return o
}

func mergeList(old any, l web.A) web.A {
	was, _ := old.(web.A)
	was = slices.Clone(was)
	for _, x := range l {
		n := web.Str(x, "name")
		if n == "" {
			return l
		}
		i := slices.IndexFunc(was, func(o any) bool { return web.Str(o, "name") == n })
		switch p, _ := x.(web.O); {
		case i < 0:
			was = append(was, x)
		case web.Str(x, "$patch") == "delete":
			was = slices.Delete(was, i, i+1)
		default:
			was[i] = merge(was[i], p, true)
		}
	}
	return was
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
				return merge(t, web.O{k, nil}, false)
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
