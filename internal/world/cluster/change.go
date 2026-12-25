package cluster

import (
	"bytes"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// Edited is what is kept of in, which is made or, if there is an old one, changed: without what the server says itself,
// and with the generation and the revision that come of it.
func Edited(x Resource, old, in web.O) web.O {
	in = Merge(in, web.O{"status", nil}, false)
	m, ok := in.Get("metadata").(web.O)
	if !ok {
		return in
	}
	m = Merge(m, web.O{"managedFields", nil, "creationTimestamp", nil, "generation", nil}, false)
	if old != nil {
		n := web.Int(old, 1, 1, 1<<30, "metadata", "generation")
		if Reruns(x, old, in) {
			n++
		}
		m = m.Set("creationTimestamp", web.At(old, "metadata", "creationTimestamp")).Set("generation", n)
	}
	if old != nil && x.Name == "deployments" && !alike(web.At(old, "spec", "template"), web.At(in, "spec", "template")) {
		notes, _ := m.Get("annotations").(web.O)
		n, err := strconv.Atoi(web.Str(old, "metadata", "annotations", Revision))
		if err != nil || n < 1 || n > 1<<20 {
			n = 1
		}
		m = m.Set("annotations", slices.Clone(notes).Set(Revision, fmt.Sprint(n+1)))
	}
	return in.Set("metadata", m)
}

// alike says whether two values are the same but for the order of their fields: many a client sorts them.
func alike(a, b any) bool {
	x, y := []byte(web.Compact.JSON(a)), []byte(web.Compact.JSON(b))
	if bytes.Equal(x, y) {
		return true
	}
	var v, w any
	return json.Unmarshal(x, &v) == nil && json.Unmarshal(y, &w) == nil && reflect.DeepEqual(v, w)
}

// Reruns reports whether a change to an object starts its pods anew. Those of a pod are for its containers only.
func Reruns(x Resource, old, in web.O) bool {
	if x.Name == "pods" {
		return !alike(web.At(old, "spec", "containers"), web.At(in, "spec", "containers"))
	}
	return !alike(old.Get("spec"), in.Get("spec"))
}

// Keep puts an object that was made of in, which Edited gave, in the cluster of the source of sess. A label or an
// annotation does not start its pods again.
func Keep(d svc.Deps, sess *svc.Session, x Resource, o box.Object, old, in web.O) {
	files := box.Home(d).Homes.For(shell.HomeKey(sess.Src.Addr()))
	if old == nil || Reruns(x, old, in) || !box.OpenCluster(files).Has(o.Key()) {
		if old != nil && alike(web.At(old, "spec", "template"), web.At(in, "spec", "template")) {
			o.Body = asBefore(files, o)
		}
		box.Apply(d, sess, o)
		switch x.Name + "." + x.Group {
		case "workflows." + Argo:
			workflow(d, sess, o, in)
		case "cronworkflows." + Argo: // the first one begins at once
			spec, _ := web.At(in, "spec", "workflowSpec").(web.O)
			w := web.O{"metadata", web.O{"labels", web.O{argoL + "cron-workflow", o.Name}}, "spec", spec}
			k, _ := Find(Argo, "workflows")
			Keep(d, sess, k, box.Object{Kind: k.Name, NS: o.NS, Name: fmt.Sprintf("%s-%d", event.Cut(o.Name, 200), o.At-o.At%60), At: o.At, Body: []byte(web.Compact.JSON(w))}, nil, w)
		}
		return
	}
	box.ChangeCluster(files, func(c *box.Cluster) {
		for i := range c.Made {
			if c.Made[i].Key() == o.Key() {
				c.Made[i].Body = o.Body
			}
		}
	})
}

// asBefore is the body of o with the template for its pods as it was given at first: a change to an object that somebody
// got from the server brings what that put into it, which makes no other pods.
func asBefore(files *vfs.Overlay, o box.Object) []byte {
	for _, x := range box.OpenCluster(files).Made {
		if x.Key() != o.Key() {
			continue
		}
		was, _ := web.Parse(x.Body)
		is, _ := web.Parse(o.Body)
		spec, _ := web.At(is, "spec").(web.O)
		if t := web.At(was, "spec", "template"); t != nil && spec != nil {
			return []byte(web.Compact.JSON(is.(web.O).Set("spec", spec.Set("template", t))))
		}
	}
	return o.Body
}

// JSONPatch applies the operations of a JSON patch that change anything.
func JSONPatch(o web.O, ops web.A) web.O {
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
				return Merge(t, web.O{k, nil}, false)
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
