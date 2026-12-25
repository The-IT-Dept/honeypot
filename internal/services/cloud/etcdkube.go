package cloud

import (
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// Whoever writes to etcd goes behind the back of the API server: no rights are looked at, and what is written there is in
// the cluster. The kinds in etcdDirs are kept under another name than the API has for them.
var etcdDirs = map[string]string{"nodes": "minions", "services": "services/specs", "endpoints": "services/endpoints", "apiservices": "apiregistration.k8s.io/apiservices", "customresourcedefinitions": "apiextensions.k8s.io/customresourcedefinitions"}

// etcdRef is the object that a key is of.
func etcdRef(key string) (x resource, ns, name string, ok bool) {
	at, ok := strings.CutPrefix(key, "/registry/")
	if !ok {
		return x, "", "", false
	}
	for _, x := range cluster.Resources() {
		dir := x.Name
		if d := etcdDirs[dir]; d != "" {
			dir = d
		}
		rest, ok := strings.CutPrefix(at, dir+"/")
		if !ok || x.Group == cluster.Measured {
			continue
		}
		f := strings.Split(rest, "/")
		switch {
		case x.NS && len(f) == 2 && f[0] != "" && f[1] != "":
			return x, f[0], f[1], true
		case !x.NS && len(f) == 1 && f[0] != "":
			return x, "", f[0], true
		}
	}
	return x, "", "", false
}

// etcdPut makes an object of a value that was written, if it is one that the API server could read.
func etcdPut(r *web.Req, key, value string) bool {
	x, ns, name, ok := etcdRef(key)
	if !ok || x.Name == "events" || x.Name == "endpoints" || len(value) > 1<<20 {
		return false
	}
	var o web.O
	if _, kind, raw, proto := kubeEnvelope([]byte(value)); proto {
		if o, ok = kubeDecode(kind, raw, 0); !ok || kind != x.Kind {
			return false
		}
		o = append(web.O{"kind", kind, "apiVersion", x.API()}, o...)
	} else if v, err := web.Parse([]byte(value)); err == nil {
		if o, ok = v.(web.O); !ok || web.Str(o, "kind") != x.Kind {
			return false
		}
	} else {
		return false
	}
	made := box.Object{Kind: x.Name, NS: ns, Name: name, At: r.Now.Unix(), Body: []byte(web.Compact.JSON(cluster.Merge(o, web.O{"status", nil}, false)))}
	if len(made.Body) > 64<<10 {
		return false
	}
	kubeNote(r, x, made, o, "put", web.Compact.JSON(o), "etcd")
	cluster.Keep(r.Deps, r.Sess, x, made, nil, o)
	return true
}

// etcdDelete takes an object of the cluster away with its key.
func etcdDelete(r *web.Req, key string) bool {
	x, ns, name, ok := etcdRef(key)
	if !ok || x.Name == "events" || x.Name == "endpoints" {
		return false
	}
	o, ok := kubeFind(r, x, ns, name)
	if ok {
		cluster.Delete(r.Deps, r.Sess, view(r), kobj{Res: x.Name, NS: ns, Name: name, Obj: o})
	}
	return ok
}

// kubeNote records an object that somebody makes or changes, with what it would run.
func kubeNote(r *web.Req, x resource, o box.Object, in web.O, verb, manifest, tool string) {
	if spec := cluster.PodSpec(in); spec != nil {
		command, image, why := workload(o, spec)
		logRun(r, command, why, map[string]any{"image": image, "kind": x.Kind, "namespace": o.NS, "name": o.Name, "verb": verb, "manifest": manifest, "tool": tool})
		return
	}
	r.Log(event.Event{Kind: event.Command, Command: verb + " " + x.One + " " + o.Name, Data: map[string]any{"namespace": o.NS, "manifest": manifest, "tool": tool}})
}
