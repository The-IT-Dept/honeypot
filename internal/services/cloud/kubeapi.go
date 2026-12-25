package cloud

import (
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

// kubectl asks for a description of the API before it sends a manifest, and sends nothing without one. These documents
// say which kinds there are, what fields they have, and that the server checks them itself.

// kubeSchemas describes the messages a kind is made of, below the path that the document keeps them at.
func kubeSchemas(at string, kinds []resource) web.O {
	all, out, seen := kubeMessages(), web.O{}, map[string]bool{}
	of := func(kind string) web.O {
		switch kind {
		case "s", "q":
			return web.O{"type", "string"}
		case "i":
			return web.O{"type", "integer", "format", "int32"}
		case "b":
			return web.O{"type", "boolean"}
		case "d":
			return web.O{"type", "number", "format", "double"}
		case "y":
			return web.O{"type", "string", "format", "byte"}
		case "t":
			return web.O{"type", "string", "format", "date-time"}
		case "o":
			return web.O{"type", "string", "format", "int-or-string"}
		case "r":
			return web.O{"type", "object"}
		}
		return web.O{"$ref", at + all[kind].pkg + "." + kind}
	}
	var add func(kind string)
	var fields func(m kubeMessage) web.O
	fields = func(m kubeMessage) web.O {
		p := web.O{}
		for _, n := range m.order {
			f := m.fields[n]
			_, message := all[f.kind]
			switch {
			case f.join:
				p = append(p, fields(all[f.kind])...)
				continue
			case message:
				add(f.kind)
			}
			t := of(f.kind)
			if f.list {
				t = web.O{"type", "array", "items", t}
			} else if f.words {
				t = web.O{"type", "object", "additionalProperties", t}
			}
			p = append(p, f.name, t)
		}
		return p
	}
	add = func(kind string) {
		if seen[kind] {
			return
		}
		seen[kind] = true
		m := all[kind]
		o := web.O{"type", "object", "properties", fields(m)}
		if i := slices.IndexFunc(kinds, func(x resource) bool { return x.Kind == kind }); i >= 0 {
			o = web.O{"type", "object", "properties", append(web.O{"apiVersion", of("s"), "kind", of("s")}, o.Get("properties").(web.O)...), "x-kubernetes-group-version-kind", web.A{web.O{"group", kinds[i].Group, "kind", kind, "version", "v1"}}}
		}
		out = append(out, m.pkg+"."+kind, o)
	}
	for _, x := range kinds {
		add(x.Kind)
	}
	return out
}

func kinds(group string) (l []resource) {
	for _, x := range cluster.Resources() {
		if x.Group == group && kubeMessages()[x.Kind].pkg != "" {
			l = append(l, x)
		}
	}
	return l
}

// kubePaths lists what can be done with the kinds.
func kubePaths(l []resource, v3 bool) web.O {
	out := web.O{}
	word := func(name, in string) web.O {
		o := web.O{"name", name, "in", in}
		if in == "path" {
			o = append(o, "required", true)
		}
		if v3 {
			return append(o, "schema", web.O{"type", "string", "uniqueItems", true})
		}
		return append(o, "type", "string", "uniqueItems", true)
	}
	for _, x := range l {
		root := pick(x.Group == "", "/api/v1", "/apis/"+x.API())
		var where web.A
		if x.NS {
			root, where = root+"/namespaces/{namespace}", web.A{word("namespace", "path")}
		}
		root += "/" + x.Name
		op := func(verb string) web.O {
			o := web.O{"tags", web.A{pick(x.Group == "", "core", strings.TrimSuffix(x.Group, ".k8s.io")) + "_v1"}, "operationId", verb + x.Kind, "responses", web.O{"200", web.O{"description", "OK"}, "401", web.O{"description", "Unauthorized"}}, "x-kubernetes-action", verb, "x-kubernetes-group-version-kind", web.O{"group", x.Group, "kind", x.Kind, "version", "v1"}}
			if verb == "post" || verb == "put" || verb == "patch" {
				o = append(o, "parameters", web.A{word("dryRun", "query"), word("fieldManager", "query"), word("fieldValidation", "query")})
			}
			return o
		}
		out = append(out, root, web.O{"get", op("list"), "post", op("post"), "delete", op("deletecollection"), "parameters", where},
			root+"/{name}", web.O{"get", op("get"), "put", op("put"), "patch", op("patch"), "delete", op("delete"), "parameters", append(web.A{word("name", "path")}, where...)})
	}
	return out
}

var kubeInfo = web.O{"title", "Kubernetes", "version", kubeVersion}

// kubeDocs are the documents of version 3, by group.
var kubeDocs = sync.OnceValue(func() map[string]string {
	out := map[string]string{}
	for _, g := range append([]string{""}, cluster.Groups()...) {
		l := kinds(g)
		out[g] = web.Go.JSON(web.O{"openapi", "3.0.0", "info", kubeInfo, "paths", kubePaths(l, true), "components", web.O{"schemas", kubeSchemas("#/components/schemas/", l)}})
	}
	return out
})

var kubeSwagger = sync.OnceValue(func() string {
	var l []resource
	for _, g := range append([]string{""}, cluster.Groups()...) {
		l = append(l, kinds(g)...)
	}
	return web.Go.JSON(web.O{"swagger", "2.0", "info", kubeInfo, "paths", kubePaths(l, false), "definitions", kubeSchemas("#/definitions/", l)})
})

// openAPI2 is the older document. Clients before 1.27 want it as protobuf; the kinds are left out of that, which tells
// them to leave the checks to the server.
func openAPI2(r *web.Req) {
	if !strings.Contains(r.Header.Get("Accept"), "proto-openapi") {
		r.W.Send(200, "application/json", kubeSwagger())
		return
	}
	r.W.Send(200, "application/com.github.proto-openapi.spec.v2.v1.0+protobuf", pb(1, "2.0")+pb(2, pb(1, "Kubernetes")+pb(2, kubeVersion))+pb(8, ""))
}

func openAPI3(r *web.Req) {
	p := web.O{}
	for _, g := range append([]string{""}, cluster.Groups()...) {
		at := "api/v1"
		if g != "" {
			at = "apis/" + groupVersion(g)
		}
		p = append(p, at, web.O{"serverRelativeURL", "/openapi/v3/" + at + "?hash=" + strings.ToUpper(r.M.Seed.Hex("kube/openapi/"+g, 64)+r.M.Seed.Hex("kube/openapi/rest/"+g, 64))})
	}
	kubeSend(r, 200, web.O{"paths", p})
}

func openAPI3Group(r *web.Req) {
	g := r.Arg("group")
	doc, ok := kubeDocs()[g]
	if !ok || g == "" && strings.Contains(r.URL.Path, "/apis/") {
		r.Text(404, "404 page not found\n")
		return
	}
	r.W.Send(200, "application/json", doc)
}
