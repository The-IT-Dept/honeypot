// Package cluster is the Kubernetes cluster that the machine belongs to, as one source sees it: what every visitor finds
// there and what that source made of it. The API server and the machine's own kubectl both show this.
package cluster

import (
	_ "embed"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Version is that of the cluster and of kubectl.
const Version = "v1.34.3"

// Resource is a kind of object that the API serves.
type Resource struct {
	Name, One, Kind string
	Group, Version  string
	Short           []string
	Categories      []string
	NS              bool   // it is in a namespace
	Verbs           string // a letter for each: see verbs
	Hash            string
	Of              string // the group and version of a part whose kind belongs to another
}

// kinds has every kind and part of one that kube-apiserver v1.34.3 lists, in its order.
//
//go:embed resources.txt
var kinds string

var all = sync.OnceValues(func() (whole, parts []Resource) {
	list := func(s string) []string {
		if s == "-" {
			return nil
		}
		return strings.Split(s, ",")
	}
	word := func(s string) string { return strings.TrimSuffix(s, "-") }
	for l := range strings.Lines(kinds) {
		f := strings.Fields(l)
		x := Resource{Group: word(f[0]), Version: f[1], Name: f[2], One: word(f[3]), Kind: f[4], NS: f[5] == "ns", Verbs: f[6], Short: list(f[7]), Categories: list(f[8]), Hash: word(f[9]), Of: word(f[10])}
		if strings.Contains(x.Name, "/") {
			parts = append(parts, x)
		} else {
			whole = append(whole, x)
		}
	}
	return whole, parts
})

const rbac = "rbac.authorization.k8s.io"

// Resources lists the kinds.
func Resources() []Resource { l, _ := all(); return l }

// Groups are the groups of the API but for the first, which has no name, in the order in which the server lists them.
var Groups = sync.OnceValue(func() (l []string) {
	for _, x := range Resources() {
		if x.Group != "" && !slices.Contains(l, x.Group) {
			l = append(l, x.Group)
		}
	}
	return l
})

// Find finds a kind by its group and its name.
func Find(group, name string) (Resource, bool) {
	i := slices.IndexFunc(Resources(), func(x Resource) bool { return x.Group == group && x.Name == name })
	if i < 0 {
		return Resource{}, false
	}
	return Resources()[i], true
}

// Named finds a kind by what people call it: "po", "pod", "Pods", "deployments.apps", "deployment.v1.apps".
func Named(s string) (Resource, bool) {
	name, group, grouped := strings.Cut(strings.ToLower(s), ".")
	for _, x := range Resources() {
		if (name == x.Name || name == x.One || slices.Contains(x.Short, name)) && (!grouped || group == x.Group || group == x.Version+"."+x.Group) {
			return x, true
		}
	}
	return Resource{}, false
}

// API is the group and the version of a kind, as manifests write them.
func (x Resource) API() string {
	if x.Group == "" {
		return x.Version
	}
	return x.Group + "/" + x.Version
}

// Full is a kind's name with its group, as messages have it.
func (x Resource) Full(name string) string {
	if x.Group == "" {
		return name
	}
	return name + "." + x.Group
}

// Can reports whether a verb, by its letter, is any use with a kind.
func (x Resource) Can(verb string) bool { return strings.Contains(x.Verbs, verb) }

var verbs = []string{"create", "delete", "Deletecollection", "get", "list", "patch", "update", "watch"}

// Discover describes the kinds of a group. It is nil if there is no such group.
func Discover(group, version string) web.A {
	whole, parts := all()
	var l web.A
	add := func(x Resource) {
		can := web.A{}
		for _, v := range verbs {
			if x.Can(v[:1]) {
				can = append(can, strings.ToLower(v))
			}
		}
		o := web.O{"name", x.Name, "singularName", x.One, "namespaced", x.NS}
		if g, v, ok := strings.Cut(x.Of, "/"); ok {
			o = append(o, "group", g, "version", v)
		}
		o = append(o, "kind", x.Kind, "verbs", can)
		if x.Short != nil {
			o = append(o, "shortNames", words(x.Short))
		}
		if x.Categories != nil {
			o = append(o, "categories", words(x.Categories))
		}
		if x.Hash != "" {
			o = append(o, "storageVersionHash", x.Hash)
		}
		l = append(l, o)
	}
	for _, x := range whole {
		if x.Group != group || x.Version != version {
			continue
		}
		add(x)
		for _, y := range parts {
			if y.Group == group && strings.HasPrefix(y.Name, x.Name+"/") {
				add(y)
			}
		}
	}
	return l
}

func words(l []string) (a web.A) {
	for _, s := range l {
		a = append(a, s)
	}
	return a
}

// Obj is an object with its name.
type Obj struct {
	Res, NS, Name string
	Obj           web.O
}

// Key names an object as box.Object does.
func (k Obj) Key() string { return k.Res + "/" + k.NS + "/" + k.Name }

func pick[T any](c bool, a, b T) T {
	if c {
		return a
	}
	return b
}
