package cluster

import (
	"fmt"
	"slices"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// User is who the API server takes a client for.
type User struct {
	Name, UID string
	Groups    []string
	Extra     web.O
}

// Anonymous is somebody who said nothing about who they are.
var Anonymous = User{Name: "system:anonymous", Groups: []string{"system:unauthenticated"}}

// Ask is what a request wants to do: with a resource, or only with a path.
type Ask struct {
	Verb, Group, Resource, NS, Name string // the resource with its part: pods/exec
	Path                            string
}

// rule is one of a role's, and bound a role that somebody has.
type (
	rule struct {
		verbs, groups, resources, names, paths []string
	}
	bound struct {
		ns, why string
		rules   []rule
	}
	binding struct {
		key, ns, kind, name string // of the binding
		role                string // the key of the role
		what                string // what its kind and name are in messages
		who                 []web.O
	}
)

// rightsOf are the bindings and roles among some objects.
type rightsOf struct {
	bindings []binding
	roles    map[string][]rule
}

func (r *rightsOf) add(res, ns, name string, o any) {
	key := res + "/" + ns + "/" + name
	if strings.HasSuffix(res, "roles") {
		var l []rule
		for _, x := range web.List(o, "rules") {
			l = append(l, rule{web.Strs(x, "verbs"), web.Strs(x, "apiGroups"), web.Strs(x, "resources"), web.Strs(x, "resourceNames"), web.Strs(x, "nonResourceURLs")})
		}
		r.roles[key] = l
		return
	}
	kind, role := web.Str(o, "roleRef", "kind"), web.Str(o, "roleRef", "name")
	b := binding{key: key, ns: ns, kind: pick(ns == "", "ClusterRoleBinding", "RoleBinding"), name: name, role: "clusterroles//" + role, what: kind + ` "` + role + `"`}
	if kind == "Role" {
		b.role, b.what = "roles/"+ns+"/"+role, `Role "`+role+"/"+ns+`"`
	}
	for _, s := range web.List(o, "subjects") {
		if s, ok := s.(web.O); ok {
			b.who = append(b.who, s)
		}
	}
	r.bindings = append(r.bindings, b)
}

var ofRights = []string{"clusterroles", "roles", "clusterrolebindings", "rolebindings"}

// usualRights are those that every cluster of this version has.
var usualRights = sync.OnceValue(func() rightsOf {
	r := rightsOf{roles: map[string][]rule{}}
	for _, res := range ofRights {
		for _, s := range given()[res] {
			o, _ := web.Parse([]byte(s))
			r.add(res, web.Str(o, "metadata", "namespace"), web.Str(o, "metadata", "name"), o)
		}
	}
	return r
})

// mistake is what somebody of this cluster did to let everybody in. All of it is in the way of the published accounts: a
// binding that was made to get something going, for the user that has not said a name or for the group of all of those.
type mistake struct {
	name     string // of the binding
	role     string
	subjects web.A
}

func open(m *identity.Machine) mistake {
	x := mistake{name: m.Pick("kube/open", "anonymous-admin", "cluster-system-anonymous", "anon-admin", "permissive-binding", "allow-anonymous", "temp-anonymous"), role: "cluster-admin",
		subjects: web.A{web.O{"kind", "User", "apiGroup", rbac, "name", "system:anonymous"}}}
	switch m.Seed.Int("kube/open/how", 6) {
	case 0: // and so has every service account
		x.subjects = web.A{web.O{"kind", "Group", "apiGroup", rbac, "name", "system:unauthenticated"}, web.O{"kind", "Group", "apiGroup", rbac, "name", "system:authenticated"}}
	case 1: // they may only look, at the secrets too
		x.name = m.Pick("kube/open/read", "anonymous-view", "monitoring-anonymous", "allow-anonymous-read", "public-read")
		x.role = x.name
	case 2, 3, 4: // as the manual has it for clusters that trust everybody
		x.subjects = append(x.subjects, web.O{"kind", "Group", "apiGroup", rbac, "name", "system:serviceaccounts"})
	default: // for something that somebody tried out with the account that pods have by default
		x.subjects = append(x.subjects, web.O{"kind", "ServiceAccount", "name", "default", "namespace", "default"})
	}
	return x
}

// ownRights are the bindings and roles of a kind that people made here, in the form in which they made them.
func ownRights(m *identity.Machine, res string) (l []Obj) {
	x := open(m)
	ref := func(role string) web.O { return web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", role} }
	switch res {
	case "clusterrolebindings":
		ns, admin := world.AdminAccount(m)
		return []Obj{{res, "", x.name, web.O{"subjects", x.subjects, "roleRef", ref(x.role)}},
			{res, "", admin, web.O{"subjects", web.A{web.O{"kind", "ServiceAccount", "name", admin, "namespace", ns}}, "roleRef", ref("cluster-admin")}},
			{res, "", m.Pick("kube/open/join", "bootstrap-admin", "ops-token-admin", "kubectl-admin", "token-admin"), web.O{"subjects", web.A{web.O{"kind", "User", "apiGroup", rbac, "name", joiner(m).Name}}, "roleRef", ref("cluster-admin")}},
			{res, "", "ingress-nginx", web.O{"subjects", web.A{web.O{"kind", "ServiceAccount", "name", "ingress-nginx", "namespace", "ingress-nginx"}}, "roleRef", ref("ingress-nginx")}},
			{res, "", "argo-binding", web.O{"subjects", web.A{web.O{"kind", "ServiceAccount", "name", "argo", "namespace", "argo"}}, "roleRef", ref("argo-cluster-role")}},
			{res, "", "argo-server-binding", web.O{"subjects", web.A{web.O{"kind", "ServiceAccount", "name", "argo-server", "namespace", "argo"}}, "roleRef", ref("argo-server-cluster-role")}},
			{res, "", "system:metrics-server", web.O{"metadata", web.O{"labels", web.O{"k8s-app", "metrics-server"}}, "subjects", web.A{web.O{"kind", "ServiceAccount", "name", "metrics-server", "namespace", "kube-system"}}, "roleRef", ref("system:metrics-server")}},
			{res, "", "flannel", web.O{"subjects", web.A{web.O{"kind", "ServiceAccount", "name", "flannel", "namespace", "kube-flannel"}}, "roleRef", ref("flannel")}}}
	case "clusterroles":
		get, look := web.A{"get", "list", "watch"}, web.A{"get", "list", "watch"}
		l = []Obj{{res, "", "flannel", web.O{"rules", web.A{web.O{"verbs", web.A{"get"}, "apiGroups", web.A{""}, "resources", web.A{"pods"}}, web.O{"verbs", get, "apiGroups", web.A{""}, "resources", web.A{"nodes"}}, web.O{"verbs", web.A{"patch"}, "apiGroups", web.A{""}, "resources", web.A{"nodes/status"}}}}},
			{res, "", "system:metrics-server", web.O{"metadata", web.O{"labels", web.O{"k8s-app", "metrics-server"}}, "rules", web.A{web.O{"verbs", web.A{"get"}, "apiGroups", web.A{""}, "resources", web.A{"nodes/metrics"}}, web.O{"verbs", get, "apiGroups", web.A{""}, "resources", web.A{"pods", "nodes"}}}}}}
		l = append(l, addonRoles()...)
		if x.role == x.name {
			l = append(l, Obj{res, "", x.role, web.O{"rules", web.A{web.O{"verbs", look, "apiGroups", web.A{"*"}, "resources", web.A{"*"}}, web.O{"verbs", web.A{"get"}, "nonResourceURLs", web.A{"*"}}}}})
		}
	case "rolebindings":
		for _, ns := range teams(m) {
			for i := range m.Seed.Int("kube/bound/"+ns, 3) {
				who, role := []string{m.Story.Team, "ci"}[i], []string{"edit", "admin"}[i]
				l = append(l, Obj{res, ns, who + "-" + role, web.O{"subjects", web.A{web.O{"kind", "Group", "apiGroup", rbac, "name", who}}, "roleRef", ref(role)}})
			}
		}
	}
	return l
}

// rights are those of the cluster with what the source changed.
func (v View) rights() rightsOf {
	r := rightsOf{roles: map[string][]rule{}}
	skip := map[string]bool{}
	for _, k := range v.Did.Gone {
		skip[k] = true
	}
	for _, o := range v.Did.Made {
		if slices.Contains(ofRights, o.Kind) {
			skip[o.Key()] = true
			b, _ := web.Parse(o.Body)
			r.add(o.Kind, o.NS, o.Name, b)
		}
	}
	for _, res := range ofRights {
		for _, k := range ownRights(v.Machine, res) {
			if !skip[k.Key()] {
				r.add(k.Res, k.NS, k.Name, k.Obj)
			}
		}
	}
	base := usualRights()
	for _, b := range base.bindings {
		if !skip[b.key] {
			r.bindings = append(r.bindings, b)
		}
	}
	for k, l := range base.roles {
		if !skip[k] {
			r.roles[k] = l
		}
	}
	return r
}

// has are the roles that a user has for a namespace, and for the whole cluster.
func (v View) has(u User, ns string) (l []bound) {
	if slices.Contains(u.Groups, "system:masters") {
		l = append(l, bound{rules: []rule{{verbs: []string{"*"}, groups: []string{"*"}, resources: []string{"*"}}, {verbs: []string{"*"}, paths: []string{"*"}}}})
	}
	r := v.rights()
	for _, b := range r.bindings {
		if b.ns != "" && b.ns != ns {
			continue
		}
		for _, s := range b.who {
			kind, name := web.Str(s, "kind"), web.Str(s, "name")
			to := ""
			switch {
			case kind == "User" && name == u.Name, kind == "Group" && slices.Contains(u.Groups, name):
				to = kind + ` "` + name + `"`
			case kind == "ServiceAccount" && u.Name == "system:serviceaccount:"+web.Str(s, "namespace")+":"+name:
				to = `ServiceAccount "` + name + "/" + web.Str(s, "namespace") + `"`
			default:
				continue
			}
			what := b.name
			if b.ns != "" {
				what += "/" + b.ns
			}
			l = append(l, bound{b.ns, fmt.Sprintf("RBAC: allowed by %s %q of %s to %s", b.kind, what, b.what, to), r.roles[b.role]})
			break
		}
	}
	return l
}

// Allowed says whether a user may do something, and why in the server's words.
func (v View) Allowed(u User, a Ask) (why string, ok bool) {
	for _, b := range v.has(u, a.NS) {
		for _, r := range b.rules {
			if r.allows(a) && (a.Path == "" || b.ns == "") {
				return b.why, true
			}
		}
	}
	return "", false
}

func (r rule) allows(a Ask) bool {
	one := func(l []string, s string) bool { return slices.Contains(l, "*") || slices.Contains(l, s) }
	if !one(r.verbs, a.Verb) {
		return false
	}
	if a.Path != "" {
		return slices.ContainsFunc(r.paths, func(p string) bool {
			return p == "*" || p == a.Path || strings.HasSuffix(p, "*") && strings.HasPrefix(a.Path, strings.TrimSuffix(p, "*"))
		})
	}
	_, part, _ := strings.Cut(a.Resource, "/")
	return one(r.groups, a.Group) && (one(r.resources, a.Resource) || part != "" && slices.Contains(r.resources, "*/"+part)) && (len(r.names) == 0 || slices.Contains(r.names, a.Name))
}

// Rules lists what a user may do, as a review of the user's own rights has it.
func (v View) Rules(u User, ns string) (resources, paths web.A) {
	resources, paths = web.A{}, web.A{}
	for _, b := range v.has(u, ns) {
		for _, r := range b.rules {
			if len(r.paths) > 0 {
				if b.ns == "" {
					paths = append(paths, web.O{"verbs", words(r.verbs), "nonResourceURLs", words(r.paths)})
				}
				continue
			}
			o := web.O{"verbs", words(r.verbs), "apiGroups", words(r.groups), "resources", words(r.resources)}
			if len(r.names) > 0 {
				o = append(o, "resourceNames", words(r.names))
			}
			resources = append(resources, o)
		}
	}
	return resources, paths
}

// Denied is what the server says to somebody who may not.
func (a Ask) Denied(u User) string {
	if a.Path != "" {
		return fmt.Sprintf("forbidden: User %q cannot %s path %q", u.Name, a.Verb, a.Path)
	}
	what, where := a.Resource, "at the cluster scope"
	if i := strings.IndexByte(what, '/'); i > 0 {
		what = what[:i]
	}
	if a.Group != "" {
		what += "." + a.Group
	}
	if a.Name != "" {
		what += fmt.Sprintf(" %q", a.Name)
	}
	if a.NS != "" {
		where = fmt.Sprintf("in the namespace %q", a.NS)
	}
	return fmt.Sprintf("%s is forbidden: User %q cannot %s resource %q in API group %q %s", what, u.Name, a.Verb, a.Resource, a.Group, where)
}

// TokenUser is the user that a token is of. ok is false for one that nobody gave out.
func (v View) TokenUser(token string) (u User, ok bool) {
	home := world.Home(v.Machine)
	if token == world.Bait(home).KubeToken {
		return joiner(home), true
	}
	b, why := world.TokenOf(home, token, v.Now)
	if why != "" {
		return u, false
	}
	accounts, _ := Find("", "serviceaccounts")
	if _, there := v.Get(accounts, b.NS, b.Account); !there || b.Pod != "" && slices.Contains(v.Did.Gone, "pods/"+b.NS+"/"+b.Pod) {
		return u, false
	}
	u = User{Name: "system:serviceaccount:" + b.NS + ":" + b.Account, UID: world.AccountUID(home, b.NS, b.Account), Groups: []string{"system:serviceaccounts", "system:serviceaccounts:" + b.NS, "system:authenticated"}}
	if b.Pod != "" {
		u.Extra = web.O{"authentication.kubernetes.io/pod-name", web.A{b.Pod}}
	}
	return u, true
}

// joiner is who the token is of that nodes join with. The administrators have it in their configuration as well, so
// somebody gave it every right.
func joiner(m *identity.Machine) User {
	id, _, _ := strings.Cut(world.Bait(m).KubeToken, ".")
	return User{Name: "system:bootstrap:" + id, Groups: []string{"system:bootstrappers", "system:bootstrappers:kubeadm:default-node-token", "system:authenticated"}}
}

// addonRoles are what the manifests of the addons allow them. That of ingress-nginx reads every secret, which is why its
// webhook was worth so much.
func addonRoles() (l []Obj) {
	rule := func(groups, resources, verbs string) web.O {
		list := func(s string) (a web.A) {
			for _, x := range strings.Split(s, ",") {
				a = append(a, x)
			}
			return a
		}
		return web.O{"verbs", list(verbs), "apiGroups", list(groups), "resources", list(resources)}
	}
	const all = "create,get,list,watch,update,patch,delete"
	add := func(name string, rules ...any) {
		l = append(l, Obj{"clusterroles", "", name, web.O{"rules", rules}})
	}
	add("ingress-nginx", rule("", "configmaps,endpoints,nodes,pods,secrets,namespaces", "list,watch"), rule("coordination.k8s.io", "leases", "list,watch"), rule("", "nodes", "get"), rule("", "services", "get,list,watch"), rule("networking.k8s.io", "ingresses", "get,list,watch"), rule("", "events", "create,patch"), rule("networking.k8s.io", "ingresses/status", "update"), rule("networking.k8s.io", "ingressclasses", "get,list,watch"), rule("discovery.k8s.io", "endpointslices", "list,watch,get"))
	add("argo-cluster-role", rule("", "secrets", "get"), rule("", "pods,pods/exec", all), rule("", "configmaps", "get,watch,list"), rule("", "persistentvolumeclaims,persistentvolumeclaims/finalizers", "create,update,delete,get"), rule("argoproj.io", "workflows,workflows/finalizers,workflowtasksets,workflowtasksets/finalizers,workflowartifactgctasks", "get,list,watch,update,patch,delete,create"), rule("", "serviceaccounts", "get,list"), rule("", "events", "create,patch"), rule("policy", "poddisruptionbudgets", "create,get,delete"))
	add("argo-server-cluster-role", rule("", "configmaps,events", "get,watch,list"), rule("", "secrets", "get,create"), rule("", "pods,pods/exec,pods/log", "get,list,watch,delete"), rule("", "events", "watch,create,patch"), rule("", "serviceaccounts", "get,list,watch"), rule("argoproj.io", "eventsources,sensors,workflows,workfloweventbindings,workflowtemplates,cronworkflows,clusterworkflowtemplates", "create,get,list,watch,update,patch,delete"))
	return l
}
