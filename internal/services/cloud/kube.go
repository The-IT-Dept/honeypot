package cloud

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("kube-apiserver", kubeAPI) } // 6443, TLS

const kubeVersion = "v1.34.3" // what kubectl on the machine says too

// resource is a kind of object the API serves.
type resource struct {
	name, one, kind, group, short string
	ns                            bool
}

func (x resource) api() string {
	if x.group == "" {
		return "v1"
	}
	return x.group + "/v1"
}

var resources = []resource{
	{"bindings", "binding", "Binding", "", "", true}, {"configmaps", "configmap", "ConfigMap", "", "cm", true}, {"endpoints", "endpoints", "Endpoints", "", "ep", true}, {"events", "event", "Event", "", "ev", true},
	{"namespaces", "namespace", "Namespace", "", "ns", false}, {"nodes", "node", "Node", "", "no", false}, {"persistentvolumeclaims", "persistentvolumeclaim", "PersistentVolumeClaim", "", "pvc", true},
	{"persistentvolumes", "persistentvolume", "PersistentVolume", "", "pv", false}, {"pods", "pod", "Pod", "", "po", true}, {"replicationcontrollers", "replicationcontroller", "ReplicationController", "", "rc", true},
	{"secrets", "secret", "Secret", "", "", true}, {"serviceaccounts", "serviceaccount", "ServiceAccount", "", "sa", true}, {"services", "service", "Service", "", "svc", true},
	{"daemonsets", "daemonset", "DaemonSet", "apps", "ds", true}, {"deployments", "deployment", "Deployment", "apps", "deploy", true}, {"replicasets", "replicaset", "ReplicaSet", "apps", "rs", true}, {"statefulsets", "statefulset", "StatefulSet", "apps", "sts", true},
	{"cronjobs", "cronjob", "CronJob", "batch", "cj", true}, {"jobs", "job", "Job", "batch", "", true},
	{"ingresses", "ingress", "Ingress", "networking.k8s.io", "ing", true}, {"networkpolicies", "networkpolicy", "NetworkPolicy", "networking.k8s.io", "netpol", true},
	{"leases", "lease", "Lease", "coordination.k8s.io", "", true},
	{"clusterrolebindings", "clusterrolebinding", "ClusterRoleBinding", rbac, "", false}, {"clusterroles", "clusterrole", "ClusterRole", rbac, "", false}, {"rolebindings", "rolebinding", "RoleBinding", rbac, "", true}, {"roles", "role", "Role", rbac, "", true},
	{"selfsubjectaccessreviews", "selfsubjectaccessreview", "SelfSubjectAccessReview", authz, "", false}, {"selfsubjectrulesreviews", "selfsubjectrulesreview", "SelfSubjectRulesReview", authz, "", false},
	{"selfsubjectreviews", "selfsubjectreview", "SelfSubjectReview", "authentication.k8s.io", "", false},
}

const (
	rbac  = "rbac.authorization.k8s.io"
	authz = "authorization.k8s.io"
)

var groups = []string{"apps", "authentication.k8s.io", authz, "batch", "coordination.k8s.io", "networking.k8s.io", rbac}

func find(group, name string) (resource, bool) {
	i := slices.IndexFunc(resources, func(x resource) bool { return x.group == group && x.name == name })
	if i < 0 {
		return resource{}, false
	}
	return resources[i], true
}

// kobj is an object with its name.
type kobj struct {
	res, ns, name string
	obj           web.O
}

func (k kobj) key() string { return k.res + "/" + k.ns + "/" + k.name }

func kubeAPI(d svc.Deps) *web.App {
	style := web.GoHTTP
	flow := func(s string) string { return d.Machine.Seed.UUID("kube/flow/" + s) }
	return &web.App{Style: style, TLS: web.TLSFor(d.Machine, certs.Kubernetes), MaxBody: 1 << 20, Missing: kubePath,
		Headers: [][2]string{{"Cache-Control", "no-cache, private"}, {"X-Kubernetes-Pf-Flowschema-Uid", flow("schema")}, {"X-Kubernetes-Pf-Prioritylevel-Uid", flow("level")}},
		Before: func(r *web.Req) bool {
			r.W.Set("Audit-Id", web.UUID())
			return true
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				p := []string{"/.well-known/openid-configuration", "/api", "/api/v1", "/apis", "/apis/"}
				for _, g := range groups {
					p = append(p, "/apis/"+g, "/apis/"+g+"/v1")
				}
				kubeSend(r, 200, web.O{"paths", append(p, "/healthz", "/healthz/etcd", "/healthz/ping", "/livez", "/metrics", "/openapi/v2", "/openapi/v3", "/openid/v1/jwks", "/readyz", "/version")})
			}),
			web.On("GET", "/version", func(r *web.Req) {
				kubePretty(r, web.O{"major", "1", "minor", "34", "emulationMajor", "1", "emulationMinor", "34", "minCompatibilityMajor", "1", "minCompatibilityMinor", "33", "gitVersion", kubeVersion, "gitCommit", "df11db1c0f08fab3c0baee1e5ce6efbf816af7f1", "gitTreeState", "clean", "buildDate", "2025-12-09T14:59:13Z", "goVersion", "go1.24.11", "compiler", "gc", "platform", "linux/amd64"})
			}),
			web.On("GET", "/healthz", kubeOK), web.On("GET", "/livez", kubeOK), web.On("GET", "/readyz", kubeOK), web.On("GET", "/healthz/{x}", kubeOK),
			web.On("GET", "/api", func(r *web.Req) {
				kubeSend(r, 200, web.O{"kind", "APIVersions", "versions", web.A{"v1"}, "serverAddressByClientCIDRs", web.A{web.O{"clientCIDR", "0.0.0.0/0", "serverAddress", r.M.PrivateIP.String() + ":6443"}}})
			}),
			web.On("GET", "/apis", func(r *web.Req) {
				l := web.A{}
				for _, g := range groups {
					l = append(l, kubeGroup(g))
				}
				kubeSend(r, 200, web.O{"kind", "APIGroupList", "apiVersion", "v1", "groups", l})
			}),
			web.On("GET", "/openapi/v2", openAPI2), web.On("GET", "/openapi/v3", openAPI3), web.On("GET", "/openapi/v3/api/v1", openAPI3Group), web.On("GET", "/openapi/v3/apis/{group}/v1", openAPI3Group),
			web.On("GET", "/api/v1", kubeDiscover), web.On("GET", "/apis/{group}/v1", kubeDiscover),
			web.On("GET", "/apis/{group}", func(r *web.Req) {
				if !slices.Contains(groups, r.Arg("group")) {
					r.Text(404, "404 page not found\n")
					return
				}
				kubeSend(r, 200, append(web.O{"kind", "APIGroup", "apiVersion", "v1"}, kubeGroup(r.Arg("group"))...))
			}),
		}}
}

func kubeOK(r *web.Req) {
	r.W.Set("X-Content-Type-Options", "nosniff")
	r.Text(200, "ok")
}

func kubeGroup(g string) web.O {
	v := web.O{"groupVersion", g + "/v1", "version", "v1"}
	return web.O{"name", g, "versions", web.A{v}, "preferredVersion", v}
}

func kubeDiscover(r *web.Req) {
	g := r.Arg("group")
	l := web.A{}
	for _, x := range resources {
		if x.group != g {
			continue
		}
		o := web.O{"name", x.name, "singularName", x.one, "namespaced", x.ns, "kind", x.kind, "verbs", web.A{"create", "delete", "deletecollection", "get", "list", "patch", "update", "watch"}}
		if x.short != "" {
			o = append(o, "shortNames", web.A{x.short})
		}
		l = append(l, o)
		if scales(x) {
			l = append(l, web.O{"name", x.name + "/scale", "singularName", "", "namespaced", true, "group", "autoscaling", "version", "v1", "kind", "Scale", "verbs", web.A{"get", "patch", "update"}})
		}
		if x.name == "serviceaccounts" {
			l = append(l, web.O{"name", "serviceaccounts/token", "singularName", "", "namespaced", true, "group", "authentication.k8s.io", "version", "v1", "kind", "TokenRequest", "verbs", web.A{"create"}})
		}
		if x.name == "pods" {
			for _, sub := range [][2]string{{"attach", "PodAttachOptions"}, {"ephemeralcontainers", "Pod"}, {"exec", "PodExecOptions"}, {"log", "Pod"}, {"portforward", "PodPortForwardOptions"}, {"status", "Pod"}} {
				l = append(l, web.O{"name", "pods/" + sub[0], "singularName", "", "namespaced", true, "kind", sub[1], "verbs", web.A{"create", "get"}})
			}
		}
	}
	if len(l) == 0 {
		r.Text(404, "404 page not found\n")
		return
	}
	gv := "v1"
	if g != "" {
		gv = g + "/v1"
	}
	kubeSend(r, 200, web.O{"kind", "APIResourceList", "groupVersion", gv, "resources", l})
}

// scales reports whether there is a number of pods to set for a kind.
func scales(x resource) bool {
	return x.name == "deployments" || x.name == "replicasets" || x.name == "statefulsets" || x.name == "replicationcontrollers"
}

func kubePretty(r *web.Req, v any) {
	r.W.Send(200, "application/json", strings.TrimSuffix(web.Pretty.JSON(v), "\n"))
}

// kubeSend writes an object, indented for a browser, for curl or on request.
func kubeSend(r *web.Req, code int, v any) {
	ua := r.UserAgent()
	if p := r.Q("pretty"); p == "true" || p == "1" || p == "" && (strings.HasPrefix(ua, "curl/") || strings.HasPrefix(ua, "Mozilla/") || strings.HasPrefix(ua, "Wget/")) {
		r.W.Send(code, "application/json", strings.TrimSuffix(web.Pretty.JSON(v), "\n"))
		return
	}
	r.JSON(code, v)
}

func kubeFail(r *web.Req, code int, reason, msg string, details web.O) {
	o := web.O{"kind", "Status", "apiVersion", "v1", "metadata", web.O{}, "status", "Failure", "message", msg, "reason", reason}
	if details != nil {
		o = append(o, "details", details)
	}
	kubeSend(r, code, append(o, "code", code))
}

func kubeMissing(r *web.Req, x resource, name string) {
	name = event.Cut(name, 200)
	what := x.name
	d := web.O{"name", name, "kind", x.name}
	if x.group != "" {
		what += "." + x.group
		d = web.O{"name", name, "group", x.group, "kind", x.name}
	}
	kubeFail(r, 404, "NotFound", fmt.Sprintf("%s %q not found", what, name), d)
}

// kubePath serves the object tree: [/namespaces/NS]/RESOURCE[/NAME[/SUB]] below /api/v1 and /apis/GROUP/v1.
func kubePath(r *web.Req) {
	p, group := "", ""
	if rest, ok := strings.CutPrefix(r.URL.Path, "/api/v1/"); ok {
		p = rest
	} else if rest, ok := strings.CutPrefix(r.URL.Path, "/apis/"); ok {
		if group, rest, ok = strings.Cut(rest, "/"); ok {
			p, _ = strings.CutPrefix(rest, "v1/")
		}
	}
	f := strings.Split(strings.Trim(p, "/"), "/")
	ns := ""
	if f[0] == "namespaces" && len(f) > 2 && f[2] != "finalize" && f[2] != "status" {
		ns, f = f[1], f[2:]
	}
	x, ok := find(group, f[0])
	if !ok || p == "" || len(f) > 3 {
		r.Text(404, "404 page not found\n")
		return
	}
	name, sub := "", ""
	if len(f) > 1 {
		name = f[1]
	}
	if len(f) > 2 {
		sub = f[2]
	}
	switch {
	case x.name == "selfsubjectaccessreviews" || x.name == "selfsubjectrulesreviews" || x.name == "selfsubjectreviews":
		kubeReview(r, x)
	case sub == "log" && x.name == "pods":
		if o, ok := kubeFind(r, x, ns, name); ok {
			kubeLog(r, ns, name, o)
			return
		}
		kubeMissing(r, x, name)
	case (sub == "exec" || sub == "attach") && x.name == "pods":
		if _, ok := kubeFind(r, x, ns, name); !ok {
			kubeMissing(r, x, name)
			return
		}
		podExec(r, ns, name, sub == "attach")
	case sub == "portforward" && x.name == "pods":
		if _, ok := kubeFind(r, x, ns, name); !ok {
			kubeMissing(r, x, name)
			return
		}
		podForward(r, ns, name)
	case sub == "scale" && scales(x):
		kubeScale(r, x, ns, name)
	case sub == "eviction" && x.name == "pods" && r.Method == http.MethodPost:
		kubeDelete(r, x, ns, name)
	case sub == "token" && x.name == "serviceaccounts" && r.Method == http.MethodPost:
		kubeSend(r, 201, web.O{"kind", "TokenRequest", "apiVersion", "authentication.k8s.io/v1", "metadata", web.O{"name", name, "namespace", ns}, "spec", web.O{"expirationSeconds", 3600}, "status", web.O{"token", box.ServiceToken(r.M, ns, name, r.Now), "expirationTimestamp", r.Now.Add(time.Hour).Format(time.RFC3339)}})
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		kubeGet(r, x, ns, name)
	case r.Method == http.MethodPost && name == "":
		kubeCreate(r, x, ns, "")
	case (r.Method == http.MethodPut || r.Method == http.MethodPatch) && name != "":
		kubeCreate(r, x, ns, name)
	case r.Method == http.MethodDelete:
		kubeDelete(r, x, ns, name)
	default:
		kubeFail(r, 405, "MethodNotAllowed", "the server does not allow this method on the requested resource", web.O{})
	}
}

func kubeReview(r *web.Req, x resource) {
	r.Command(strings.ToLower(x.one), map[string]any{"body": event.Cut(string(r.Body), 2048)})
	in, _ := web.Parse(r.Body)
	spec := web.At(in, "spec")
	if spec == nil {
		spec = web.O{}
	}
	st := web.O{"allowed", true, "reason", `RBAC: allowed by ClusterRoleBinding "anonymous-admin" of ClusterRole "cluster-admin" to User "system:anonymous"`}
	switch x.name {
	case "selfsubjectrulesreviews":
		st = web.O{"resourceRules", web.A{web.O{"verbs", web.A{"*"}, "apiGroups", web.A{"*"}, "resources", web.A{"*"}}}, "nonResourceRules", web.A{web.O{"verbs", web.A{"*"}, "nonResourceURLs", web.A{"*"}}}, "incomplete", false}
	case "selfsubjectreviews":
		st = web.O{"userInfo", web.O{"username", "system:anonymous", "groups", web.A{"system:unauthenticated"}}}
	}
	kubeSend(r, 201, web.O{"kind", x.kind, "apiVersion", x.api(), "metadata", web.O{}, "spec", spec, "status", st})
}

// kubeAll lists the objects of a kind: the cluster's own, then those the source made here or with kubectl.
func kubeAll(r *web.Req, x resource, ns string) (l []kobj) {
	c := box.OpenCluster(r.FS().Overlay())
	for _, k := range kubeBase(r.M, r.Now, x) {
		if (ns == "" || k.ns == ns) && !slices.Contains(c.Gone, k.key()) && !c.Has(k.key()) {
			l = append(l, k)
		}
	}
	for _, o := range c.Made {
		if x.name == "replicasets" && o.Kind == "deployments" && (ns == "" || o.NS == ns) {
			if k, ok := setOf(r, c, o); ok {
				l = append(l, k)
			}
		}
		if o.Kind != x.name || ns != "" && o.NS != ns {
			continue
		}
		v, _ := web.Parse(o.Body)
		in, _ := v.(web.O)
		k := kobj{x.name, o.NS, o.Name, kubeFill(r.M, x, o.NS, o.Name, in, time.Unix(o.At, 0))}
		if x.name == "pods" {
			ended(k.obj, o, r.Now)
		}
		l = append(l, k)
	}
	return l
}

// setOf is the replica set of a deployment that the source made. Its pods know its name.
func setOf(r *web.Req, c box.Cluster, d box.Object) (kobj, bool) {
	x, _ := find("apps", "replicasets")
	for _, p := range c.Made {
		v, _ := web.Parse(p.Body)
		ref := web.At(v, "metadata", "ownerReferences", "0")
		if n := web.Str(ref, "name"); p.Kind == "pods" && p.NS == d.NS && web.Str(ref, "kind") == "ReplicaSet" && strings.HasPrefix(n, d.Name+"-") && !strings.Contains(n[len(d.Name)+1:], "-") {
			in, _ := web.Parse(d.Body)
			o, _ := in.(web.O)
			o = slices.Clone(o).Set("metadata", web.O{"labels", web.At(in, "metadata", "labels"), "ownerReferences", web.A{web.O{"apiVersion", "apps/v1", "kind", "Deployment", "name", d.Name, "uid", r.M.Seed.UUID("kube/uid/" + d.Key()), "controller", true}}})
			return kobj{x.name, d.NS, n, kubeFill(r.M, x, d.NS, n, o, time.Unix(d.At, 0))}, true
		}
	}
	return kobj{}, false
}

// ended rewrites the status of a pod whose command is over.
func ended(pod web.O, o box.Object, now time.Time) {
	if o.Done == 0 {
		return
	}
	phase, reason, restarts := o.Status(now)
	st, _ := pod.Get("status").(web.O)
	st = st.Set("phase", phase)
	at := time.Unix(o.Done, 0).UTC().Format(time.RFC3339)
	over := web.O{"terminated", web.O{"exitCode", o.Exit, "reason", pick(o.Exit == 0, "Completed", "Error"), "finishedAt", at}}
	for _, c := range web.List(st, "containerStatuses") {
		if c, ok := c.(web.O); ok {
			c.Set("ready", false).Set("started", false).Set("restartCount", restarts).Set("state", over)
			if reason == "CrashLoopBackOff" {
				c.Set("state", web.O{"waiting", web.O{"reason", reason, "message", "back-off restarting failed container"}}).Set("lastState", over)
			}
		}
	}
	for _, c := range web.List(st, "conditions") {
		if c, ok := c.(web.O); ok && strings.Contains(web.Str(c, "type"), "Ready") {
			c.Set("status", "False")
		}
	}
	pod.Set("status", st)
}

func kubeFind(r *web.Req, x resource, ns, name string) (web.O, bool) {
	for _, k := range kubeAll(r, x, ns) {
		if k.name == name {
			return k.obj, true
		}
	}
	return nil, false
}

// chosen keeps the objects that the selectors of the request want.
func chosen(r *web.Req, l []kobj) []kobj {
	drop := func(want string, of func(k kobj, key string) (string, bool)) {
		for w := range strings.SplitSeq(event.Cut(want, 2000), ",") {
			key, v, exact := strings.Cut(w, "=")
			not := strings.HasSuffix(key, "!") || strings.HasPrefix(key, "!")
			key, v = strings.Trim(strings.TrimSpace(key), "!"), strings.TrimPrefix(v, "=")
			if key == "" || strings.ContainsAny(key, " ()") { // "a in (b, c)" chooses all, which is better than none
				continue
			}
			l = slices.DeleteFunc(l, func(k kobj) bool {
				have, ok := of(k, key)
				return (ok && (!exact || have == v)) == not
			})
		}
	}
	drop(r.Q("fieldSelector"), func(k kobj, key string) (string, bool) { return web.Str(k.obj, strings.Split(key, ".")...), true })
	drop(r.Q("labelSelector"), func(k kobj, key string) (string, bool) {
		v, ok := web.At(k.obj, "metadata", "labels", key).(string)
		return v, ok
	})
	return l
}

func kubeGet(r *web.Req, x resource, ns, name string) {
	if name != "" {
		o, ok := kubeFind(r, x, ns, name)
		if !ok {
			kubeMissing(r, x, name)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "as=Table") {
			kubeSend(r, 200, kubeTable(r, x, []kobj{{x.name, ns, name, o}}))
			return
		}
		kubeSend(r, 200, o)
		return
	}
	list := func() []kobj { return chosen(r, kubeAll(r, x, ns)) }
	if w := r.Q("watch"); w == "true" || w == "1" {
		kubeWatch(r, x, list)
		return
	}
	l := list()
	if strings.Contains(r.Header.Get("Accept"), "as=Table") {
		kubeSend(r, 200, kubeTable(r, x, l))
		return
	}
	items := web.A{}
	for _, k := range l {
		items = append(items, k.obj[4:]) // a list's items go without kind and apiVersion
	}
	kubeSend(r, 200, web.O{"kind", x.kind + "List", "apiVersion", x.api(), "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "items", items})
}

// kubeWatch tells of the objects that change, a few times a minute at least.
func kubeWatch(r *web.Req, x resource, list func() []kobj) {
	table := strings.Contains(r.Header.Get("Accept"), "as=Table")
	say := func(what string, k kobj) bool {
		o := k.obj
		if table {
			o = kubeTable(r, x, []kobj{k})
		}
		return r.Stream("application/json", web.GoLine.JSON(web.O{"type", what, "object", o}))
	}
	before, l := map[string]string{}, list()
	for _, k := range l {
		if v := r.Q("resourceVersion"); (v == "" || v == "0") && !say("ADDED", k) {
			return
		}
	}
	mark := func(k kobj) string {
		return web.Compact.JSON(web.A{k.obj.Get("spec"), k.obj.Get("status"), k.obj.Get("data")})
	}
	gone := map[string]kobj{}
	for _, k := range l {
		before[k.key()], gone[k.key()] = mark(k), k
	}
	r.Stream("application/json", "")
	r.Idle(6 * time.Minute)
	for ctx, end := r.Watch(), time.Now().Add(5*time.Minute); time.Now().Before(end) && wait(ctx, time.Second); {
		r.Now = time.Now().UTC()
		if x.name == "nodes" {
			continue // a heartbeat is all that changes
		}
		now := map[string]kobj{}
		for _, k := range list() {
			now[k.key()] = k
			if was, ok := before[k.key()]; (!ok || was != mark(k)) && !say(pick(ok, "MODIFIED", "ADDED"), k) {
				return
			}
			before[k.key()] = mark(k)
		}
		for key, k := range gone {
			if _, ok := now[key]; !ok {
				delete(before, key)
				if !say("DELETED", k) {
					return
				}
			}
		}
		gone = now
	}
}

func kubeRev(m *identity.Machine, now time.Time) string {
	return fmt.Sprint(telemetry.Counter(m, "kube/revision", 2.3, now))
}

// kubeFill gives an object the fields the server adds.
func kubeFill(m *identity.Machine, x resource, ns, name string, in web.O, at time.Time) web.O {
	meta := web.O{"name", name}
	if ns != "" {
		meta = append(meta, "namespace", ns)
	}
	if t, err := time.Parse(time.RFC3339, web.Str(in, "metadata", "creationTimestamp")); err == nil { // it was changed since
		at = t
	}
	meta = append(meta, "uid", m.Seed.UUID("kube/uid/"+x.name+"/"+ns+"/"+name), "resourceVersion", kubeRev(m, at), "generation", 1, "creationTimestamp", at.UTC().Format(time.RFC3339))
	given, _ := web.At(in, "metadata").(web.O)
	for i := 0; i+1 < len(given); i += 2 {
		if k, _ := given[i].(string); k == "labels" || k == "annotations" || k == "ownerReferences" {
			meta = append(meta, k, given[i+1])
		}
	}
	o := web.O{"kind", x.kind, "apiVersion", x.api(), "metadata", meta}
	for i := 0; i+1 < len(in); i += 2 {
		if k, _ := in[i].(string); k != "kind" && k != "apiVersion" && k != "metadata" && k != "status" {
			o = append(o, k, in[i+1])
		}
	}
	switch x.name {
	case "pods":
		h := world.Host{Name: m.Hostname, IP: m.PrivateIP} // the scheduler likes this node
		spec, _ := o.Get("spec").(web.O)
		if i := slices.IndexFunc(kubeNodes(m), func(x world.Host) bool { return x.Name == web.Str(spec, "nodeName") }); i >= 0 {
			h = kubeNodes(m)[i]
		}
		spec = slices.Clone(spec).Set("nodeName", h.Name)
		for _, x := range [][2]string{{"restartPolicy", "Always"}, {"dnsPolicy", "ClusterFirst"}, {"serviceAccountName", "default"}, {"schedulerName", "default-scheduler"}} {
			if web.Str(spec, x[0]) == "" {
				spec = spec.Set(x[0], x[1])
			}
		}
		if spec.Get("securityContext") == nil { // kubectl debug trips over its absence
			spec = spec.Set("securityContext", web.O{})
		}
		if spec.Get("terminationGracePeriodSeconds") == nil {
			spec = spec.Set("terminationGracePeriodSeconds", 30)
		}
		o = o.Set("spec", spec.Set("containers", filled(web.List(spec, "containers"))))
		o = append(o, "status", podStatus(m, name, h, at, o))
	case "deployments", "statefulsets", "replicasets", "replicationcontrollers":
		n := web.Int(o, 1, 0, 1000, "spec", "replicas")
		spec, _ := o.Get("spec").(web.O)
		o = o.Set("spec", slices.Clone(spec).Set("replicas", n))
		o = append(o, "status", web.O{"observedGeneration", 1, "replicas", n, "updatedReplicas", n, "readyReplicas", n, "availableReplicas", n})
	case "daemonsets":
		o = append(o, "status", web.O{"currentNumberScheduled", 6, "numberMisscheduled", 0, "desiredNumberScheduled", 6, "numberReady", 6, "observedGeneration", 1, "updatedNumberScheduled", 6, "numberAvailable", 6})
	case "services":
		spec, _ := o.Get("spec").(web.O)
		if spec = slices.Clone(spec); web.Str(spec, "clusterIP") == "" {
			ip := fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/a"+ns+name, 200)+20, m.Seed.Int("svc/b"+ns+name, 250)+2)
			spec = spec.Set("clusterIP", ip).Set("clusterIPs", web.A{ip})
		}
		if web.Str(spec, "type") == "" {
			spec = spec.Set("type", "ClusterIP")
		}
		o = append(o.Set("spec", spec), "status", web.O{"loadBalancer", web.O{}})
	case "secrets":
		if web.Str(o, "type") == "" {
			o = o.Set("type", "Opaque")
		}
		plain, _ := o.Get("stringData").(web.O)
		data, _ := o.Get("data").(web.O)
		for i := 0; i+1 < len(plain); i += 2 {
			k, _ := plain[i].(string)
			data = slices.Clone(data).Set(k, base64.StdEncoding.EncodeToString([]byte(fmt.Sprint(plain[i+1]))))
		}
		if plain != nil {
			o = merge(o.Set("data", data), web.O{"stringData", nil}, false)
		}
	case "namespaces":
		o = append(o, "status", web.O{"phase", "Active"})
	case "jobs", "cronjobs":
		o = append(o, "status", web.O{})
	}
	return o
}

// filled gives containers what the server puts in for them.
func filled(l []any) web.A {
	out := web.A{}
	for _, c := range l {
		o, _ := c.(web.O)
		o = slices.Clone(o)
		img := web.Str(o, "image")
		for _, x := range [][2]string{{"terminationMessagePath", "/dev/termination-log"}, {"terminationMessagePolicy", "File"}, {"imagePullPolicy", pick(strings.HasSuffix(img, ":latest") || !strings.Contains(img[strings.LastIndexByte(img, '/')+1:], ":"), "Always", "IfNotPresent")}} {
			if web.Str(o, x[0]) == "" {
				o = o.Set(x[0], x[1])
			}
		}
		if o.Get("resources") == nil {
			o = o.Set("resources", web.O{})
		}
		out = append(out, o)
	}
	return out
}

func podStatus(m *identity.Machine, name string, h world.Host, at time.Time, o web.O) web.O {
	ip := box.PodAddress(m, name, h)
	if web.Bool(o, "spec", "hostNetwork") {
		ip = h.IP.String()
	}
	t := at.Add(3 * time.Second).UTC().Format(time.RFC3339)
	conds, cs := web.A{}, web.A{}
	for _, c := range []string{"Initialized", "Ready", "ContainersReady", "PodScheduled"} {
		conds = append(conds, web.O{"type", c, "status", "True", "lastProbeTime", nil, "lastTransitionTime", t})
	}
	for _, c := range web.List(o, "spec", "containers") {
		img := web.Str(c, "image")
		cs = append(cs, web.O{"name", web.Str(c, "name"), "state", web.O{"running", web.O{"startedAt", t}}, "lastState", web.O{}, "ready", true, "restartCount", 0, "image", img, "imageID", imageID(img), "containerID", "containerd://" + m.Seed.Hex("kube/container/"+name, 64), "started", true})
	}
	eph := web.A{}
	for _, c := range web.List(o, "spec", "ephemeralContainers") {
		img := web.Str(c, "image")
		eph = append(eph, web.O{"name", web.Str(c, "name"), "state", web.O{"running", web.O{"startedAt", t}}, "lastState", web.O{}, "ready", false, "restartCount", 0, "image", img, "imageID", imageID(img), "containerID", "containerd://" + m.Seed.Hex("kube/container/"+name+web.Str(c, "name"), 64)})
	}
	return web.O{"phase", "Running", "ephemeralContainerStatuses", eph, "conditions", conds, "hostIP", h.IP.String(), "podIP", ip, "podIPs", web.A{web.O{"ip", ip}}, "startTime", t, "containerStatuses", cs, "qosClass", "Burstable"}
}

// kubeNodes lists the GPU nodes, then the control plane.
func kubeNodes(m *identity.Machine) []world.Host {
	peers := world.Peers(m)
	l := append([]world.Host{{Name: m.Hostname, IP: m.PrivateIP}}, peers[:5]...)
	slices.SortFunc(l, func(a, b world.Host) int { return strings.Compare(a.Name, b.Name) })
	return append(l, peers[7])
}

// kubeBase lists the objects of a kind that every visitor finds. Names and ages are those kubectl shows on the machine.
func kubeBase(m *identity.Machine, now time.Time, x resource) (l []kobj) {
	made := m.Installed.Add(26 * time.Hour)
	hash := func(s string, n int) string {
		return world.Token(m.Seed, "kube/pod/"+s, "bcdfghjklmnpqrstvwxz2456789", n)
	}
	add := func(ns, name string, at time.Time, in web.O) {
		l = append(l, kobj{x.name, ns, name, kubeFill(m, x, ns, name, in, at)})
	}
	nodes := kubeNodes(m)
	gpus, head := nodes[:6], nodes[6]
	bait, own := world.Bait(m), world.ServingOf(m)
	switch x.name {
	case "nodes":
		for i, h := range nodes {
			gpu := "8"
			labels := web.O{"kubernetes.io/arch", "amd64", "kubernetes.io/hostname", h.Name, "kubernetes.io/os", "linux", "node-role.kubernetes.io/worker", "", "nvidia.com/gpu.count", "8", "nvidia.com/gpu.present", "true", "nvidia.com/gpu.product", strings.ReplaceAll(m.GPUName, " ", "-"), "nvidia.com/gpu.memory", fmt.Sprint(m.GPUMemMiB)}
			if i == 6 {
				gpu, labels = "0", web.O{"kubernetes.io/arch", "amd64", "kubernetes.io/hostname", h.Name, "kubernetes.io/os", "linux", "node-role.kubernetes.io/control-plane", ""}
			}
			mem := telemetry.MemoryAt(m, now).Total
			size := web.O{"cpu", fmt.Sprint(m.CPUs), "ephemeral-storage", "1844284980Ki", "hugepages-1Gi", "0", "hugepages-2Mi", "0", "memory", fmt.Sprintf("%dKi", mem), "nvidia.com/gpu", gpu, "pods", "110"}
			conds := web.A{}
			for _, c := range [][3]string{{"MemoryPressure", "False", "KubeletHasSufficientMemory"}, {"DiskPressure", "False", "KubeletHasNoDiskPressure"}, {"PIDPressure", "False", "KubeletHasSufficientPID"}, {"Ready", "True", "KubeletReady"}} {
				conds = append(conds, web.O{"type", c[0], "status", c[1], "lastHeartbeatTime", now.Add(-97 * time.Second).Format(time.RFC3339), "lastTransitionTime", m.Boot.UTC().Format(time.RFC3339), "reason", c[2], "message", pick(c[0] == "Ready", "kubelet is posting ready status", "kubelet has no "+c[0])})
			}
			add("", h.Name, made, web.O{"metadata", web.O{"labels", labels}, "spec", web.O{"podCIDR", fmt.Sprintf("10.244.%d.0/24", 1+h.IP.As4()[3])}})
			k := &l[len(l)-1]
			k.obj = append(k.obj, "status", web.O{"capacity", size, "allocatable", size, "conditions", conds, "addresses", web.A{web.O{"type", "InternalIP", "address", h.IP.String()}, web.O{"type", "Hostname", "address", h.Name}}, "daemonEndpoints", web.O{"kubeletEndpoint", web.O{"Port", 10250}},
				"nodeInfo", web.O{"machineID", m.Seed.Hex("kube/machine/"+h.Name, 32), "systemUUID", m.Seed.UUID("kube/system/" + h.Name), "bootID", m.Seed.UUID("kube/boot/" + h.Name), "kernelVersion", m.Versions.Kernel, "osImage", "Ubuntu " + m.Versions.Ubuntu + " LTS", "containerRuntimeVersion", "containerd://2.2.5", "kubeletVersion", kubeVersion, "kubeProxyVersion", "", "operatingSystem", "linux", "architecture", "amd64"}})
		}
	case "namespaces":
		for _, n := range []string{"default", "gpu-operator", own.Namespace, "kube-node-lease", "kube-public", "kube-system", own.Monitoring} {
			add("", n, made, web.O{"metadata", web.O{"labels", web.O{"kubernetes.io/metadata.name", n}}, "spec", web.O{"finalizers", web.A{"kubernetes"}}})
		}
	case "pods":
		pod := func(ns, name, app, image string, h world.Host, at time.Time, more ...any) {
			c := append(web.O{"name", app, "image", image}, more...)
			spec := web.O{"containers", web.A{c}, "restartPolicy", "Always", "serviceAccountName", "default", "nodeName", h.Name}
			if ns == "kube-system" && app != "coredns" {
				spec = append(spec, "hostNetwork", true)
			}
			l = append(l, kobj{"pods", ns, name, nil})
			meta := web.O{"labels", web.O{"app", app}}
			if kind, owner := ownerOf(ns, name); kind != "" {
				api, plural := pick(kind == "Node", "v1", "apps/v1"), pick(kind == "Node", "nodes", strings.ToLower(kind)+"s")
				meta = append(meta, "ownerReferences", web.A{web.O{"apiVersion", api, "kind", kind, "name", owner, "uid", m.Seed.UUID("kube/uid/" + plural + "/" + pick(kind == "Node", "", ns) + "/" + owner), "controller", true, "blockOwnerDeletion", true}})
			}
			o := kubeFill(m, x, ns, name, web.O{"metadata", meta, "spec", spec}, at)
			l[len(l)-1].obj = o.Set("status", podStatus(m, name, h, at, o))
		}
		for _, h := range gpus {
			pod("gpu-operator", "gpu-feature-discovery-"+hash("gfd"+h.Name, 5), "gpu-feature-discovery", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1", h, m.Boot)
			pod("gpu-operator", "nvidia-device-plugin-daemonset-"+hash("ndp"+h.Name, 5), "nvidia-device-plugin", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1", h, m.Boot, "securityContext", web.O{"privileged", true})
		}
		for i, h := range world.Peers(m)[1:4] {
			ref := func(secret, key string) web.O {
				return web.O{"secretKeyRef", web.O{"name", secret, "key", key}}
			}
			pod(own.Namespace, own.App+"-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), own.App, world.VLLMImage(m), h, now.Add(-now.Sub(m.Boot)/2).Truncate(time.Hour),
				"args", web.A{"serve", own.Model, "--port", "8080"}, "env", web.A{web.O{"name", "HF_TOKEN", "valueFrom", ref(own.HubSecret, "token")}, web.O{"name", "AWS_SECRET_ACCESS_KEY", "valueFrom", ref(own.StoreSecret, "secret-key")}}, "resources", web.O{"limits", web.O{"nvidia.com/gpu", "1"}, "requests", web.O{"nvidia.com/gpu", "1"}})
		}
		for i := range 2 {
			pod("kube-system", "coredns-"+hash("dns", 10)+"-"+hash(fmt.Sprint("dns", i), 5), "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", head, made)
		}
		for _, n := range [][2]string{{"etcd", "etcd:3.5.21-0"}, {"kube-apiserver", "kube-apiserver:" + kubeVersion}, {"kube-controller-manager", "kube-controller-manager:" + kubeVersion}, {"kube-scheduler", "kube-scheduler:" + kubeVersion}} {
			pod("kube-system", n[0]+"-"+head.Name, n[0], "registry.k8s.io/"+n[1], head, made)
		}
		for _, h := range nodes {
			pod("kube-system", "kube-proxy-"+hash("proxy"+h.Name, 5), "kube-proxy", "registry.k8s.io/kube-proxy:"+kubeVersion, h, m.Boot)
		}
	case "services":
		for _, s := range []struct {
			ns, name, ip string
			port         int
		}{{"default", "kubernetes", "10.96.0.1", 443}, {own.Namespace, own.App, fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/aembed", 200)+20, m.Seed.Int("svc/bembed", 250)+2), 8080}, {"kube-system", "kube-dns", "10.96.0.10", 53}} {
			add(s.ns, s.name, made, web.O{"spec", web.O{"clusterIP", s.ip, "clusterIPs", web.A{s.ip}, "ports", web.A{web.O{"name", pick(s.port == 443, "https", "main"), "port", s.port, "protocol", "TCP", "targetPort", s.port}}, "type", "ClusterIP"}})
		}
	case "secrets":
		id, secret, _ := strings.Cut(bait.KubeToken, ".")
		for _, s := range [][]string{{own.Namespace, own.HubSecret, "Opaque", "token", bait.HF}, {own.Namespace, own.StoreSecret, "Opaque", "access-key", bait.S3ID, "secret-key", bait.S3Secret}, {own.Namespace, own.Registry, "Opaque", "username", own.Puller, "password", bait.Registry}, {"kube-system", "bootstrap-token-" + id, "bootstrap.kubernetes.io/token", "token-id", id, "token-secret", secret}} {
			data := web.O{}
			for i := 3; i < len(s); i += 2 {
				data = append(data, s[i], base64.StdEncoding.EncodeToString([]byte(s[i+1])))
			}
			add(s[0], s[1], made, web.O{"data", data, "type", s[2]})
		}
	case "configmaps", "serviceaccounts":
		for _, ns := range []string{"default", "gpu-operator", own.Namespace, "kube-system", own.Monitoring} {
			if x.name == "serviceaccounts" {
				add(ns, "default", made, web.O{})
			} else {
				add(ns, "kube-root-ca.crt", made, web.O{"data", web.O{"ca.crt", ""}})
			}
		}
	case "deployments":
		for _, s := range []struct {
			ns, name, image string
			n               int
		}{{own.Namespace, own.App, world.VLLMImage(m), 3}, {"kube-system", "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", 2}} {
			add(s.ns, s.name, made, web.O{"spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", web.O{"app", s.name}}, "template", web.O{"spec", web.O{"containers", web.A{web.O{"name", s.name, "image", s.image}}}}}})
		}
	case "daemonsets":
		for _, s := range [][3]string{{"gpu-operator", "gpu-feature-discovery", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"gpu-operator", "nvidia-device-plugin-daemonset", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"kube-system", "kube-proxy", "registry.k8s.io/kube-proxy:" + kubeVersion}} {
			add(s[0], s[1], made, web.O{"spec", web.O{"selector", web.O{"matchLabels", web.O{"app", s[1]}}, "template", web.O{"spec", web.O{"containers", web.A{web.O{"name", s[1], "image", s[2]}}}}}})
			if s[0] == "kube-system" {
				l[len(l)-1].obj.Set("status", web.O{"currentNumberScheduled", 7, "numberMisscheduled", 0, "desiredNumberScheduled", 7, "numberReady", 7, "observedGeneration", 1, "updatedNumberScheduled", 7, "numberAvailable", 7})
			}
		}
	case "replicasets":
		for _, s := range []struct {
			ns, name, image string
			n               int
		}{{own.Namespace, own.App + "-" + hash("embed", 10), world.VLLMImage(m), 3}, {"kube-system", "coredns-" + hash("dns", 10), "registry.k8s.io/coredns/coredns:v1.12.1", 2}} {
			app := s.name[:strings.LastIndexByte(s.name, '-')]
			add(s.ns, s.name, made, web.O{"metadata", web.O{"labels", web.O{"app", app}, "ownerReferences", web.A{web.O{"apiVersion", "apps/v1", "kind", "Deployment", "name", app, "uid", m.Seed.UUID("kube/uid/deployments/" + s.ns + "/" + app), "controller", true, "blockOwnerDeletion", true}}},
				"spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", web.O{"app", app}}, "template", web.O{"metadata", web.O{"labels", web.O{"app", app}}, "spec", web.O{"containers", web.A{web.O{"name", app, "image", s.image}}}}}})
		}
	case "leases":
		lease := func(ns, name, holder string, d time.Duration) {
			add(ns, name, made, web.O{"spec", web.O{"holderIdentity", holder, "leaseDurationSeconds", pick(ns == "kube-system", 15, 40), "renewTime", now.Add(-d).UTC().Format("2006-01-02T15:04:05.000000Z")}})
		}
		for i, h := range nodes {
			lease("kube-node-lease", h.Name, h.Name, time.Duration(1+i*7%9)*time.Second)
		}
		for _, n := range []string{"kube-controller-manager", "kube-scheduler"} {
			lease("kube-system", n, head.Name+"_"+m.Seed.UUID("kube/lease/"+n), time.Second)
		}
	case "clusterrolebindings": // the mistake that let everybody in
		add("", "anonymous-admin", made.Add(3*time.Hour), web.O{"subjects", web.A{web.O{"kind", "User", "apiGroup", rbac, "name", "system:anonymous"}}, "roleRef", web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", "cluster-admin"}})
		add("", "cluster-admin", made, web.O{"subjects", web.A{web.O{"kind", "Group", "apiGroup", rbac, "name", "system:masters"}}, "roleRef", web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", "cluster-admin"}})
	case "clusterroles":
		add("", "cluster-admin", made, web.O{"rules", web.A{web.O{"verbs", web.A{"*"}, "apiGroups", web.A{"*"}, "resources", web.A{"*"}}, web.O{"verbs", web.A{"*"}, "nonResourceURLs", web.A{"*"}}}})
	}
	return l
}

// ownerOf says what keeps one of the cluster's own pods: a set, by the name before the last dash, or its node.
func ownerOf(ns, name string) (kind, owner string) {
	i := strings.LastIndexByte(name, '-')
	switch {
	case ns != "gpu-operator" && ns != "kube-system", strings.HasPrefix(name, "coredns-"):
		return "ReplicaSet", name[:i]
	case ns == "gpu-operator", strings.HasPrefix(name, "kube-proxy-"):
		return "DaemonSet", name[:i]
	}
	for _, s := range []string{"etcd-", "kube-apiserver-", "kube-controller-manager-", "kube-scheduler-"} { // from a file on the node
		if n, ok := strings.CutPrefix(name, s); ok {
			return "Node", n
		}
	}
	return "", ""
}

// podSpec finds the pod in an object: its own, or the template of what makes pods.
func podSpec(o any) any {
	for _, p := range [][]string{{"spec", "jobTemplate", "spec", "template", "spec"}, {"spec", "template", "spec"}, {"spec"}} {
		if s := web.At(o, p...); web.List(s, "containers") != nil {
			return s
		}
	}
	return nil
}

// workload is what is recorded of a pod: what it runs, the image, and how it could reach its host.
func workload(o box.Object, spec any) (command, image string, why []string) {
	all := append(slices.Clone(web.List(spec, "initContainers")), web.List(spec, "containers")...)
	var lines []string
	for _, c := range all[:min(len(all), 8)] {
		if image == "" || web.Str(spec, "containers", "0", "name") == web.Str(c, "name") {
			image = event.Cut(web.Str(c, "image"), 300)
		}
		if args := append(web.Strs(c, "command"), web.Strs(c, "args")...); len(args) > 0 {
			lines = append(lines, web.Join(args))
		}
	}
	return strings.Join(lines, "\n"), image, o.Escapes()
}

func kubeCreate(r *web.Req, x resource, ns, name string) {
	in, ok := kubeBody(r, x)
	if !ok {
		kubeFail(r, 400, "BadRequest", "couldn't get version/kind; json parse error: unexpected end of JSON input", nil)
		return
	}
	if k := web.Str(in, "kind"); k != "" && k != x.kind && name == "" {
		kubeFail(r, 400, "BadRequest", fmt.Sprintf("%s in version %q cannot be handled as a %s: no kind %[1]q is registered for version %[2]q", event.Cut(k, 100), event.Cut(web.Str(in, "apiVersion"), 100), x.kind), nil)
		return
	}
	if x.ns && ns == "" {
		if ns = web.Str(in, "metadata", "namespace"); ns == "" {
			ns = "default"
		}
	}
	verb := "create"
	if name != "" {
		verb = strings.ToLower(r.Method)
	} else if name = event.Cut(web.Str(in, "metadata", "name"), 253); name == "" {
		if g := web.Str(in, "metadata", "generateName"); g != "" {
			name = event.Cut(g, 240) + strings.ToLower(web.RandomToken(5))
		} else {
			kubeFail(r, 422, "Invalid", x.kind+` "" is invalid: metadata.name: Required value: name or generateName is required`, web.O{"kind", x.kind, "causes", web.A{web.O{"reason", "FieldValueRequired", "message", "Required value: name or generateName is required", "field", "metadata.name"}}})
			return
		}
	}
	old, exists := kubeFind(r, x, ns, name)
	kind := r.Header.Get("Content-Type")
	missing := !exists && verb == "patch" && !strings.Contains(kind, "apply-patch")
	switch ops, isOps := in.Get("patch").(web.A); {
	case missing, !exists, verb != "patch":
	case isOps:
		in = jsonPatch(old, ops)
	default:
		in = merge(old, in, !strings.Contains(kind, "merge-patch+json") || strings.Contains(kind, "strategic"))
	}
	in = merge(in, web.O{"status", nil}, false)
	if m, ok := in.Get("metadata").(web.O); ok {
		m = merge(m, web.O{"managedFields", nil, "creationTimestamp", nil}, false)
		if exists {
			m = m.Set("creationTimestamp", web.At(old, "metadata", "creationTimestamp"))
		}
		in = in.Set("metadata", m)
	}
	manifest := string(r.Body)
	if strings.HasPrefix(manifest, "k8s\x00") {
		manifest = web.Compact.JSON(in)
	}
	o := box.Object{Kind: x.name, NS: ns, Name: name, At: r.Now.Unix(), Body: []byte(web.Compact.JSON(in))}
	if spec := podSpec(in); spec != nil {
		command, image, why := workload(o, spec)
		logRun(r, command, why, map[string]any{"image": image, "kind": x.kind, "namespace": ns, "name": name, "verb": verb, "manifest": manifest, "tool": "kubernetes api"})
	} else {
		r.Log(event.Event{Kind: event.Command, Command: verb + " " + x.one + " " + name, Data: map[string]any{"namespace": ns, "manifest": manifest}})
	}
	switch {
	case missing:
		kubeMissing(r, x, name)
		return
	case exists && verb == "create":
		what := x.name + pick(x.group != "", "."+x.group, "")
		kubeFail(r, 409, "AlreadyExists", fmt.Sprintf("%s %q already exists", what, name), web.O{"name", name, "kind", x.name})
		return
	case len(o.Body) > 64<<10:
		kubeKeep(r, x)
		kubeFail(r, 413, "RequestEntityTooLarge", "etcdserver: request is too large", nil)
		return
	}
	code := pick(exists, 200, 201)
	if r.Q("dryRun") != "" {
		kubeSend(r, code, kubeFill(r.M, x, ns, name, in, r.Now))
		return
	}
	if pods := box.OpenCluster(r.FS().Overlay()); exists && pods.Has(o.Key()) && !reruns(old, in, x) { // a label or an annotation does not start its pods again
		box.ChangeCluster(r.FS().Overlay(), func(c *box.Cluster) {
			for i := range c.Made {
				if c.Made[i].Key() == o.Key() {
					c.Made[i].Body = o.Body
				}
			}
		})
	} else {
		box.Apply(r.Deps, r.Sess, o)
	}
	kubeSend(r, code, kubeFill(r.M, x, ns, name, in, r.Now))
}

// reruns reports whether a change to an object starts its pods anew. Those of a pod are for its containers only.
func reruns(old, in web.O, x resource) bool {
	if x.name == "pods" {
		return web.Compact.JSON(web.At(old, "spec", "containers")) != web.Compact.JSON(web.At(in, "spec", "containers"))
	}
	return web.Compact.JSON(old.Get("spec")) != web.Compact.JSON(in.Get("spec"))
}

// kubeScale is the number of pods of an object, as an object of its own.
func kubeScale(r *web.Req, x resource, ns, name string) {
	o, ok := kubeFind(r, x, ns, name)
	if !ok {
		kubeMissing(r, x, name)
		return
	}
	n := web.Int(o, 1, 0, 1000, "spec", "replicas")
	if r.Method != http.MethodGet {
		in, _ := kubeBody(r, resource{one: "scale", kind: "Scale"})
		if ops, ok := in.Get("patch").(web.A); ok {
			in = jsonPatch(web.O{"spec", web.O{"replicas", n}}, ops)
		}
		n = web.Int(in, 0, 0, 1000, "spec", "replicas")
		r.Log(event.Event{Kind: event.Command, Command: fmt.Sprintf("scale %s %s --replicas=%d", x.one, name, n), Data: map[string]any{"namespace": ns}})
		o = merge(o, web.O{"status", nil, "spec", web.O{"replicas", n}}, false)
		box.Apply(r.Deps, r.Sess, box.Object{Kind: x.name, NS: ns, Name: name, At: r.Now.Unix(), Body: []byte(web.Compact.JSON(o))})
	}
	kubeSend(r, 200, web.O{"kind", "Scale", "apiVersion", "autoscaling/v1", "metadata", web.O{"name", name, "namespace", ns, "uid", web.At(o, "metadata", "uid"), "resourceVersion", web.At(o, "metadata", "resourceVersion"), "creationTimestamp", web.At(o, "metadata", "creationTimestamp")}, "spec", web.O{"replicas", n}, "status", web.O{"replicas", n, "selector", "app=" + web.Str(o, "spec", "selector", "matchLabels", "app")}})
}

func kubeDelete(r *web.Req, x resource, ns, name string) {
	r.Log(event.Event{Kind: event.Command, Command: strings.TrimSpace("delete " + x.one + " " + event.Cut(name, 253)), Data: map[string]any{"namespace": ns}})
	hit := 0
	for _, k := range kubeAll(r, x, ns) {
		if name == "" || k.name == name {
			hit++
			box.Unmake(r.Deps, r.Sess, k.key())
		}
	}
	if hit == 0 && name != "" {
		kubeMissing(r, x, name)
		return
	}
	kubeSend(r, 200, web.O{"kind", "Status", "apiVersion", "v1", "metadata", web.O{}, "status", "Success", "details", web.O{"name", name, "group", x.group, "kind", x.name}})
}

// imageID is what a pod's status says of the image that it runs.
func imageID(name string) string {
	repo, tag := box.SplitImage(name)
	return repo + "@sha256:" + world.PublishedImage(repo, tag).Digest
}
