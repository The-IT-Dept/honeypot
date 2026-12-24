package cloud

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"path"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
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
	{"clusterrolebindings", "clusterrolebinding", "ClusterRoleBinding", rbac, "", false}, {"clusterroles", "clusterrole", "ClusterRole", rbac, "", false}, {"rolebindings", "rolebinding", "RoleBinding", rbac, "", true}, {"roles", "role", "Role", rbac, "", true},
	{"selfsubjectaccessreviews", "selfsubjectaccessreview", "SelfSubjectAccessReview", authz, "", false}, {"selfsubjectrulesreviews", "selfsubjectrulesreview", "SelfSubjectRulesReview", authz, "", false},
	{"selfsubjectreviews", "selfsubjectreview", "SelfSubjectReview", "authentication.k8s.io", "", false},
}

const (
	rbac  = "rbac.authorization.k8s.io"
	authz = "authorization.k8s.io"
)

var groups = []string{"apps", "authentication.k8s.io", authz, "batch", "networking.k8s.io", rbac}

func find(group, name string) (resource, bool) {
	i := slices.IndexFunc(resources, func(x resource) bool { return x.group == group && x.name == name })
	if i < 0 {
		return resource{}, false
	}
	return resources[i], true
}

// cluster is what one source changed in the cluster.
type cluster struct {
	mu   sync.Mutex
	made []kobj
	gone map[string]bool
	logs map[string]*box // by namespace/pod
	turn []string
}

type kobj struct {
	res, ns, name string
	obj           web.O
	size          int // of what the source sent
}

func (k kobj) key() string { return k.res + "/" + k.ns + "/" + k.name }

const (
	maxObjects   = 64
	maxManifests = 512 << 10 // bytes of them all, from one source
)

var clusters = web.PerSource[cluster]{Max: 64}

func kubeAPI(d svc.Deps) *web.App {
	style := web.GoHTTP
	flow := func(s string) string { return d.Machine.Seed.UUID("kube/flow/" + s) }
	return &web.App{Style: style, TLS: web.TLSFor(d.Machine, "kube-apiserver"), MaxBody: 1 << 20, Missing: kubePath,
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
			web.On("GET", "/openapi/v3", func(r *web.Req) { kubeSend(r, 200, web.O{"paths", web.O{}}) }),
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
		if x.name == "pods" {
			for _, sub := range [][2]string{{"attach", "PodAttachOptions"}, {"exec", "PodExecOptions"}, {"log", "Pod"}, {"portforward", "PodPortForwardOptions"}} {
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
	c := clusters.For(r)
	switch {
	case x.name == "selfsubjectaccessreviews" || x.name == "selfsubjectrulesreviews" || x.name == "selfsubjectreviews":
		kubeReview(r, x)
	case sub == "log" && x.name == "pods":
		if o, ok := c.get(r, x, ns, name); ok {
			kubeLog(r, c, ns, name, o)
			return
		}
		kubeMissing(r, x, name)
	case (sub == "exec" || sub == "attach") && x.name == "pods":
		if _, ok := c.get(r, x, ns, name); !ok {
			kubeMissing(r, x, name)
			return
		}
		podExec(r, ns, name, sub == "attach")
	case sub == "token" && x.name == "serviceaccounts" && r.Method == http.MethodPost:
		kubeSend(r, 201, web.O{"kind", "TokenRequest", "apiVersion", "authentication.k8s.io/v1", "metadata", web.O{"name", name, "namespace", ns}, "spec", web.O{"expirationSeconds", 3600}, "status", web.O{"token", podToken(r, ns, name), "expirationTimestamp", r.Now.Add(time.Hour).Format(time.RFC3339)}})
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		kubeGet(r, c, x, ns, name)
	case r.Method == http.MethodPost && name == "":
		kubeCreate(r, c, x, ns, "")
	case (r.Method == http.MethodPut || r.Method == http.MethodPatch) && name != "":
		kubeCreate(r, c, x, ns, name)
	case r.Method == http.MethodDelete:
		kubeDelete(r, c, x, ns, name)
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

// all lists the objects of a kind: the cluster's own, then the source's.
func (c *cluster) all(r *web.Req, x resource, ns string) []kobj {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.locked(r, x, ns)
}

func (c *cluster) locked(r *web.Req, x resource, ns string) []kobj {
	var l []kobj
	for _, k := range kubeBase(r.M, r.Now, x) {
		if (ns == "" || k.ns == ns) && !c.gone[k.key()] {
			l = append(l, k)
		}
	}
	for _, k := range c.made {
		if k.res == x.name && (ns == "" || k.ns == ns) {
			l = slices.DeleteFunc(l, func(o kobj) bool { return o.key() == k.key() })
			l = append(l, k)
		}
	}
	if x.name == "pods" || x.name == "deployments" { // started with kubectl on the machine
		for _, p := range shellPods(r.FS()) {
			k := kobj{x.name, p.NS, p.Name, nil, 0}
			if p.Kind != x.name || ns != "" && p.NS != ns || slices.ContainsFunc(l, func(o kobj) bool { return o.key() == k.key() }) {
				continue
			}
			spec := web.O{"containers", web.A{web.O{"name", p.Name, "image", p.Image}}}
			if x.name == "deployments" {
				spec = web.O{"replicas", 1, "template", web.O{"spec", spec}}
			}
			k.obj = kubeFill(r.M, x, p.NS, p.Name, web.O{"spec", spec}, time.Unix(p.At, 0))
			l = append(l, k)
		}
	}
	return l
}

// add keeps an object, forgetting the oldest when there is too much.
func (c *cluster) add(k kobj) {
	c.made = append(c.made, k)
	for sum := 0; ; sum = 0 {
		for _, o := range c.made {
			sum += o.size
		}
		if len(c.made) <= maxObjects && sum <= maxManifests {
			return
		}
		c.made = c.made[1:]
	}
}

func (c *cluster) get(r *web.Req, x resource, ns, name string) (web.O, bool) {
	for _, k := range c.all(r, x, ns) {
		if k.name == name {
			return k.obj, true
		}
	}
	return nil, false
}

// kubectl on the machine keeps what a source created here.
const kubeState = "/run/systemd/propagate/.kube"

type shellPod struct {
	NS, Name, Kind, Image string
	At                    int64
}

func shellPods(f *vfs.FS) (l []shellPod) {
	if b, err := f.ReadFile(kubeState); err == nil {
		_ = json.Unmarshal(b, &l)
	}
	return l
}

func storePods(f *vfs.FS, l []shellPod) {
	if b, err := json.Marshal(l); err == nil && len(l) <= maxObjects {
		_ = f.MkdirAll(path.Dir(kubeState), 0o755)
		_ = f.WriteFile(kubeState, b, 0o600)
	}
}

func kubeGet(r *web.Req, c *cluster, x resource, ns, name string) {
	if name != "" {
		o, ok := c.get(r, x, ns, name)
		if !ok {
			kubeMissing(r, x, name)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "as=Table") {
			kubeSend(r, 200, kubeTable(r, x, []kobj{{x.name, ns, name, o, 0}}))
			return
		}
		kubeSend(r, 200, o)
		return
	}
	l := c.all(r, x, ns)
	if f := r.Q("fieldSelector"); strings.HasPrefix(f, "metadata.name=") {
		l = slices.DeleteFunc(l, func(k kobj) bool { return k.name != strings.TrimPrefix(f, "metadata.name=") })
	} else if n, ok := strings.CutPrefix(f, "spec.nodeName="); ok {
		l = slices.DeleteFunc(l, func(k kobj) bool { return web.Str(k.obj, "spec", "nodeName") != n })
	}
	if w := r.Q("watch"); w == "true" || w == "1" {
		kubeWatch(r, l)
		return
	}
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

func kubeWatch(r *web.Req, l []kobj) {
	if r.Q("resourceVersion") == "" || r.Q("resourceVersion") == "0" {
		for _, k := range l {
			if !r.Stream("application/json", web.GoLine.JSON(web.O{"type", "ADDED", "object", k.obj})) {
				return
			}
		}
	}
	r.Stream("application/json", "")
	r.Idle(6 * time.Minute)
	for range 30 {
		if !r.Sleep(10*time.Second) || !r.Stream("", "") {
			return
		}
	}
}

func kubeRev(m *identity.Machine, now time.Time) string {
	return fmt.Sprint(telemetry.Counter(m, "kube/revision", 2.3, now))
}

// kubeTable is what kubectl asks for: rows for a terminal.
func kubeTable(r *web.Req, x resource, l []kobj) web.O {
	cols := []string{"Name", "Age"}
	cell := func(k kobj, age string) web.A { return web.A{k.name, age} }
	switch x.name {
	case "pods":
		cols = []string{"Name", "Ready", "Status", "Restarts", "Age", "IP", "Node"}
		cell = func(k kobj, age string) web.A {
			ph := web.Str(k.obj, "status", "phase")
			return web.A{k.name, pick(ph == "Running", "1/1", "0/1"), pick(ph == "Succeeded", "Completed", ph), 0, age, web.Str(k.obj, "status", "podIP"), web.Str(k.obj, "spec", "nodeName")}
		}
	case "nodes":
		cols = []string{"Name", "Status", "Roles", "Age", "Version"}
		cell = func(k kobj, age string) web.A {
			return web.A{k.name, "Ready", pick(strings.HasPrefix(k.name, "head"), "control-plane", "worker"), age, kubeVersion}
		}
	case "secrets":
		cols = []string{"Name", "Type", "Data", "Age"}
		cell = func(k kobj, age string) web.A {
			d, _ := web.At(k.obj, "data").(web.O)
			return web.A{k.name, web.Str(k.obj, "type"), len(d) / 2, age}
		}
	case "namespaces":
		cols = []string{"Name", "Status", "Age"}
		cell = func(k kobj, age string) web.A { return web.A{k.name, "Active", age} }
	case "services":
		cols = []string{"Name", "Type", "Cluster-IP", "Age"}
		cell = func(k kobj, age string) web.A {
			return web.A{k.name, web.Str(k.obj, "spec", "type"), web.Str(k.obj, "spec", "clusterIP"), age}
		}
	}
	defs, rows := web.A{}, web.A{}
	for i, c := range cols {
		prio := 0
		if x.name == "pods" && i > 4 {
			prio = 1
		}
		defs = append(defs, web.O{"name", c, "type", pick(c == "Restarts" || c == "Data", "integer", "string"), "format", pick(c == "Name", "name", ""), "description", "", "priority", prio})
	}
	for _, k := range l {
		at, _ := time.Parse(time.RFC3339, web.Str(k.obj, "metadata", "creationTimestamp"))
		d := r.Now.Sub(at)
		age := fmt.Sprintf("%dd", int(d.Hours()/24))
		if d < 2*time.Minute {
			age = fmt.Sprintf("%ds", int(max(d, 0).Seconds()))
		} else if d < 3*time.Hour {
			age = fmt.Sprintf("%dm", int(d.Minutes()))
		} else if d < 48*time.Hour {
			age = fmt.Sprintf("%dh", int(d.Hours()))
		}
		rows = append(rows, web.O{"cells", cell(k, age), "object", web.O{"kind", "PartialObjectMetadata", "apiVersion", "meta.k8s.io/v1", "metadata", web.At(k.obj, "metadata")}})
	}
	return web.O{"kind", "Table", "apiVersion", "meta.k8s.io/v1", "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "columnDefinitions", defs, "rows", rows}
}

// kubeFill gives an object the fields the server adds.
func kubeFill(m *identity.Machine, x resource, ns, name string, in web.O, at time.Time) web.O {
	meta := web.O{"name", name}
	if ns != "" {
		meta = append(meta, "namespace", ns)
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
		h := kubeNodes(m)[len(name)%6]
		if spec, ok := o.Get("spec").(web.O); ok && web.Str(spec, "nodeName") == "" {
			o.Set("spec", slices.Clone(spec).Set("nodeName", h.Name))
		}
		o = append(o, "status", podStatus(m, name, h, at, o))
	case "deployments":
		o = append(o, "status", web.O{"observedGeneration", 1, "replicas", 1, "updatedReplicas", 1, "readyReplicas", 1, "availableReplicas", 1})
	case "daemonsets":
		o = append(o, "status", web.O{"currentNumberScheduled", 6, "numberMisscheduled", 0, "desiredNumberScheduled", 6, "numberReady", 6})
	case "services", "jobs", "cronjobs", "statefulsets", "replicasets":
		o = append(o, "status", web.O{})
	}
	return o
}

func podStatus(m *identity.Machine, name string, h world.Host, at time.Time, o web.O) web.O {
	ip := fmt.Sprintf("10.244.%d.%d", 1+h.IP.As4()[3], 2+m.Seed.Int("kube/ip/"+name, 240))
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
		cs = append(cs, web.O{"name", web.Str(c, "name"), "state", web.O{"running", web.O{"startedAt", t}}, "lastState", web.O{}, "ready", true, "restartCount", 0, "image", img, "imageID", strings.Split(img, ":")[0] + "@sha256:" + m.Seed.Hex("digest/"+img, 64), "containerID", "containerd://" + m.Seed.Hex("kube/container/"+name, 64), "started", true})
	}
	return web.O{"phase", "Running", "conditions", conds, "hostIP", h.IP.String(), "podIP", ip, "podIPs", web.A{web.O{"ip", ip}}, "startTime", t, "containerStatuses", cs, "qosClass", "Burstable"}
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
		l = append(l, kobj{x.name, ns, name, kubeFill(m, x, ns, name, in, at), 0})
	}
	nodes := kubeNodes(m)
	gpus, head := nodes[:6], nodes[6]
	bait := world.Bait(m)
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
		for _, n := range []string{"default", "gpu-operator", "inference", "kube-node-lease", "kube-public", "kube-system", "monitoring"} {
			add("", n, made, web.O{"metadata", web.O{"labels", web.O{"kubernetes.io/metadata.name", n}}, "spec", web.O{"finalizers", web.A{"kubernetes"}}})
			l[len(l)-1].obj = append(l[len(l)-1].obj, "status", web.O{"phase", "Active"})
		}
	case "pods":
		pod := func(ns, name, app, image string, h world.Host, at time.Time, more ...any) {
			c := append(web.O{"name", app, "image", image}, more...)
			spec := web.O{"containers", web.A{c}, "restartPolicy", "Always", "serviceAccountName", "default", "nodeName", h.Name}
			if ns == "kube-system" && app != "coredns" {
				spec = append(spec, "hostNetwork", true)
			}
			l = append(l, kobj{"pods", ns, name, nil, 0})
			o := kubeFill(m, x, ns, name, web.O{"metadata", web.O{"labels", web.O{"app", app}}, "spec", spec}, at)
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
			pod("inference", "embed-"+hash("embed", 10)+"-"+hash(fmt.Sprint("embed", i), 5), "embed", world.VLLMImage(m), h, now.Add(-now.Sub(m.Boot)/2).Truncate(time.Hour),
				"args", web.A{"serve", "BAAI/bge-m3", "--port", "8080"}, "env", web.A{web.O{"name", "HF_TOKEN", "valueFrom", ref("hf-token", "token")}, web.O{"name", "AWS_SECRET_ACCESS_KEY", "valueFrom", ref("model-store", "secret-key")}}, "resources", web.O{"limits", web.O{"nvidia.com/gpu", "1"}, "requests", web.O{"nvidia.com/gpu", "1"}})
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
		}{{"default", "kubernetes", "10.96.0.1", 443}, {"inference", "embed", fmt.Sprintf("10.96.%d.%d", m.Seed.Int("svc/aembed", 200)+20, m.Seed.Int("svc/bembed", 250)+2), 8080}, {"kube-system", "kube-dns", "10.96.0.10", 53}} {
			add(s.ns, s.name, made, web.O{"spec", web.O{"clusterIP", s.ip, "clusterIPs", web.A{s.ip}, "ports", web.A{web.O{"name", pick(s.port == 443, "https", "main"), "port", s.port, "protocol", "TCP", "targetPort", s.port}}, "type", "ClusterIP"}})
		}
	case "secrets":
		id, secret, _ := strings.Cut(bait.KubeToken, ".")
		for _, s := range [][]string{{"inference", "hf-token", "Opaque", "token", bait.HF}, {"inference", "model-store", "Opaque", "access-key", bait.S3ID, "secret-key", bait.S3Secret}, {"inference", "registry", "Opaque", "username", "deploy", "password", bait.Registry}, {"kube-system", "bootstrap-token-" + id, "bootstrap.kubernetes.io/token", "token-id", id, "token-secret", secret}} {
			data := web.O{}
			for i := 3; i < len(s); i += 2 {
				data = append(data, s[i], base64.StdEncoding.EncodeToString([]byte(s[i+1])))
			}
			add(s[0], s[1], made, web.O{"data", data, "type", s[2]})
		}
	case "configmaps", "serviceaccounts":
		for _, ns := range []string{"default", "gpu-operator", "inference", "kube-system", "monitoring"} {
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
		}{{"inference", "embed", world.VLLMImage(m), 3}, {"kube-system", "coredns", "registry.k8s.io/coredns/coredns:v1.12.1", 2}} {
			add(s.ns, s.name, made, web.O{"spec", web.O{"replicas", s.n, "selector", web.O{"matchLabels", web.O{"app", s.name}}, "template", web.O{"spec", web.O{"containers", web.A{web.O{"name", s.name, "image", s.image}}}}}})
			l[len(l)-1].obj.Set("status", web.O{"observedGeneration", 1, "replicas", s.n, "updatedReplicas", s.n, "readyReplicas", s.n, "availableReplicas", s.n})
		}
	case "daemonsets":
		for _, s := range [][3]string{{"gpu-operator", "gpu-feature-discovery", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"gpu-operator", "nvidia-device-plugin-daemonset", "nvcr.io/nvidia/k8s-device-plugin:v0.18.1"}, {"kube-system", "kube-proxy", "registry.k8s.io/kube-proxy:" + kubeVersion}} {
			add(s[0], s[1], made, web.O{"spec", web.O{"selector", web.O{"matchLabels", web.O{"app", s[1]}}, "template", web.O{"spec", web.O{"containers", web.A{web.O{"name", s[1], "image", s[2]}}}}}})
			if s[0] == "kube-system" {
				l[len(l)-1].obj.Set("status", web.O{"currentNumberScheduled", 7, "numberMisscheduled", 0, "desiredNumberScheduled", 7, "numberReady", 7})
			}
		}
	case "clusterrolebindings": // the mistake that let everybody in
		add("", "anonymous-admin", made.Add(3*time.Hour), web.O{"subjects", web.A{web.O{"kind", "User", "apiGroup", rbac, "name", "system:anonymous"}}, "roleRef", web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", "cluster-admin"}})
		add("", "cluster-admin", made, web.O{"subjects", web.A{web.O{"kind", "Group", "apiGroup", rbac, "name", "system:masters"}}, "roleRef", web.O{"apiGroup", rbac, "kind", "ClusterRole", "name", "cluster-admin"}})
	case "clusterroles":
		add("", "cluster-admin", made, web.O{"rules", web.A{web.O{"verbs", web.A{"*"}, "apiGroups", web.A{"*"}, "resources", web.A{"*"}}, web.O{"verbs", web.A{"*"}, "nonResourceURLs", web.A{"*"}}}})
	}
	return l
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

// workload is a pod spec as something to run.
func workload(spec any) (b *box, image string, why []string) {
	host := map[string]string{}
	for _, v := range web.List(spec, "volumes") {
		if p := web.Str(v, "hostPath", "path"); p != "" && len(host) < 32 {
			host[web.Str(v, "name")] = p
		}
	}
	for _, k := range []string{"hostPID", "hostNetwork", "hostIPC"} {
		if web.Bool(spec, k) {
			why = append(why, k)
		}
	}
	for _, n := range slices.Sorted(maps.Keys(host)) {
		why = append(why, "mounts "+event.Cut(host[n], 100))
	}
	all := append(slices.Clone(web.List(spec, "initContainers")), web.List(spec, "containers")...)
	b = newBox("", "", nil)
	var lines []string
	for _, c := range all[:min(len(all), 8)] {
		if web.Bool(c, "securityContext", "privileged") {
			why = append(why, "privileged")
		}
		for _, a := range web.Strs(c, "securityContext", "capabilities", "add") {
			why = append(why, "cap "+event.Cut(a, 40))
		}
		if image == "" || web.At(spec, "containers", "0") != nil && web.Str(spec, "containers", "0", "name") == web.Str(c, "name") {
			image = event.Cut(web.Str(c, "image"), 300)
		}
		for _, v := range web.List(c, "volumeMounts") {
			if src := host[web.Str(v, "name")]; src != "" && len(b.binds) < 16 {
				b.binds = append(b.binds, src+":"+web.Str(v, "mountPath"))
			}
		}
		if b.env == nil {
			b.env = map[string]string{}
		}
		for _, e := range web.List(c, "env") {
			if n := web.Str(e, "name"); n != "" && len(b.env) < 64 && !strings.ContainsAny(n, "= \n") {
				b.env[n] = event.Cut(web.Str(e, "value"), 4096)
			}
		}
		if args := append(web.Strs(c, "command"), web.Strs(c, "args")...); len(args) > 0 {
			lines = append(lines, web.Join(args))
		}
	}
	if len(lines) > 0 {
		b.args = []string{"sh", "-c", strings.Join(lines, "\n")}
	}
	return b, image, why
}

func kubeCreate(r *web.Req, c *cluster, x resource, ns, name string) {
	v, err := web.Parse(r.Body)
	in, ok := v.(web.O)
	if err != nil || !ok {
		if t := r.Header.Get("Content-Type"); strings.Contains(t, "yaml") || strings.Contains(t, "protobuf") {
			r.Log(event.Event{Kind: containerRun, Command: "create " + x.one, Data: map[string]any{"manifest": event.Cut(string(r.Body), 8192), "tool": "kubernetes api", "escape": strings.Contains(string(r.Body), "hostPath") || strings.Contains(string(r.Body), "privileged: true")}})
			kubeFail(r, 415, "UnsupportedMediaType", "the body of the request was in an unknown format - accepted media types include: application/json", web.O{})
			return
		}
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
	old, exists := c.get(r, x, ns, name)
	switch {
	case exists && verb == "create":
		what := x.name + pick(x.group != "", "."+x.group, "")
		kubeFail(r, 409, "AlreadyExists", fmt.Sprintf("%s %q already exists", what, name), web.O{"name", name, "kind", x.name})
		return
	case !exists && verb == "patch" && !strings.Contains(r.Header.Get("Content-Type"), "apply-patch"):
		kubeMissing(r, x, name)
		return
	case verb == "patch" && exists: // a merge of the top level is what a reader notices
		merged := slices.Clone(old)
		for i := 0; i+1 < len(in); i += 2 {
			if k, _ := in[i].(string); k != "metadata" {
				merged = merged.Set(k, in[i+1])
			}
		}
		in = merged
	}
	if len(r.Body) > 64<<10 {
		kubeFail(r, 413, "RequestEntityTooLarge", "etcdserver: request is too large", nil)
		return
	}
	spec := podSpec(in)
	if spec == nil {
		r.Log(event.Event{Kind: event.Command, Command: verb + " " + x.one + " " + name, Data: map[string]any{"namespace": ns, "manifest": string(r.Body)}})
	}
	obj := kubeFill(r.M, x, ns, name, in, r.Now)
	c.mu.Lock()
	k := kobj{x.name, ns, name, obj, len(r.Body)}
	c.made = slices.DeleteFunc(c.made, func(o kobj) bool { return o.key() == k.key() })
	c.add(k)
	delete(c.gone, k.key())
	c.mu.Unlock()
	if spec != nil {
		c.run(r, x, ns, name, verb, spec)
	}
	kubeSend(r, pick(exists, 200, 201), obj)
}

// run records a workload and runs its command once in the shared shell, with the host's directories where it mounts them.
func (c *cluster) run(r *web.Req, x resource, ns, name, verb string, spec any) {
	b, image, why := workload(spec)
	command := ""
	if len(b.args) == 3 {
		command = b.args[2]
	}
	logRun(r, command, why, map[string]any{"image": image, "kind": x.kind, "namespace": ns, "name": name, "verb": verb, "manifest": string(r.Body), "tool": "kubernetes api"})
	b.id = ns + "/" + name
	if x.name != "pods" { // the pod it makes
		b.id += "-" + strings.ToLower(web.RandomToken(5))
		px, _ := find("", "pods")
		s, _ := spec.(web.O)
		pod := kobj{"pods", ns, strings.TrimPrefix(b.id, ns+"/"), nil, len(r.Body)}
		pod.obj = kubeFill(r.M, px, ns, pod.name, web.O{"metadata", web.O{"labels", web.O{"app", name}, "ownerReferences", web.A{web.O{"apiVersion", x.api(), "kind", x.kind, "name", name}}}, "spec", s}, r.Now)
		c.mu.Lock()
		c.add(pod)
		c.mu.Unlock()
	}
	c.mu.Lock()
	if x.name == "pods" || x.name == "deployments" {
		f := r.FS()
		if l := shellPods(f); !slices.ContainsFunc(l, func(p shellPod) bool { return p.Kind == x.name && p.NS == ns && p.Name == name }) {
			storePods(f, append(l, shellPod{ns, event.Cut(name, 200), x.name, image, r.Now.Unix()}))
		}
	}
	keep(&c.logs, &c.turn, b)
	c.mu.Unlock()
	if len(b.args) > 0 {
		b.start(r, "kubernetes pod", func(int) {})
	}
}

func kubeDelete(r *web.Req, c *cluster, x resource, ns, name string) {
	r.Log(event.Event{Kind: event.Command, Command: strings.TrimSpace("delete " + x.one + " " + event.Cut(name, 253)), Data: map[string]any{"namespace": ns}})
	c.mu.Lock()
	defer c.mu.Unlock()
	hit := 0
	for _, k := range c.locked(r, x, ns) {
		if name != "" && k.name != name {
			continue
		}
		hit++
		n := len(c.made)
		c.made = slices.DeleteFunc(c.made, func(o kobj) bool { return o.key() == k.key() })
		if c.gone == nil {
			c.gone = map[string]bool{}
		}
		if len(c.made) == n && len(c.gone) < 256 {
			c.gone[k.key()] = true
		}
		f := r.FS()
		if l := shellPods(f); len(l) > 0 {
			storePods(f, slices.DeleteFunc(l, func(p shellPod) bool { return p.Kind == k.res && p.NS == k.ns && p.Name == k.name }))
		}
		if b := c.logs[k.ns+"/"+k.name]; b != nil && x.name == "pods" {
			b.kill()
		}
	}
	if hit == 0 && name != "" {
		kubeMissing(r, x, name)
		return
	}
	kubeSend(r, 200, web.O{"kind", "Status", "apiVersion", "v1", "metadata", web.O{}, "status", "Success", "details", web.O{"name", name, "group", x.group, "kind", x.name}})
}
