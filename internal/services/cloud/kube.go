package cloud

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/certs"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/jsonsize"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world/box"
	"github.com/the-it-dept/honeypot/internal/world/cluster"
)

func init() { web.Register("kube-apiserver", kubeAPI) } // 6443, TLS

const (
	kubeVersion = cluster.Version
	rbac        = "rbac.authorization.k8s.io"
)

type (
	resource = cluster.Resource
	kobj     = cluster.Obj
)

func kubeAPI(d svc.Deps) *web.App {
	style := web.GoHTTP.Waits(32*time.Second, 90*time.Second) // ReadHeaderTimeout and IdleTimeout
	flow := func(s string) string { return d.Machine.Seed.UUID("kube/flow/" + s) }
	return &web.App{Style: style, TLS: kubeTLS(d.Machine, certs.Kubernetes), MaxBody: 3 << 20, Missing: kubePath, Knows: kubeKnows,
		Headers: [][2]string{{"Cache-Control", "no-cache, private"}, {"X-Kubernetes-Pf-Flowschema-Uid", flow("schema")}, {"X-Kubernetes-Pf-Prioritylevel-Uid", flow("level")}},
		Before: func(r *web.Req) bool {
			r.W.Set("Audit-Id", web.UUID())
			if _, _, _, _, ok := kubeRef(r.URL.Path); ok { // kubePath looks
				return true
			}
			_, ok := kubeMay(r)
			return ok
		},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) {
				p := []string{"/.well-known/openid-configuration", "/api", "/api/v1", "/apis", "/apis/"}
				for _, g := range cluster.Groups() {
					p = append(p, "/apis/"+g, "/apis/"+groupVersion(g))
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
				for _, g := range cluster.Groups() {
					l = append(l, kubeGroup(g))
				}
				kubeSend(r, 200, web.O{"kind", "APIGroupList", "apiVersion", "v1", "groups", l})
			}),
			web.On("GET", "/openapi/v2", openAPI2), web.On("GET", "/openapi/v3", openAPI3), web.On("GET", "/openapi/v3/api/v1", openAPI3Group), web.On("GET", "/openapi/v3/apis/{group}/{version}", openAPI3Group),
			web.On("GET", "/api/v1", kubeDiscover), web.On("GET", "/apis/{group}/{version}", kubeDiscover),
			web.On("GET", "/apis/{group}", func(r *web.Req) {
				if !slices.Contains(cluster.Groups(), r.Arg("group")) {
					r.Text(404, "404 page not found\n")
					return
				}
				kubeSend(r, 200, append(web.O{"kind", "APIGroup", "apiVersion", "v1"}, kubeGroup(r.Arg("group"))...))
			}),
		}}
}

var badEscape = regexp.MustCompile("invalid escape sequence `\\\\(.)`")

// kubeWhyNot is what the parser says of a body that is no object.
func kubeWhyNot(b []byte) string {
	var v struct{}
	if err := jsonsize.Unmarshal(b, &v); err != nil {
		if m := badEscape.FindStringSubmatch(err.Error()); m != nil { // Go's own words have changed since
			return "invalid character '" + m[1] + "' in string escape code"
		}
		said := err.Error()
		if strings.HasSuffix(said, "' in string") {
			said += " literal"
		}
		return strings.Replace(said, "struct {}", `struct { APIVersion string "json:\"apiVersion,omitempty\""; Kind string "json:\"kind,omitempty\"" }`, 1)
	}
	return "unexpected end of JSON input"
}

func kubeOK(r *web.Req) {
	r.W.Set("X-Content-Type-Options", "nosniff")
	if _, verbose := r.Query()["verbose"]; verbose {
		kind := strings.Trim(r.URL.Path, "/")
		var b strings.Builder
		for _, c := range strings.Fields(kubeChecks) {
			if (c != "shutdown" || kind == "readyz") && (c != "informer-sync" || kind == "readyz") {
				b.WriteString("[+]" + c + " ok\n")
			}
		}
		r.Text(200, b.String()+kind+" check passed\n")
		return
	}
	r.Text(200, "ok")
}

// kubeChecks are what the API server looks at to say that it is well.
const kubeChecks = "ping log etcd informer-sync poststarthook/start-apiserver-admission-initializer poststarthook/generic-apiserver-start-informers poststarthook/priority-and-fairness-config-consumer poststarthook/priority-and-fairness-filter " +
	"poststarthook/storage-object-count-tracker-hook poststarthook/start-apiextensions-informers poststarthook/start-apiextensions-controllers poststarthook/crd-informer-synced poststarthook/start-system-namespaces-controller " +
	"poststarthook/start-cluster-authentication-info-controller poststarthook/start-kube-apiserver-identity-lease-controller poststarthook/start-kube-apiserver-identity-lease-garbage-collector poststarthook/start-legacy-token-tracking-controller " +
	"poststarthook/start-service-ip-repair-controllers poststarthook/rbac/bootstrap-roles poststarthook/scheduling/bootstrap-system-priority-classes poststarthook/priority-and-fairness-config-producer poststarthook/bootstrap-controller " +
	"poststarthook/start-kubernetes-service-cidr-controller poststarthook/aggregator-reload-proxy-client-cert poststarthook/start-kube-aggregator-informers poststarthook/apiservice-status-local-available-controller poststarthook/apiservice-status-remote-available-controller " +
	"poststarthook/apiservice-registration-controller poststarthook/apiservice-discovery-controller poststarthook/kube-apiserver-autoregistration autoregister-completion poststarthook/apiservice-openapi-controller poststarthook/apiservice-openapiv3-controller shutdown"

// groupVersion is a group with its version.
func groupVersion(group string) string {
	i := slices.IndexFunc(cluster.Resources(), func(x resource) bool { return x.Group == group })
	return cluster.Resources()[i].API()
}

func kubeGroup(g string) web.O {
	gv := groupVersion(g)
	v := web.O{"groupVersion", gv, "version", path.Base(gv)}
	return web.O{"name", g, "versions", web.A{v}, "preferredVersion", v}
}

func kubeDiscover(r *web.Req) {
	g, v := r.Arg("group"), r.Arg("version")
	l := cluster.Discover(g, cmp.Or(v, "v1"))
	if l == nil {
		r.Text(404, "404 page not found\n")
		return
	}
	kubeSend(r, 200, web.O{"kind", "APIResourceList", "groupVersion", strings.TrimPrefix(g+"/"+cmp.Or(v, "v1"), "/"), "resources", l})
}

// scales reports whether there is a number of pods to set for a kind.
func scales(x resource) bool {
	return x.Name == "deployments" || x.Name == "replicasets" || x.Name == "statefulsets" || x.Name == "replicationcontrollers"
}

// indented is JSON as the API server writes it for people: without a line end.
var indented = web.Format{Comma: ",", Colon: ": ", Indent: "  ", HTML: true}

func kubePretty(r *web.Req, v any) {
	r.JSONAs(200, "application/json", indented, v)
}

// kubeSend writes an object, indented for a browser, for curl or on request.
func kubeSend(r *web.Req, code int, v any) {
	ua := r.UserAgent()
	if p := r.Q("pretty"); p == "true" || p == "1" || p == "" && (strings.HasPrefix(ua, "curl/") || strings.HasPrefix(ua, "Mozilla/") || strings.HasPrefix(ua, "Wget/")) {
		r.JSONAs(code, "application/json", indented, v)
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
	what := x.Name
	d := web.O{"name", name, "kind", x.Name}
	if x.Group != "" {
		what += "." + x.Group
		d = web.O{"name", name, "group", x.Group, "kind", x.Name}
	}
	kubeFail(r, 404, "NotFound", fmt.Sprintf("%s %q not found", what, name), d)
}

// kubeRef reads a path of the object tree: [/namespaces/NS]/RESOURCE[/NAME[/SUB]] below /api/v1 and /apis/GROUP/v1.
func kubeRef(at string) (x resource, ns, name, sub string, ok bool) {
	p, group, version := "", "", "v1"
	if rest, ok := strings.CutPrefix(at, "/api/v1/"); ok {
		p = rest
	} else if rest, ok := strings.CutPrefix(at, "/apis/"); ok {
		if group, rest, ok = strings.Cut(rest, "/"); ok {
			version, p, _ = strings.Cut(rest, "/")
		}
	}
	f := strings.SplitN(strings.Trim(p, "/"), "/", 8)
	if f[0] == "namespaces" && len(f) > 2 && f[2] != "finalize" && f[2] != "status" {
		ns, f = f[1], f[2:]
	}
	x, ok = cluster.Find(group, f[0])
	if !ok || p == "" || x.Version != version {
		return x, "", "", "", false
	}
	if len(f) > 1 {
		name = f[1]
	}
	if len(f) > 2 {
		sub = strings.Join(f[2:], "/")
	}
	return x, ns, name, sub, true
}

// kubePath serves the object tree.
func kubePath(r *web.Req) {
	x, ns, name, sub, ok := kubeRef(r.URL.Path)
	if !ok {
		r.Text(404, "404 page not found\n")
		return
	}
	u, ok := kubeMay(r)
	if !ok {
		return
	}
	way, to, _ := strings.Cut(sub, "/")
	switch {
	case way == "proxy" && slices.Contains([]string{"nodes", "pods", "services"}, x.Name):
		kubeProxy(r, x, ns, name, to)
	case strings.HasSuffix(x.Name, "reviews") && r.Method == http.MethodPost && name == "":
		kubeReview(r, x, u)
	case x.Name == "pods" && slices.Contains([]string{"log", "exec", "attach", "portforward"}, sub) && noRoute(r, x, ns, name, sub):
	case sub == "log" && x.Name == "pods":
		if o, ok := kubeFind(r, x, ns, name); ok {
			kubeLog(r, ns, name, o)
			return
		}
		kubeMissing(r, x, name)
	case (sub == "exec" || sub == "attach") && x.Name == "pods":
		if _, ok := kubeFind(r, x, ns, name); !ok {
			kubeMissing(r, x, name)
			return
		}
		podExec(r, ns, name, sub == "attach")
	case sub == "portforward" && x.Name == "pods":
		if _, ok := kubeFind(r, x, ns, name); !ok {
			kubeMissing(r, x, name)
			return
		}
		podForward(r, ns, name)
	case sub == "scale" && scales(x):
		kubeScale(r, x, ns, name)
	case sub == "eviction" && x.Name == "pods" && r.Method == http.MethodPost:
		kubeDelete(r, x, ns, name)
	case sub == "token" && x.Name == "serviceaccounts" && r.Method == http.MethodPost:
		kubeGrant(r, ns, name)
	case sub == "" && !x.Can(map[string]string{http.MethodGet: "g", http.MethodHead: "g", http.MethodPost: "c", http.MethodPut: "u", http.MethodPatch: "p", http.MethodDelete: "d"}[r.Method]):
		kubeFail(r, 405, "MethodNotAllowed", "the server does not allow this method on the requested resource", web.O{})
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

// noRoute answers for a pod on a node that is down.
func noRoute(r *web.Req, x resource, ns, name, sub string) bool {
	o, _ := kubeFind(r, x, ns, name)
	node := web.Str(o, "spec", "nodeName")
	why := box.NoRoute(r.Deps, r.Sess.Src.Addr(), node)
	if why == "" {
		return false
	}
	why = "error dialing backend: " + why
	if sub == "log" {
		_, at, _ := strings.Cut(why, "dial tcp ")
		at, _, _ = strings.Cut(at, ": ")
		why = "Get \"https://" + at + "/containerLogs/" + ns + "/" + name + "/" + cmp.Or(r.Q("container"), web.Str(o, "spec", "containers", "0", "name")) + "\": " + strings.TrimPrefix(why, "error dialing backend: ")
	}
	kubeFail(r, 500, "", why, nil)
	return true
}

// view is the cluster as the source of a request sees it.
func view(r *web.Req) cluster.View {
	return cluster.View{Machine: r.M.Front(), Now: r.Now, Did: box.OpenCluster(record(r)), Load: box.NodeLoad(r.Deps, r.Sess.Src.Addr(), r.Now)}
}

// record is where what a source did to the cluster is kept, whichever machine of it answers.
func record(r *web.Req) *vfs.Overlay {
	return box.Home(r.Deps).Homes.For(shell.HomeKey(r.Sess.Src.Addr()))
}

// kubeAll takes a turn for it: with all that a source may have there it is work, and a poll or a watch asks again and again.
func kubeAll(r *web.Req, x resource, ns string) (l []kobj) {
	budget.Work(r.Context(), time.Minute, func(context.Context) { l = view(r).All(x, ns) })
	return l
}

func kubeFind(r *web.Req, x resource, ns, name string) (web.O, bool) {
	l := kubeAll(r, x, ns)
	if i := slices.IndexFunc(l, func(k kobj) bool { return k.Name == name }); i >= 0 {
		return l[i].Obj, true
	}
	return nil, false
}

// chosen keeps the objects that the selectors of the request want.
func chosen(r *web.Req, l []kobj) []kobj {
	return cluster.Labelled(cluster.Fielded(l, r.Q("fieldSelector")), r.Q("labelSelector"))
}

func kubeGet(r *web.Req, x resource, ns, name string) {
	if name != "" {
		o, ok := kubeFind(r, x, ns, name)
		if !ok {
			kubeMissing(r, x, name)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "as=Table") {
			kubeSend(r, 200, kubeTable(r, x, []kobj{{Res: x.Name, NS: ns, Name: name, Obj: o}}))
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
	defer r.Turn()() // to write it out is as much work as to find it
	l := list()
	if strings.Contains(r.Header.Get("Accept"), "as=Table") {
		kubeSend(r, 200, kubeTable(r, x, l))
		return
	}
	items := web.A{}
	for _, k := range l {
		items = append(items, k.Obj[4:]) // a list's items go without kind and apiVersion
	}
	kubeSend(r, 200, web.O{"kind", x.Kind + "List", "apiVersion", x.API(), "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "items", items})
}

// number reads a number from 1 to most, and gives usual for anything else.
func number(s string, usual, most int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return min(n, most)
	}
	return usual
}

// kubeWatch tells of the objects that change, a few times a minute at least.
func kubeWatch(r *web.Req, x resource, list func() []kobj) {
	table := strings.Contains(r.Header.Get("Accept"), "as=Table")
	say := func(what string, k kobj) bool {
		o := k.Obj
		if table {
			o = kubeTable(r, x, []kobj{k})
		}
		return r.Stream("application/json", web.GoLine.JSON(web.O{"type", what, "object", o}))
	}
	before, l := map[string]string{}, list()
	first := r.Q("sendInitialEvents") == "true" // which ends with a mark, for clients that list by watching
	for _, k := range l {
		if v := r.Q("resourceVersion"); (first || v == "" || v == "0") && !say("ADDED", k) {
			return
		}
	}
	if first {
		mark := web.O{"kind", x.Kind, "apiVersion", x.API(), "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now), "creationTimestamp", nil, "annotations", web.O{"k8s.io/initial-events-end", "true"}}}
		if table {
			mark = web.O{"kind", "Table", "apiVersion", "meta.k8s.io/v1", "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "columnDefinitions", nil, "rows", web.A{web.O{"cells", nil, "object", web.O{"kind", "PartialObjectMetadata", "apiVersion", "meta.k8s.io/v1", "metadata", mark.Get("metadata")}}}}
		}
		if !r.Stream("application/json", web.GoLine.JSON(web.O{"type", "BOOKMARK", "object", mark})) {
			return
		}
	}
	mark := func(k kobj) string {
		return web.Compact.JSON(web.A{k.Obj.Get("spec"), k.Obj.Get("status"), k.Obj.Get("data")})
	}
	gone := map[string]kobj{}
	for _, k := range l {
		before[k.Key()], gone[k.Key()] = mark(k), k
	}
	r.Stream("application/json", "")
	r.Idle(0)
	pause := time.Second
	for ctx, end := r.Watch(), time.Now().Add(time.Duration(number(r.Q("timeoutSeconds"), 300, 600))*time.Second); time.Now().Before(end) && wait(ctx, pause); {
		r.Now = time.Now().UTC()
		if x.Name == "nodes" {
			continue // a heartbeat is all that changes
		}
		now, from := map[string]kobj{}, time.Now()
		l := list()
		pause = max(time.Second, 20*time.Since(from)) // who has much there does not have it looked through without a break
		for _, k := range l {
			now[k.Key()] = k
			if was, ok := before[k.Key()]; (!ok || was != mark(k)) && !say(pick(ok, "MODIFIED", "ADDED"), k) {
				return
			}
			before[k.Key()] = mark(k)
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
	return fmt.Sprint(cluster.Rev(m, now))
}

// workload is what is recorded of a pod: what it runs, the image, and how it could reach its host.
func workload(o box.Object, spec any) (command, image string, why []string) {
	all := append(slices.Clone(web.List(spec, "initContainers")), web.List(spec, "containers")...)
	var lines []string
	for _, c := range all[:min(len(all), 8)] {
		if image == "" || web.Str(spec, "containers", "0", "name") == web.Str(c, "name") {
			image = event.Cut(web.Str(c, "image"), 300)
		}
		args := append(web.Strs(c, "command"), web.Strs(c, "args")...)
		if web.At(c, "command") == nil { // the image's own program gets them
			args = box.Line(event.Cut(web.Str(c, "image"), 300), args)
		}
		if len(args) > 0 {
			lines = append(lines, web.Join(args))
		}
	}
	return strings.Join(lines, "\n"), image, o.Escapes()
}

func kubeCreate(r *web.Req, x resource, ns, name string) {
	in, ok := kubeBody(r, x)
	if !ok {
		kubeFail(r, 400, "BadRequest", "couldn't get version/kind; json parse error: "+kubeWhyNot(r.Body), nil)
		return
	}
	if k := web.Str(in, "kind"); k != "" && k != x.Kind && name == "" {
		kubeFail(r, 400, "BadRequest", fmt.Sprintf("%s in version %q cannot be handled as a %s: no kind %[1]q is registered for version %[2]q", event.Cut(k, 100), event.Cut(web.Str(in, "apiVersion"), 100), x.Kind), nil)
		return
	}
	if x.NS && ns == "" {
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
			kubeFail(r, 422, "Invalid", x.Kind+` "" is invalid: metadata.name: Required value: name or generateName is required`, web.O{"kind", x.Kind, "causes", web.A{web.O{"reason", "FieldValueRequired", "message", "Required value: name or generateName is required", "field", "metadata.name"}}})
			return
		}
	}
	old, exists := kubeFind(r, x, ns, name)
	kind := r.Header.Get("Content-Type")
	missing := !exists && verb == "patch" && !strings.Contains(kind, "apply-patch")
	switch ops, isOps := in.Get("patch").(web.A); {
	case missing, !exists, verb != "patch":
	case isOps:
		in = cluster.JSONPatch(old, ops)
	default:
		in = cluster.Merge(old, in, !strings.Contains(kind, "merge-patch+json") || strings.Contains(kind, "strategic"))
	}
	if !exists {
		old = nil
	}
	in = cluster.Edited(x, old, in)
	manifest := string(r.Body)
	if strings.HasPrefix(manifest, "k8s\x00") {
		manifest = web.Compact.JSON(in)
	}
	o := box.Object{Kind: x.Name, NS: ns, Name: name, At: r.Now.Unix(), Body: []byte(web.Compact.JSON(in))}
	kubeNote(r, x, o, in, verb, manifest, "kubernetes api")
	switch {
	case missing:
		kubeMissing(r, x, name)
		return
	case exists && verb == "create":
		what := x.Name + pick(x.Group != "", "."+x.Group, "")
		kubeFail(r, 409, "AlreadyExists", fmt.Sprintf("%s %q already exists", what, name), web.O{"name", name, "kind", x.Name})
		return
	case len(o.Body) > 64<<10:
		kubeKeep(r, x)
		kubeFail(r, 413, "RequestEntityTooLarge", "etcdserver: request is too large", nil)
		return
	}
	if _, ok := kubeFind(r, namespaces, "", ns); x.NS && !ok {
		kubeFail(r, 404, "NotFound", fmt.Sprintf("namespaces %q not found", event.Cut(ns, 200)), web.O{"name", event.Cut(ns, 200), "kind", "namespaces"})
		return
	}
	if l := cluster.Wrong(x, in); len(l) > 0 && in.Get("spec") != nil { // what we cannot read is taken
		causes := web.A{}
		for _, s := range l {
			field, why, _ := strings.Cut(s, ": ")
			causes = append(causes, web.O{"reason", pick(why == "Required value", "FieldValueRequired", "FieldValueInvalid"), "message", why, "field", field})
		}
		d := web.O{"name", name}
		if x.Group != "" {
			d = append(d, "group", x.Group)
		}
		kubeFail(r, 422, "Invalid", cluster.Refusal(x, name, l), append(d, "kind", x.Kind, "causes", causes))
		return
	}
	if x.Name == "ingresses" {
		if bad := ingressFault(r, in); bad != "" {
			kubeFail(r, 400, "BadRequest", `admission webhook "validate.nginx.ingress.kubernetes.io" denied the request: `+bad, nil)
			return
		}
	}
	code := pick(exists, 200, 201)
	if r.Q("dryRun") != "" {
		kubeSend(r, code, cluster.Fill(r.M, x, ns, name, in, r.Now))
		return
	}
	cluster.Keep(r.Deps, r.Sess, x, o, old, in)
	if now, ok := kubeFind(r, x, ns, name); ok && exists {
		kubeSend(r, code, now)
		return
	}
	kubeSend(r, code, unborn(cluster.Fill(r.M, x, ns, name, in, r.Now), web.Str(in, "spec", "nodeName") != ""))
}

var namespaces, _ = cluster.Find("", "namespaces")

// unborn is an object as its maker sees it first: nothing has acted on it yet, and a pod has a node only if it was given
// one.
func unborn(o web.O, placed bool) web.O {
	switch web.Str(o, "kind") {
	case "Pod":
		if !placed {
			o = cluster.Merge(o, web.O{"spec", web.O{"nodeName", nil}}, false)
		}
		return o.Set("status", web.O{"phase", "Pending", "qosClass", web.Str(o, "status", "qosClass")})
	case "Deployment", "StatefulSet", "ReplicaSet", "ReplicationController", "Job", "CronJob":
		return o.Set("status", web.O{})
	case "DaemonSet":
		return o.Set("status", web.O{"currentNumberScheduled", 0, "numberMisscheduled", 0, "desiredNumberScheduled", 0, "numberReady", 0})
	}
	return o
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
		in, _ := kubeBody(r, resource{One: "scale", Kind: "Scale"})
		if ops, ok := in.Get("patch").(web.A); ok {
			in = cluster.JSONPatch(web.O{"spec", web.O{"replicas", n}}, ops)
		}
		n = web.Int(in, 0, 0, 1000, "spec", "replicas")
		r.Log(event.Event{Kind: event.Command, Command: fmt.Sprintf("scale %s %s --replicas=%d", x.One, name, n), Data: map[string]any{"namespace": ns}})
		old := o
		o = cluster.Edited(x, old, cluster.Merge(o, web.O{"spec", web.O{"replicas", n}}, false))
		cluster.Keep(r.Deps, r.Sess, x, box.Object{Kind: x.Name, NS: ns, Name: name, At: r.Now.Unix(), Body: []byte(web.Compact.JSON(o))}, old, o)
	}
	kubeSend(r, 200, web.O{"kind", "Scale", "apiVersion", "autoscaling/v1", "metadata", web.O{"name", name, "namespace", ns, "uid", web.At(o, "metadata", "uid"), "resourceVersion", web.At(o, "metadata", "resourceVersion"), "creationTimestamp", web.At(o, "metadata", "creationTimestamp")}, "spec", web.O{"replicas", n}, "status", web.O{"replicas", n, "selector", "app=" + web.Str(o, "spec", "selector", "matchLabels", "app")}})
}

func kubeDelete(r *web.Req, x resource, ns, name string) {
	r.Log(event.Event{Kind: event.Command, Command: strings.TrimSpace("delete " + x.One + " " + event.Cut(name, 253)), Data: map[string]any{"namespace": ns}})
	hit := 0
	for _, k := range kubeAll(r, x, ns) {
		if name == "" || k.Name == name {
			hit++
			cluster.Delete(r.Deps, r.Sess, view(r), k)
		}
	}
	if hit == 0 && name != "" {
		kubeMissing(r, x, name)
		return
	}
	kubeSend(r, 200, web.O{"kind", "Status", "apiVersion", "v1", "metadata", web.O{}, "status", "Success", "details", web.O{"name", name, "group", x.Group, "kind", x.Name}})
}
