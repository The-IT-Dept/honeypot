package cluster

import (
	"cmp"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

// View is the cluster at a moment, with what the source did to it.
type View struct {
	Machine *identity.Machine
	Now     time.Time
	Did     box.Cluster
	Load    func(*identity.Machine) float64 // of a node, as the source left it
}

// All lists the objects of a kind in a namespace, or in all if ns is empty: the cluster's own and those that the source
// made here or with kubectl, in the order in which etcd keeps them.
func (v View) All(x Resource, ns string) (l []Obj) {
	m, c := v.Machine, v.Did
	if x.Group == Measured {
		return v.usage(x, ns)
	}
	switch x.Name {
	case "endpoints":
		return v.endpoints(ns)
	case "events":
		return v.events(ns)
	}
	made := map[string]bool{}
	for _, o := range c.Made {
		made[o.Key()] = true
	}
	owned := sync.OnceValue(v.owned)
	base := Base(m, v.Now, x)
	for _, k := range base {
		if (ns == "" || k.NS == ns) && !made[k.Key()] && !v.gone(k, made) {
			l = append(l, k)
		}
	}
	for _, o := range c.Made {
		if x.Name == "replicasets" && o.Kind == "deployments" && (ns == "" || o.NS == ns) {
			if k, ok := v.setOf(o, owned); ok {
				l = append(l, k)
			}
		}
		if o.Kind != x.Name || ns != "" && o.NS != ns {
			continue
		}
		b, _ := web.Parse(o.Body)
		in, _ := b.(web.O)
		k := Obj{x.Name, o.NS, o.Name, Fill(m, x, o.NS, o.Name, in, time.Unix(o.At, 0))}
		if x.Name == "nodes" { // a change to a node is none of its state
			if i := slices.IndexFunc(base, func(b Obj) bool { return b.Name == o.Name }); i >= 0 {
				k.Obj = append(Merge(k.Obj, web.O{"status", nil}, false), "status", base[i].Obj.Get("status"))
			}
		}
		if x.Name == "pods" {
			ended(k.Obj, o, v.Now)
		}
		if v.progress(k.Obj, o, owned); x.Name == "workflows" {
			k.Obj = v.withStatus(k.Obj, o, owned()[o.Key()])
		}
		l = append(l, k)
	}
	slices.SortStableFunc(l, func(a, b Obj) int { return cmp.Compare(a.NS+"/"+a.Name, b.NS+"/"+b.Name) })
	if len(c.Boots) > 0 {
		for i := range l {
			v.restarted(&l[i])
		}
	}
	return l
}

// graceful is how long a node may be silent before the control plane says so.
const graceful = 50 * time.Second

// restarted tells of a node that the source restarted, and of what ran there, since then.
func (v View) restarted(k *Obj) {
	node := k.Name
	if k.Res == "pods" {
		node = web.Str(k.Obj, "spec", "nodeName")
	} else if k.Res != "nodes" {
		return
	}
	n, at := world.NodeOf(v.Machine, node), v.Did.Boots[node]
	if n == nil || at[1] == 0 {
		return
	}
	down, up := time.Unix(at[0], 0), time.Unix(at[1], 0).Add(box.ServesAfter)
	st, _ := k.Obj.Get("status").(web.O)
	back := !v.Now.Before(up)
	stamp := up.UTC().Format(time.RFC3339)
	if k.Res == "nodes" {
		if silent := down.Add(graceful); !back && !v.Now.Before(silent) {
			for _, c := range web.List(st, "conditions") {
				if c, ok := c.(web.O); ok {
					c.Set("status", "Unknown").Set("lastHeartbeatTime", down.UTC().Format(time.RFC3339)).Set("lastTransitionTime", silent.UTC().Format(time.RFC3339)).Set("reason", "NodeStatusUnknown").Set("message", "Kubelet stopped posting node status.")
				}
			}
		} else if back {
			for _, c := range web.List(st, "conditions") {
				if c, ok := c.(web.O); ok {
					c.Set("lastTransitionTime", stamp)
				}
			}
			if in, ok := st.Get("nodeInfo").(web.O); ok {
				in.Set("bootID", world.Sysctls(n.StartedAgain(time.Unix(at[1], 0)))["kernel.random.boot_id"])
			}
		}
		return
	}
	if begun, _ := time.Parse(time.RFC3339, web.Str(st, "startTime")); !back || !begun.Before(down) {
		return
	}
	for _, c := range web.List(st, "containerStatuses") {
		c, ok := c.(web.O)
		if !ok || web.At(c, "state", "running") == nil {
			continue
		}
		c.Set("restartCount", web.Int(c, 0, 0, 1000, "restartCount")+1).Set("lastState", web.O{"terminated", web.O{"exitCode", 255, "reason", "Unknown", "startedAt", web.Str(c, "state", "running", "startedAt"), "finishedAt", stamp}}).
			Set("state", web.O{"running", web.O{"startedAt", stamp}})
	}
}

// gone reports whether the source deleted one of the cluster's own objects, its namespace, or what made it, or whether
// what made it was changed so that it has others now.
func (v View) gone(k Obj, made map[string]bool) bool {
	ref := web.At(k.Obj, "metadata", "ownerReferences", "0")
	by := strings.ToLower(web.Str(ref, "kind")) + "s/" + k.NS + "/" + web.Str(ref, "name")
	up := "deployments/" + k.NS + "/"
	if i := strings.LastIndexByte(by, '-'); i > 0 && strings.HasPrefix(by, "replicasets/") {
		up = "deployments" + by[len("replicasets"):i]
	}
	return made[by] || made[up] || slices.ContainsFunc(v.Did.Gone, func(s string) bool {
		return s == k.Key() || s == by || s == up || k.NS != "" && s == "namespaces//"+k.NS
	})
}

// Get is one object.
func (v View) Get(x Resource, ns, name string) (web.O, bool) {
	for _, k := range v.All(x, ns) {
		if k.Name == name {
			return k.Obj, true
		}
	}
	return nil, false
}

// owned are the pods of what the source made, by the key of that.
func (v View) owned() map[string][]box.Object {
	l := map[string][]box.Object{}
	for _, p := range v.Did.Made {
		if by := p.Owner(); by != "" {
			l[by] = append(l[by], p)
		}
	}
	return l
}

// setOf is the replica set of a deployment that the source made. Its pods know its name.
func (v View) setOf(d box.Object, owned func() map[string][]box.Object) (Obj, bool) {
	x, _ := Find("apps", "replicasets")
	for _, p := range owned()[d.Key()] {
		b, _ := web.Parse(p.Body)
		ref := web.At(b, "metadata", "ownerReferences", "0")
		if n := web.Str(ref, "name"); p.Kind == "pods" && p.NS == d.NS && web.Str(ref, "kind") == "ReplicaSet" && strings.HasPrefix(n, d.Name+"-") && !strings.Contains(n[len(d.Name)+1:], "-") {
			in, _ := web.Parse(d.Body)
			o, _ := in.(web.O)
			o = slices.Clone(o).Set("metadata", web.O{"labels", web.At(in, "spec", "template", "metadata", "labels"), "annotations", web.O{Revision, cmp.Or(web.Str(in, "metadata", "annotations", Revision), "1")}, "ownerReferences", web.A{web.O{"apiVersion", "apps/v1", "kind", "Deployment", "name", d.Name, "uid", v.Machine.Seed.UUID("kube/uid/" + d.Key()), "controller", true, "blockOwnerDeletion", true}}})
			o = Fill(v.Machine, x, d.NS, n, o, time.Unix(d.At, 0))
			v.progress(o, d, owned)
			return Obj{x.Name, d.NS, n, o}, true
		}
	}
	return Obj{}, false
}

// progress puts into the status of what makes pods how many of them are up.
func (v View) progress(o web.O, of box.Object, owned func() map[string][]box.Object) {
	if !slices.Contains([]string{"deployments", "statefulsets", "replicasets", "replicationcontrollers", "daemonsets", "jobs"}, of.Kind) {
		return
	}
	st, _ := o.Get("status").(web.O)
	up, all, done, begun := 0, 0, int64(0), time.Unix(of.At, 0).UTC().Format(time.RFC3339)
	for _, p := range owned()[of.Key()] {
		if all++; p.Done == 0 {
			up++
		} else if p.Exit == 0 {
			done = p.Done
		}
	}
	if up == all && of.Kind != "jobs" {
		return
	}
	switch of.Kind {
	case "deployments", "statefulsets", "replicasets", "replicationcontrollers":
		n := web.Int(o, 1, 0, 1000, "spec", "replicas") // more than a few of them are not kept one by one
		st = st.Set("readyReplicas", max(0, n-all+up)).Set("availableReplicas", max(0, n-all+up)).Set("unavailableReplicas", min(n, all-up))
	case "daemonsets":
		n := web.Int(st, 6, 0, 1000, "desiredNumberScheduled")
		st = st.Set("numberReady", max(0, n-all+up)).Set("numberAvailable", max(0, n-all+up)).Set("numberUnavailable", min(n, all-up))
	case "jobs":
		if st = (web.O{"startTime", begun}); done > 0 {
			at := time.Unix(done, 0).UTC().Format(time.RFC3339)
			st = append(st, "completionTime", at, "succeeded", 1, "ready", 0, "conditions", web.A{web.O{"type", "SuccessCriteriaMet", "status", "True", "lastProbeTime", at, "lastTransitionTime", at, "reason", "CompletionsReached", "message", "Reached expected number of succeeded pods"}, web.O{"type", "Complete", "status", "True", "lastProbeTime", at, "lastTransitionTime", at, "reason", "CompletionsReached", "message", "Reached expected number of succeeded pods"}})
		} else {
			st = append(st, "active", 1, "ready", up)
			if up < all {
				st = append(st, "failed", all-up)
			}
		}
	default:
		return
	}
	o.Set("status", st)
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

// Rev is the version of the cluster's data at a moment: every change anywhere makes one more.
func Rev(m *identity.Machine, now time.Time) int64 {
	return 240 + max(0, int64(now.Truncate(time.Second).Sub(born(m)).Seconds()*(1.6+float64(m.Seed.Int("kube/revision", 1000))/700)))
}

// counted are the kinds whose objects have a generation: those with a specification that something acts on.
var counted = strings.Fields("pods deployments daemonsets statefulsets replicasets replicationcontrollers jobs cronjobs ingresses networkpolicies poddisruptionbudgets priorityclasses flowschemas prioritylevelconfigurations customresourcedefinitions resourceclaims resourceslices validatingwebhookconfigurations mutatingwebhookconfigurations validatingadmissionpolicies validatingadmissionpolicybindings csidrivers ingressclasses certificatesigningrequests")

// Revision is the annotation with the number of the template that a deployment runs.
const Revision = "deployment.kubernetes.io/revision"

// usual sets the fields of o that are not there. It changes o.
func usual(o web.O, kv ...any) web.O {
	for i := 0; i+1 < len(kv); i += 2 {
		if v := o.Get(kv[i].(string)); v == nil || v == "" { //nolint:forcetypeassert // all are written below
			o = o.Set(kv[i].(string), kv[i+1]) //nolint:forcetypeassert // as above
		}
	}
	return o
}

// podUsual is the specification of a pod, or of a template for one, with what the server puts in.
func podUsual(in any, restart string) web.O {
	spec, _ := in.(web.O)
	spec = usual(slices.Clone(spec), "restartPolicy", restart, "terminationGracePeriodSeconds", 30, "dnsPolicy", "ClusterFirst", "securityContext", web.O{}, "schedulerName", "default-scheduler") // kubectl debug trips over the absence of a securityContext
	return spec.Set("containers", filled(web.List(spec, "containers")))
}

// Fill gives an object the fields that the server adds.
func Fill(m *identity.Machine, x Resource, ns, name string, in web.O, at time.Time) web.O {
	meta := web.O{"name", name}
	if ns != "" {
		meta = append(meta, "namespace", ns)
	}
	rev, generation := fmt.Sprint(Rev(m, at)), web.Int(in, 1, 1, 1<<30, "metadata", "generation")
	if t, err := time.Parse(time.RFC3339, web.Str(in, "metadata", "creationTimestamp")); err == nil { // it was changed since
		at = t
	}
	meta = append(meta, "uid", m.Seed.UUID("kube/uid/"+x.Name+"/"+ns+"/"+name), "resourceVersion", rev)
	if slices.Contains(counted, x.Name) {
		meta = append(meta, "generation", generation)
	}
	meta = append(meta, "creationTimestamp", at.UTC().Format(time.RFC3339))
	given, _ := web.At(in, "metadata").(web.O)
	for i := 0; i+1 < len(given); i += 2 {
		if k, _ := given[i].(string); k == "labels" || k == "annotations" || k == "ownerReferences" || k == "generateName" || k == "finalizers" {
			meta = append(meta, k, given[i+1])
		}
	}
	o := web.O{"kind", x.Kind, "apiVersion", x.API(), "metadata", meta}
	for i := 0; i+1 < len(in); i += 2 {
		if k, _ := in[i].(string); k != "kind" && k != "apiVersion" && k != "metadata" && k != "status" {
			o = append(o, k, in[i+1])
		}
	}
	spec, _ := o.Get("spec").(web.O)
	spec = slices.Clone(spec)
	template := func(spec web.O, restart string) web.O {
		t, _ := spec.Get("template").(web.O)
		return spec.Set("template", usual(slices.Clone(t), "metadata", web.O{}).Set("spec", podUsual(t.Get("spec"), restart)))
	}
	switch x.Name {
	case "pods":
		h := world.Host{Name: m.Hostname, IP: m.PrivateIP} // the scheduler likes this node
		if i := slices.IndexFunc(Nodes(m), func(x world.Host) bool { return x.Name == web.Str(spec, "nodeName") }); i >= 0 {
			h = Nodes(m)[i]
		}
		account := cmp.Or(web.Str(spec, "serviceAccountName"), web.Str(spec, "serviceAccount"), "default")
		spec = usual(podUsual(spec, "Always"), "serviceAccountName", account, "serviceAccount", account, "enableServiceLinks", true, "preemptionPolicy", "PreemptLowerPriority", "priority", 0).Set("nodeName", h.Name)
		var tolerations web.A
		for _, k := range []string{"not-ready", "unreachable"} {
			tolerations = append(tolerations, web.O{"key", "node.kubernetes.io/" + k, "operator", "Exists", "effect", "NoExecute", "tolerationSeconds", 300})
		}
		o = o.Set("spec", withToken(m, name, spec).Set("tolerations", append(slices.Clone(web.List(spec, "tolerations")), tolerations...)))
		o = append(o, "status", podStatus(m, name, h, at, o))
	case "deployments", "statefulsets", "replicasets", "replicationcontrollers":
		n := web.Int(o, 1, 0, 1000, "spec", "replicas")
		spec = template(spec.Set("replicas", n), "Always")
		switch x.Name {
		case "deployments":
			notes, _ := meta.Get("annotations").(web.O)
			o = o.Set("metadata", meta.Set("annotations", usual(slices.Clone(notes), Revision, "1")))
			spec = usual(spec, "strategy", web.O{"type", "RollingUpdate", "rollingUpdate", web.O{"maxUnavailable", "25%", "maxSurge", "25%"}}, "revisionHistoryLimit", 10, "progressDeadlineSeconds", 600)
		case "statefulsets":
			spec = usual(spec, "podManagementPolicy", "OrderedReady", "updateStrategy", web.O{"type", "RollingUpdate", "rollingUpdate", web.O{"partition", 0}}, "revisionHistoryLimit", 10)
		}
		o = append(o.Set("spec", spec), "status", web.O{"observedGeneration", generation, "replicas", n, "updatedReplicas", n, "readyReplicas", n, "availableReplicas", n})
	case "daemonsets":
		n := len(box.Places(m, json.RawMessage(web.Compact.JSON(web.At(spec, "template", "spec")))))
		spec = usual(template(spec, "Always"), "updateStrategy", web.O{"type", "RollingUpdate", "rollingUpdate", web.O{"maxUnavailable", 1, "maxSurge", 0}}, "revisionHistoryLimit", 10)
		o = append(o.Set("spec", spec), "status", web.O{"currentNumberScheduled", n, "numberMisscheduled", 0, "desiredNumberScheduled", n, "numberReady", n, "observedGeneration", generation, "updatedNumberScheduled", n, "numberAvailable", n})
	case "services":
		if web.Str(spec, "clusterIP") == "" && web.Str(spec, "type") != "ExternalName" {
			spec = spec.Set("clusterIP", box.ServiceAddress(m, ns, name))
		}
		if ip := web.Str(spec, "clusterIP"); ip != "" {
			spec = spec.Set("clusterIPs", web.A{ip})
		}
		var ports web.A
		for _, p := range web.List(spec, "ports") {
			p, _ := p.(web.O)
			p = usual(slices.Clone(p), "protocol", "TCP")
			if ports = append(ports, usual(p, "targetPort", p.Get("port"))); web.Str(spec, "type") == "NodePort" || web.Str(spec, "type") == "LoadBalancer" {
				ports[len(ports)-1] = usual(p, "nodePort", 30000+m.Seed.Int(fmt.Sprint("svc/port", ns, name, p.Get("port")), 2768))
			}
		}
		if ports != nil {
			spec = spec.Set("ports", ports)
		}
		spec = usual(spec, "type", "ClusterIP", "sessionAffinity", "None", "ipFamilies", web.A{"IPv4"}, "ipFamilyPolicy", "SingleStack", "internalTrafficPolicy", "Cluster")
		o = append(o.Set("spec", spec), "status", web.O{"loadBalancer", web.O{}})
	case "secrets":
		if web.Str(o, "type") == "" {
			o = o.Set("type", "Opaque")
		}
		plain, _ := o.Get("stringData").(web.O)
		data, _ := o.Get("data").(web.O)
		if account := web.Str(meta, "annotations", "kubernetes.io/service-account.name"); web.Str(o, "type") == "kubernetes.io/service-account-token" && account != "" && data == nil { // the control plane writes the token into it
			o = o.Set("data", tokenData(m, ns, account, name))
			data, _ = o.Get("data").(web.O)
			notes, _ := meta.Get("annotations").(web.O)
			o = o.Set("metadata", meta.Set("annotations", slices.Clone(notes).Set("kubernetes.io/service-account.uid", world.AccountUID(m, ns, account))))
		}
		for i := 0; i+1 < len(plain); i += 2 {
			k, _ := plain[i].(string)
			data = slices.Clone(data).Set(k, base64.StdEncoding.EncodeToString([]byte(fmt.Sprint(plain[i+1]))))
		}
		if plain != nil {
			o = Merge(o.Set("data", data), web.O{"stringData", nil}, false)
		}
	case "namespaces":
		labels, _ := meta.Get("labels").(web.O)
		o = append(o.Set("metadata", meta.Set("labels", slices.Clone(labels).Set("kubernetes.io/metadata.name", name))).Set("spec", usual(spec, "finalizers", web.A{"kubernetes"})), "status", web.O{"phase", "Active"})
	case "nodes":
		o = append(o, "status", web.O{"daemonEndpoints", web.O{"kubeletEndpoint", web.O{"Port", 0}}, "nodeInfo", web.O{"machineID", "", "systemUUID", "", "bootID", "", "kernelVersion", "", "osImage", "", "containerRuntimeVersion", "", "kubeletVersion", "", "kubeProxyVersion", "", "operatingSystem", "", "architecture", ""}})
	case "jobs":
		o = append(o.Set("spec", usual(template(spec, "Never"), "parallelism", 1, "completions", 1, "backoffLimit", 6, "completionMode", "NonIndexed", "suspend", false, "podReplacementPolicy", "TerminatingOrFailed")), "status", web.O{})
	case "cronjobs":
		o = append(o.Set("spec", usual(spec, "concurrencyPolicy", "Allow", "suspend", false, "successfulJobsHistoryLimit", 3, "failedJobsHistoryLimit", 1)), "status", web.O{})
	}
	return o
}

// withToken mounts the token of a pod's service account in its containers, as the server does for every pod.
func withToken(m *identity.Machine, name string, spec web.O) web.O {
	if spec.Get("automountServiceAccountToken") == false {
		return spec
	}
	for _, v := range web.List(spec, "volumes") {
		if strings.HasPrefix(web.Str(v, "name"), "kube-api-access-") {
			return spec
		}
	}
	const at = "/var/run/secrets/kubernetes.io/serviceaccount"
	vol := "kube-api-access-" + world.PodHash(m, "volume/"+name, 5)
	for _, k := range []string{"containers", "initContainers"} {
		l := web.A{}
		for _, c := range web.List(spec, k) {
			o, _ := c.(web.O)
			o = slices.Clone(o)
			l = append(l, o.Set("volumeMounts", append(slices.Clone(web.List(o, "volumeMounts")), web.O{"name", vol, "readOnly", true, "mountPath", at})))
		}
		if len(l) > 0 {
			spec = spec.Set(k, l)
		}
	}
	key := func(k string) web.A { return web.A{web.O{"key", k, "path", k}} }
	return spec.Set("volumes", append(slices.Clone(web.List(spec, "volumes")), web.O{"name", vol, "projected", web.O{"sources", web.A{web.O{"serviceAccountToken", web.O{"expirationSeconds", 3607, "path", "token"}}, web.O{"configMap", web.O{"name", "kube-root-ca.crt", "items", key("ca.crt")}},
		web.O{"downwardAPI", web.O{"items", web.A{web.O{"path", "namespace", "fieldRef", web.O{"apiVersion", "v1", "fieldPath", "metadata.namespace"}}}}}}, "defaultMode", 420}}))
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
	begun, t := at.UTC().Format(time.RFC3339), at.Add(time.Second).UTC().Format(time.RFC3339)
	conds, cs := web.A{}, web.A{}
	for _, c := range []string{"Initialized", "Ready", "ContainersReady", "PodScheduled"} {
		conds = append(conds, web.O{"type", c, "status", "True", "lastProbeTime", nil, "lastTransitionTime", t})
	}
	for i, c := range web.List(o, "spec", "containers") {
		img := web.Str(c, "image")
		cs = append(cs, web.O{"name", web.Str(c, "name"), "state", web.O{"running", web.O{"startedAt", t}}, "lastState", web.O{}, "ready", true, "restartCount", 0, "image", imageName(img), "imageID", imageID(img), "containerID", "containerd://" + m.Seed.Hex("kube/container/"+name+pick(i == 0, "", web.Str(c, "name")), 64), "started", true})
	}
	eph := web.A{}
	for _, c := range web.List(o, "spec", "ephemeralContainers") {
		img := web.Str(c, "image")
		eph = append(eph, web.O{"name", web.Str(c, "name"), "state", web.O{"running", web.O{"startedAt", t}}, "lastState", web.O{}, "ready", false, "restartCount", 0, "image", imageName(img), "imageID", imageID(img), "containerID", "containerd://" + m.Seed.Hex("kube/container/"+name+web.Str(c, "name"), 64)})
	}
	return web.O{"phase", "Running", "ephemeralContainerStatuses", eph, "conditions", conds, "hostIP", h.IP.String(), "podIP", ip, "podIPs", web.A{web.O{"ip", ip}}, "startTime", begun, "containerStatuses", cs, "qosClass", quality(web.List(o, "spec", "containers"))}
}

// imageName is an image's whole name.
func imageName(name string) string {
	repo, tag := box.SplitImage(name)
	if strings.Contains(name, "@") {
		return name
	}
	return registered(repo) + ":" + tag
}

// quality is the class of a pod by what its containers ask for: none but the processor and memory count.
func quality(l []any) string {
	any, all := false, len(l) > 0
	for _, c := range l {
		for _, k := range []string{"cpu", "memory"} {
			ask, most := web.At(c, "resources", "requests", k), web.At(c, "resources", "limits", k)
			any = any || ask != nil || most != nil
			all = all && most != nil && (ask == nil || ask == most)
		}
	}
	return pick(all, "Guaranteed", pick(any, "Burstable", "BestEffort"))
}

// PodSpec finds the pod in an object: its own, or the template of what makes pods.
func PodSpec(o any) any {
	for _, p := range [][]string{{"spec", "jobTemplate", "spec", "template", "spec"}, {"spec", "template", "spec"}, {"spec"}} {
		if s := web.At(o, p...); web.List(s, "containers") != nil {
			return s
		}
	}
	return nil
}

// imageID is what a pod's status says of the image that it runs.
func imageID(name string) string {
	repo, tag := box.SplitImage(name)
	return registered(repo) + "@sha256:" + world.PublishedImage(repo, tag).Digest
}

// registered is an image's name with that of its registry, as containerd has it.
func registered(name string) string {
	host, _, ok := strings.Cut(name, "/")
	switch {
	case !ok:
		return "docker.io/library/" + name
	case !strings.ContainsAny(host, ".:") && host != "localhost":
		return "docker.io/" + name
	}
	return name
}

// Merge puts a patch over an object, as a merge patch does: null takes a field away. With strategic, the elements of
// a list that have names are matched by them instead of replacing the list.
func Merge(old any, patch web.O, strategic bool) web.O {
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
			v = Merge(o.Get(k), p, strategic)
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
			was[i] = Merge(was[i], p, true)
		}
	}
	return was
}
