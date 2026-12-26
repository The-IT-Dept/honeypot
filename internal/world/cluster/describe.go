package cluster

import (
	"cmp"
	"encoding/base64"
	"fmt"
	"slices"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// page is what kubectl describe prints: lines whose parts are held apart by tabs, below a number of indents.
type page struct{ w *tabwriter.Writer }

func (p page) put(level int, f string, a ...any) {
	_, _ = fmt.Fprintf(p.w, strings.Repeat("  ", level)+f, a...)
}

// each writes a list with a name before the first, the others below it.
func (p page) each(name string, l []string) {
	if len(l) == 0 {
		l = []string{"<none>"}
	}
	for i, s := range l {
		p.put(0, "%s\t%s\n", pick(i == 0, name+":", ""), s)
	}
}

func listed(v any, mid string) (l []string) {
	o, _ := v.(web.O)
	for i := 0; i+1 < len(o); i += 2 {
		if s := fmt.Sprint(o[i], mid, o[i+1]); !strings.HasPrefix(s, "kubectl.kubernetes.io/last-applied") {
			l = append(l, s)
		}
	}
	slices.Sort(l)
	return l
}

func stamp(v string) string {
	at, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return v
	}
	return at.UTC().Format(time.RFC1123Z)
}

func orNone(s string) string { return cmp.Or(s, "<none>") }

// Describe is what kubectl describe says of an object.
func (v View) Describe(k Obj) string {
	var b strings.Builder
	p := page{tabwriter.NewWriter(&b, 0, 8, 2, ' ', 0)}
	str := func(path ...string) string { return web.Str(k.Obj, path...) }
	num := func(path ...string) int { return web.Int(k.Obj, 0, 0, 1<<30, path...) }
	p.put(0, "Name:\t%s\n", k.Name)
	if k.NS != "" {
		p.put(0, "Namespace:\t%s\n", k.NS)
	}
	labels := func() {
		p.each("Labels", listed(web.At(k.Obj, "metadata", "labels"), "="))
	}
	notes := func() { p.each("Annotations", listed(web.At(k.Obj, "metadata", "annotations"), ": ")) }
	made := func() { p.put(0, "CreationTimestamp:\t%s\n", stamp(str("metadata", "creationTimestamp"))) }
	selector := orNone(strings.TrimPrefix(pairs(cmp.Or(web.At(k.Obj, "spec", "selector", "matchLabels"), web.At(k.Obj, "spec", "selector"))), "<none>"))
	template := func() {
		t := web.At(k.Obj, "spec", "template")
		p.put(0, "Pod Template:\n")
		p.put(1, "Labels:\t%s\n", strings.Join(append(listed(web.At(t, "metadata", "labels"), "="), pick(web.At(t, "metadata", "labels") == nil, "<none>", ""))[:max(1, len(listed(web.At(t, "metadata", "labels"), "=")))], "\n  \t"))
		p.containers(1, web.At(t, "spec"), nil)
		p.volumes(1, web.At(t, "spec"))
		p.put(1, "Node-Selectors:\t%s\n", pairs(web.At(t, "spec", "nodeSelector")))
		p.tolerations(1, web.List(t, "spec", "tolerations"))
	}
	events := true
	switch k.Res {
	case "pods":
		p.put(0, "Priority:\t%d\nService Account:\t%s\nNode:\t%s/%s\nStart Time:\t%s\n", num("spec", "priority"), str("spec", "serviceAccountName"), str("spec", "nodeName"), str("status", "hostIP"), stamp(str("status", "startTime")))
		labels()
		notes()
		phase := str("status", "phase")
		if at, err := time.Parse(time.RFC3339, str("metadata", "deletionTimestamp")); err == nil {
			phase = "Terminating (lasts " + Age(max(0, v.Now.Sub(at))) + ")\nTermination Grace Period:\t30s"
		}
		p.put(0, "Status:\t%s\nIP:\t%s\nIPs:\n", phase, str("status", "podIP"))
		p.put(1, "IP:\t%s\n", str("status", "podIP"))
		if r := web.At(k.Obj, "metadata", "ownerReferences", "0"); r != nil {
			p.put(0, "Controlled By:\t%s/%s\n", web.Str(r, "kind"), web.Str(r, "name"))
		}
		p.containers(0, web.At(k.Obj, "spec"), web.List(k.Obj, "status", "containerStatuses"))
		p.put(0, "Conditions:\n")
		p.put(1, "Type\tStatus\n")
		for _, c := range web.List(k.Obj, "status", "conditions") {
			p.put(1, "%s \t%s \n", web.Str(c, "type"), web.Str(c, "status"))
		}
		p.volumes(0, web.At(k.Obj, "spec"))
		p.put(0, "QoS Class:\t%s\nNode-Selectors:\t%s\n", str("status", "qosClass"), pairs(web.At(k.Obj, "spec", "nodeSelector")))
		p.tolerations(0, web.List(k.Obj, "spec", "tolerations"))
	case "deployments":
		made()
		labels()
		notes()
		p.put(0, "Selector:\t%s\nReplicas:\t%d desired | %d updated | %d total | %d available | %d unavailable\nStrategyType:\t%s\nMinReadySeconds:\t%d\n", selector, num("spec", "replicas"), num("status", "updatedReplicas"), num("status", "replicas"), num("status", "availableReplicas"), num("status", "unavailableReplicas"), str("spec", "strategy", "type"), num("spec", "minReadySeconds"))
		if r := web.At(k.Obj, "spec", "strategy", "rollingUpdate"); r != nil {
			p.put(0, "RollingUpdateStrategy:\t%v max unavailable, %v max surge\n", web.At(r, "maxUnavailable"), web.At(r, "maxSurge"))
		}
		template()
	case "daemonsets":
		p.put(0, "Selector:\t%s\nNode-Selector:\t%s\n", selector, pairs(web.At(k.Obj, "spec", "template", "spec", "nodeSelector")))
		labels()
		p.each("Annotations", append([]string{fmt.Sprint("deprecated.daemonset.template.generation: ", num("metadata", "generation"))}, listed(web.At(k.Obj, "metadata", "annotations"), ": ")...))
		n := num("status", "desiredNumberScheduled")
		p.put(0, "Desired Number of Nodes Scheduled: %d\nCurrent Number of Nodes Scheduled: %d\nNumber of Nodes Scheduled with Up-to-date Pods: %d\nNumber of Nodes Scheduled with Available Pods: %d\nNumber of Nodes Misscheduled: 0\nPods Status:\t%d Running / %d Waiting / 0 Succeeded / 0 Failed\n", n, n, n, num("status", "numberAvailable"), num("status", "numberReady"), n-num("status", "numberReady"))
		template()
	case "replicasets", "statefulsets", "replicationcontrollers", "jobs":
		p.put(0, "Selector:\t%s\n", selector)
		labels()
		notes()
		if r := web.At(k.Obj, "metadata", "ownerReferences", "0"); r != nil {
			p.put(0, "Controlled By:\t%s/%s\n", web.Str(r, "kind"), web.Str(r, "name"))
		}
		if k.Res == "jobs" {
			p.put(0, "Parallelism:\t%d\nCompletions:\t%d\nCompletion Mode:\t%s\nSuspend:\t%v\nBackoff Limit:\t%d\nStart Time:\t%s\n", num("spec", "parallelism"), num("spec", "completions"), str("spec", "completionMode"), web.Bool(k.Obj, "spec", "suspend"), num("spec", "backoffLimit"), stamp(str("status", "startTime")))
			if at := str("status", "completionTime"); at != "" {
				p.put(0, "Completed At:\t%s\nDuration:\t%s\n", stamp(at), Columns("jobs")[3].Cell(k, v.Now))
			}
			p.put(0, "Pods Statuses:\t%d Active (%d Ready) / %d Succeeded / %d Failed\n", num("status", "active"), num("status", "ready"), num("status", "succeeded"), num("status", "failed"))
		} else {
			p.put(0, "Replicas:\t%d current / %d desired\nPods Status:\t%d Running / %d Waiting / 0 Succeeded / 0 Failed\n", num("status", "replicas"), num("spec", "replicas"), num("status", "readyReplicas"), num("spec", "replicas")-num("status", "readyReplicas"))
		}
		template()
	case "nodes":
		p.put(0, "Roles:\t%s\n", Columns("nodes")[2].Cell(k, v.Now))
		labels()
		notes()
		made()
		var taints []string
		for _, t := range web.List(k.Obj, "spec", "taints") {
			taints = append(taints, web.Str(t, "key")+pick(web.Str(t, "value") == "", "", "="+web.Str(t, "value"))+":"+web.Str(t, "effect"))
		}
		p.each("Taints", taints)
		p.put(0, "Unschedulable:\t%v\nLease:\n", web.Bool(k.Obj, "spec", "unschedulable"))
		renewed := v.Now.Add(-4 * time.Second)
		if o := v.outage(k.Name); v.Now.Before(o.up) {
			renewed = o.down.Add(-3 * time.Second)
		}
		p.put(1, "HolderIdentity:\t%s\n  AcquireTime:\t<unset>\n  RenewTime:\t%s\n", k.Name, renewed.UTC().Format(time.RFC1123Z))
		p.put(0, "Conditions:\n  Type\tStatus\tLastHeartbeatTime\tLastTransitionTime\tReason\tMessage\n  ----\t------\t-----------------\t------------------\t------\t-------\n")
		for _, c := range web.List(k.Obj, "status", "conditions") {
			p.put(1, "%s \t%s \t%s \t%s \t%s \t%s\n", web.Str(c, "type"), web.Str(c, "status"), stamp(web.Str(c, "lastHeartbeatTime")), stamp(web.Str(c, "lastTransitionTime")), web.Str(c, "reason"), web.Str(c, "message"))
		}
		p.put(0, "Addresses:\n")
		for _, a := range web.List(k.Obj, "status", "addresses") {
			p.put(1, "%s:\t%s\n", web.Str(a, "type"), web.Str(a, "address"))
		}
		for _, n := range []string{"capacity", "allocatable"} {
			p.put(0, "%s:\n", strings.ToUpper(n[:1])+n[1:])
			for _, s := range listed(web.At(k.Obj, "status", n), ":\t") {
				p.put(1, "%s\n", s)
			}
		}
		p.put(0, "System Info:\n")
		for _, x := range [][2]string{{"Machine ID", "machineID"}, {"System UUID", "systemUUID"}, {"Boot ID", "bootID"}, {"Kernel Version", "kernelVersion"}, {"OS Image", "osImage"}, {"Operating System", "operatingSystem"}, {"Architecture", "architecture"}, {"Container Runtime Version", "containerRuntimeVersion"}, {"Kubelet Version", "kubeletVersion"}, {"Kube-Proxy Version", "kubeProxyVersion"}} {
			p.put(1, "%s:\t%s\n", x[0], str("status", "nodeInfo", x[1]))
		}
		p.put(0, "PodCIDR:\t%s\nPodCIDRs:\t%[1]s\n", str("spec", "podCIDR"))
		pods, _ := Find("", "pods")
		on := slices.DeleteFunc(v.All(pods, ""), func(x Obj) bool { return web.Str(x.Obj, "spec", "nodeName") != k.Name })
		p.put(0, "Non-terminated Pods:\t(%d in total)\n  Namespace\tName\t\tAge\n  ---------\t----\t\t---\n", len(on))
		for _, x := range on {
			p.put(1, "%s\t%s\t\t%s\n", x.NS, x.Name, since(x.Obj, v.Now, "metadata", "creationTimestamp"))
		}
	case "secrets", "configmaps":
		labels()
		notes()
		data, _ := k.Obj.Get("data").(web.O)
		if k.Res == "secrets" {
			p.put(0, "\nType:\t%s\n", str("type"))
		}
		p.put(0, "\nData\n====\n")
		for i := 0; i+1 < len(data); i += 2 {
			s := fmt.Sprint(data[i+1])
			if k.Res == "secrets" {
				raw, _ := base64.StdEncoding.DecodeString(s)
				p.put(0, "%s:\t%d bytes\n", data[i], len(raw))
			} else {
				p.put(0, "%s:\n----\n%s\n\n", data[i], s)
			}
		}
		if events = k.Res == "configmaps"; events {
			p.put(0, "\nBinaryData\n====\n\n")
		}
	case "services":
		labels()
		notes()
		p.put(0, "Selector:\t%s\nType:\t%s\nIP Family Policy:\t%s\nIP Families:\t%s\nIP:\t%s\nIPs:\t%[5]s\n", selector, str("spec", "type"), str("spec", "ipFamilyPolicy"), strings.Join(web.Strs(k.Obj, "spec", "ipFamilies"), ","), str("spec", "clusterIP"))
		behind := "<none>"
		for _, e := range v.endpoints(k.NS) {
			if e.Name == k.Name {
				behind = fmt.Sprint(Columns("endpoints")[1].Cell(e, v.Now))
			}
		}
		for _, x := range web.List(k.Obj, "spec", "ports") {
			p.put(0, "Port:\t%s\t%d/%s\nTargetPort:\t%v/%[3]s\n", cmp.Or(web.Str(x, "name"), "<unset>"), web.Int(x, 0, 0, 65535, "port"), web.Str(x, "protocol"), web.At(x, "targetPort"))
			p.put(0, "Endpoints:\t%s\n", behind)
		}
		p.put(0, "Session Affinity:\t%s\nInternal Traffic Policy:\t%s\n", str("spec", "sessionAffinity"), str("spec", "internalTrafficPolicy"))
	case "namespaces":
		labels()
		notes()
		p.put(0, "Status:\t%s\n\nNo resource quota.\n\nNo LimitRange resource.\n", str("status", "phase"))
		events = false
	case "clusterrolebindings", "rolebindings":
		labels()
		notes()
		p.put(0, "Role:\n  Kind:\t%s\n  Name:\t%s\nSubjects:\n  Kind\tName\tNamespace\n  ----\t----\t---------\n", str("roleRef", "kind"), str("roleRef", "name"))
		for _, s := range web.List(k.Obj, "subjects") {
			p.put(1, "%s\t%s\t%s\n", web.Str(s, "kind"), web.Str(s, "name"), web.Str(s, "namespace"))
		}
		events = false
	case "clusterroles", "roles":
		labels()
		notes()
		p.put(0, "PolicyRule:\n  Resources\tNon-Resource URLs\tResource Names\tVerbs\n  ---------\t-----------------\t--------------\t-----\n")
		for _, r := range web.List(k.Obj, "rules") {
			group := cmp.Or(append(web.Strs(r, "apiGroups"), "")[0], "")
			for _, s := range web.Strs(r, "resources") {
				p.put(1, "%s\t[]\t[%s]\t[%s]\n", pick(group == "", s, s+"."+group), strings.Join(web.Strs(r, "resourceNames"), " "), strings.Join(web.Strs(r, "verbs"), " "))
			}
			if l := web.Strs(r, "nonResourceURLs"); len(l) > 0 {
				p.put(1, "\t[%s]\t[]\t[%s]\n", strings.Join(l, " "), strings.Join(web.Strs(r, "verbs"), " "))
			}
		}
		events = false
	default:
		labels()
		notes()
		if k.Res == "serviceaccounts" {
			p.put(0, "Image pull secrets:\t<none>\nMountable secrets:\t<none>\nTokens:\t<none>\n")
		}
	}
	if events {
		p.events(slices.DeleteFunc(v.events(k.NS), func(e Obj) bool {
			return web.Str(e.Obj, "involvedObject", "uid") != str("metadata", "uid")
		}), v.Now)
	}
	_ = p.w.Flush()
	return b.String()
}

func (p page) events(l []Obj, now time.Time) {
	if len(l) == 0 {
		p.put(0, "Events:\t<none>\n")
		return
	}
	_ = p.w.Flush()
	p.put(0, "Events:\n  Type\tReason\tAge\tFrom\tMessage\n  ----\t------\t----\t----\t-------\n")
	slices.SortStableFunc(l, func(a, b Obj) int {
		return cmp.Compare(web.Str(a.Obj, "firstTimestamp"), web.Str(b.Obj, "firstTimestamp"))
	})
	for _, e := range l {
		age := since(e.Obj, now, "lastTimestamp")
		if n := web.Int(e.Obj, 1, 0, 1<<30, "count"); n > 1 {
			age += fmt.Sprintf(" (x%d over %s)", n, since(e.Obj, now, "firstTimestamp"))
		}
		p.put(1, "%s\t%s\t%s\t%s\t%s\n", web.Str(e.Obj, "type"), web.Str(e.Obj, "reason"), age, web.Str(e.Obj, "source", "component"), web.Str(e.Obj, "message"))
	}
}

func (p page) tolerations(level int, l []any) {
	if len(l) == 0 {
		p.put(level, "Tolerations:\t<none>\n")
	}
	for i, t := range l {
		s := web.Str(t, "key") + pick(web.Str(t, "value") == "", "", "="+web.Str(t, "value")) + pick(web.Str(t, "effect") == "", "", ":"+web.Str(t, "effect"))
		if web.Str(t, "operator") == "Exists" {
			s += pick(s == "", "op=Exists", " op=Exists")
		}
		if n := web.Int(t, 0, 0, 1<<30, "tolerationSeconds"); n > 0 {
			s += fmt.Sprintf(" for %ds", n)
		}
		p.put(level, "%s\t%s\n", pick(i == 0, "Tolerations:", ""), s)
	}
}

func (p page) volumes(level int, spec any) {
	l := web.List(spec, "volumes")
	if len(l) == 0 {
		p.put(level, "Volumes:\t<none>\n")
		return
	}
	p.put(level, "Volumes:\n")
	for _, x := range l {
		p.put(level+1, "%s:\n", web.Str(x, "name"))
		switch {
		case web.At(x, "hostPath") != nil:
			p.put(level+2, "Type:\tHostPath (bare host directory volume)\n")
			p.put(level+2, "Path:\t%s\n", web.Str(x, "hostPath", "path"))
			p.put(level+2, "HostPathType:\t%s\n", web.Str(x, "hostPath", "type"))
		case web.At(x, "configMap") != nil:
			p.put(level+2, "Type:\tConfigMap (a volume populated by a ConfigMap)\n")
			p.put(level+2, "Name:\t%s\n", web.Str(x, "configMap", "name"))
			p.put(level+2, "Optional:\tfalse\n")
		default:
			p.put(level+2, "Type:\tEmptyDir (a temporary directory that shares a pod's lifetime)\n")
			p.put(level+2, "Medium:\t\n")
			p.put(level+2, "SizeLimit:\t<unset>\n")
		}
	}
}

func (p page) containers(level int, spec any, now []any) {
	p.put(level, "Containers:\n")
	pad := strings.Repeat(" ", level)
	for i, c := range web.List(spec, "containers") {
		p.put(level, pad+pick(level > 0, "", "  ")+"%s:\n", web.Str(c, "name"))
		in := func(deep int, f string, a ...any) { p.put(level+deep, pad+pick(level > 0, "", "  ")+f, a...) }
		var st any
		if i < len(now) {
			st = now[i]
			in(1, "Container ID:\t%s\n", web.Str(st, "containerID"))
		}
		in(1, "Image:\t%s\n", web.Str(c, "image"))
		if st != nil {
			in(1, "Image ID:\t%s\n", web.Str(st, "imageID"))
		}
		port, host := "<none>", "<none>"
		if x := web.At(c, "ports", "0"); x != nil {
			port, host = fmt.Sprintf("%v/%s", web.At(x, "containerPort"), cmp.Or(web.Str(x, "protocol"), "TCP")), fmt.Sprintf("%d/%s", web.Int(x, 0, 0, 65535, "hostPort"), cmp.Or(web.Str(x, "protocol"), "TCP"))
		}
		in(1, "Port:\t%s\n", port)
		in(1, "Host Port:\t%s\n", host)
		for _, f := range []string{"command", "args"} {
			if l := web.Strs(c, f); len(l) > 0 {
				in(1, "%s:\n", strings.ToUpper(f[:1])+f[1:])
				for _, s := range l {
					in(2, "%s\n", strings.ReplaceAll(s, "\n", "\n      "))
				}
			}
		}
		for _, f := range [][2]string{{"State", "state"}, {"Last State", "lastState"}} {
			o, _ := web.At(st, f[1]).(web.O)
			if len(o) < 2 {
				continue
			}
			s := fmt.Sprint(o[0])
			in(1, "%s:\t%s\n", f[0], strings.ToUpper(s[:1])+s[1:])
			for _, x := range [][2]string{{"Reason", "reason"}, {"Exit Code", "exitCode"}, {"Started", "startedAt"}, {"Finished", "finishedAt"}} {
				if y := web.At(o[1], x[1]); y != nil {
					in(2, "%s:\t%s\n", x[0], stamp(fmt.Sprint(y)))
				}
			}
		}
		if st != nil {
			in(1, "Ready:\t%s\n", pick(web.Bool(st, "ready"), "True", "False"))
			in(1, "Restart Count:\t%d\n", web.Int(st, 0, 0, 1<<30, "restartCount"))
		}
		for _, f := range []string{"limits", "requests"} {
			if l := listed(web.At(c, "resources", f), ":\t"); len(l) > 0 {
				in(1, "%s:\n", strings.ToUpper(f[:1])+f[1:])
				for _, s := range l {
					in(2, "%s\n", s)
				}
			}
		}
		if env := web.List(c, "env"); len(env) == 0 {
			in(1, "Environment:\t<none>\n")
		} else {
			in(1, "Environment:\n")
			for _, e := range env {
				s := web.Str(e, "value")
				if r := web.At(e, "valueFrom", "secretKeyRef"); r != nil {
					s = fmt.Sprintf("<set to the key '%s' in secret '%s'>\tOptional: false", web.Str(r, "key"), web.Str(r, "name"))
				}
				in(2, "%s:\t%s\n", web.Str(e, "name"), s)
			}
		}
		if l := web.List(c, "volumeMounts"); len(l) == 0 {
			in(1, "Mounts:\t<none>\n")
		} else {
			in(1, "Mounts:\n")
			for _, m := range l {
				in(2, "%s from %s (%s)\n", web.Str(m, "mountPath"), web.Str(m, "name"), pick(web.Bool(m, "readOnly"), "ro", "rw"))
			}
		}
	}
}
