package cloud

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// column is one of a table for kubectl. Those marked wide are shown with -o wide only.
type column struct {
	name string
	wide bool
	cell func(k kobj, age string) any
}

// at is a column that shows a field, or none if it is not set.
func at(name string, path ...string) column {
	return column{name, false, func(k kobj, _ string) any {
		if v := web.At(k.obj, path...); v != nil && v != "" {
			return v
		}
		return "<none>"
	}}
}

// num is at for a number, which is 0 if it is not set.
func num(name string, path ...string) column {
	return column{name, false, func(k kobj, _ string) any { return web.Int(k.obj, 0, 0, 1<<30, path...) }}
}

func (c column) onWide() column { c.wide = true; return c }

var (
	colName = column{"Name", false, func(k kobj, _ string) any { return k.name }}
	colAge  = column{"Age", false, func(_ kobj, age string) any { return age }}
)

// template is the pod that an object makes, or its own.
func template(k kobj) any {
	if s := podSpec(k.obj); s != nil {
		return s
	}
	return web.O{}
}

func images(name, field string) column {
	return column{name, true, func(k kobj, _ string) any {
		var l []string
		for _, c := range web.List(template(k), "containers") {
			l = append(l, web.Str(c, field))
		}
		return strings.Join(l, ",")
	}}
}

// pairs writes labels as "a=b,c=d".
func pairs(v any) string {
	o, _ := v.(web.O)
	var l []string
	for i := 0; i+1 < len(o); i += 2 {
		l = append(l, fmt.Sprint(o[i], "=", o[i+1]))
	}
	slices.Sort(l)
	return pick(len(l) == 0, "<none>", strings.Join(l, ","))
}

var colSelector = column{"Selector", true, func(k kobj, _ string) any {
	if m := web.At(k.obj, "spec", "selector", "matchLabels"); m != nil {
		return pairs(m)
	}
	return pairs(web.At(k.obj, "spec", "selector"))
}}

func of(name, sub string, n, m []string) column {
	return column{name, false, func(k kobj, _ string) any {
		return fmt.Sprintf("%d/%d", web.Int(k.obj, 0, 0, 1<<30, n...), web.Int(k.obj, pick(sub == "", 0, 1), 0, 1<<30, m...))
	}}
}

func columns(name string) []column {
	pod := []column{images("Containers", "name"), images("Images", "image"), colSelector}
	switch name {
	case "pods":
		return []column{colName, {"Ready", false, func(k kobj, _ string) any {
			up, l := 0, web.List(k.obj, "status", "containerStatuses")
			for _, c := range l {
				if web.Bool(c, "ready") {
					up++
				}
			}
			return fmt.Sprintf("%d/%d", up, len(l))
		}}, {"Status", false, func(k kobj, _ string) any {
			c := web.At(k.obj, "status", "containerStatuses", "0")
			if w := web.Str(c, "state", "waiting", "reason") + web.Str(c, "state", "terminated", "reason"); w != "" {
				return w
			}
			return web.Str(k.obj, "status", "phase")
		}}, num("Restarts", "status", "containerStatuses", "0", "restartCount"), colAge, at("IP", "status", "podIP").onWide(), at("Node", "spec", "nodeName").onWide(), at("Nominated Node", "status", "nominatedNodeName").onWide(), at("Readiness Gates", "none").onWide()}
	case "nodes":
		return []column{colName, {"Status", false, func(k kobj, _ string) any {
			return pick(web.Bool(k.obj, "spec", "unschedulable"), "Ready,SchedulingDisabled", "Ready")
		}}, {"Roles", false, func(k kobj, _ string) any {
			var l []string
			o, _ := web.At(k.obj, "metadata", "labels").(web.O)
			for i := 0; i+1 < len(o); i += 2 {
				if s, ok := strings.CutPrefix(fmt.Sprint(o[i]), "node-role.kubernetes.io/"); ok {
					l = append(l, s)
				}
			}
			return pick(len(l) == 0, "<none>", strings.Join(l, ","))
		}}, colAge, at("Version", "status", "nodeInfo", "kubeletVersion"), at("Internal-IP", "status", "addresses", "0", "address").onWide(), at("External-IP", "none").onWide(), at("OS-Image", "status", "nodeInfo", "osImage").onWide(), at("Kernel-Version", "status", "nodeInfo", "kernelVersion").onWide(), at("Container-Runtime", "status", "nodeInfo", "containerRuntimeVersion").onWide()}
	case "deployments":
		return append([]column{colName, of("Ready", "1", []string{"status", "readyReplicas"}, []string{"spec", "replicas"}), num("Up-to-date", "status", "updatedReplicas"), num("Available", "status", "availableReplicas"), colAge}, pod...)
	case "daemonsets":
		return append([]column{colName, num("Desired", "status", "desiredNumberScheduled"), num("Current", "status", "currentNumberScheduled"), num("Ready", "status", "numberReady"), num("Up-to-date", "status", "updatedNumberScheduled"), num("Available", "status", "numberAvailable"),
			{"Node Selector", false, func(k kobj, _ string) any { return pairs(web.At(template(k), "nodeSelector")) }}, colAge}, pod...)
	case "statefulsets":
		return append([]column{colName, of("Ready", "1", []string{"status", "readyReplicas"}, []string{"spec", "replicas"}), colAge}, pod[:2]...)
	case "replicasets", "replicationcontrollers":
		return append([]column{colName, num("Desired", "spec", "replicas"), num("Current", "status", "replicas"), num("Ready", "status", "readyReplicas"), colAge}, pod...)
	case "jobs":
		return append([]column{colName, {"Status", false, func(k kobj, _ string) any {
			return pick(web.Int(k.obj, 0, 0, 1000, "status", "succeeded") > 0, "Complete", pick(web.Int(k.obj, 0, 0, 1000, "status", "failed") > 0, "Failed", "Running"))
		}}, of("Completions", "1", []string{"status", "succeeded"}, []string{"spec", "completions"}), {"Duration", false, func(k kobj, age string) any {
			a, err := time.Parse(time.RFC3339, web.Str(k.obj, "status", "startTime"))
			z, err2 := time.Parse(time.RFC3339, web.Str(k.obj, "status", "completionTime"))
			if err != nil || err2 != nil {
				return age
			}
			return kubeAge(z.Sub(a))
		}}, colAge}, pod...)
	case "cronjobs":
		return append([]column{colName, at("Schedule", "spec", "schedule"), at("Timezone", "spec", "timeZone"), {"Suspend", false, func(k kobj, _ string) any { return pick(web.Bool(k.obj, "spec", "suspend"), "True", "False") }},
			num("Active", "status", "none"), at("Last Schedule", "status", "none"), colAge}, pod...)
	case "services":
		return []column{colName, at("Type", "spec", "type"), at("Cluster-IP", "spec", "clusterIP"), {"External-IP", false, func(k kobj, _ string) any {
			if l := web.Strs(k.obj, "spec", "externalIPs"); len(l) > 0 {
				return strings.Join(l, ",")
			}
			return pick(web.Str(k.obj, "spec", "type") == "LoadBalancer", "<pending>", "<none>")
		}}, {"Port(s)", false, func(k kobj, _ string) any {
			var l []string
			for _, p := range web.List(k.obj, "spec", "ports") {
				node := web.Int(p, 0, 0, 65535, "nodePort")
				l = append(l, fmt.Sprintf("%d%s/%s", web.Int(p, 0, 0, 65535, "port"), pick(node > 0, fmt.Sprint(":", node), ""), pick(web.Str(p, "protocol") == "", "TCP", web.Str(p, "protocol"))))
			}
			return pick(len(l) == 0, "<none>", strings.Join(l, ","))
		}}, colAge, colSelector}
	case "configmaps", "secrets":
		data := column{"Data", false, func(k kobj, _ string) any { d, _ := web.At(k.obj, "data").(web.O); return len(d) / 2 }}
		if name == "secrets" {
			return []column{colName, at("Type", "type"), data, colAge}
		}
		return []column{colName, data, colAge}
	case "serviceaccounts":
		return []column{colName, {"Secrets", false, func(k kobj, _ string) any { return len(web.List(k.obj, "secrets")) }}, colAge}
	case "namespaces":
		return []column{colName, {"Status", false, func(kobj, string) any { return "Active" }}, colAge}
	case "clusterrolebindings", "rolebindings":
		l := []column{colName, {"Role", false, func(k kobj, _ string) any {
			return web.Str(k.obj, "roleRef", "kind") + "/" + web.Str(k.obj, "roleRef", "name")
		}}, colAge}
		for _, s := range [][2]string{{"Users", "User"}, {"Groups", "Group"}, {"ServiceAccounts", "ServiceAccount"}} {
			l = append(l, column{s[0], true, func(k kobj, _ string) any {
				var out []string
				for _, x := range web.List(k.obj, "subjects") {
					if web.Str(x, "kind") == s[1] {
						out = append(out, pick(s[1] == "ServiceAccount", web.Str(x, "namespace")+"/", "")+web.Str(x, "name"))
					}
				}
				return strings.Join(out, ", ")
			}})
		}
		return l
	case "clusterroles", "roles":
		return []column{colName, at("Created At", "metadata", "creationTimestamp")}
	case "leases":
		return []column{colName, at("Holder", "spec", "holderIdentity"), colAge}
	case "networkpolicies":
		return []column{colName, {"Pod-Selector", false, func(k kobj, _ string) any { return pairs(web.At(k.obj, "spec", "podSelector", "matchLabels")) }}, colAge}
	case "ingresses":
		return []column{colName, at("Class", "spec", "ingressClassName"), {"Hosts", false, func(k kobj, _ string) any {
			var l []string
			for _, x := range web.List(k.obj, "spec", "rules") {
				l = append(l, web.Str(x, "host"))
			}
			return pick(len(l) == 0, "*", strings.Join(l, ","))
		}}, {"Address", false, func(kobj, string) any { return "" }}, {"Ports", false, func(k kobj, _ string) any { return pick(web.List(k.obj, "spec", "tls") != nil, "80, 443", "80") }}, colAge}
	}
	return []column{colName, colAge}
}

// kubeAge words a time as kubectl does.
func kubeAge(d time.Duration) string {
	s, m, h := int(d.Seconds()), int(d.Minutes()), int(d.Hours())
	two := func(a int, x string, b int, y string) string {
		return fmt.Sprintf("%d%s", a, x) + pick(b > 0, fmt.Sprintf("%d%s", b, y), "")
	}
	switch {
	case s < 0:
		return "0s"
	case s < 120:
		return fmt.Sprintf("%ds", s)
	case m < 10:
		return two(m, "m", s%60, "s")
	case m < 180:
		return fmt.Sprintf("%dm", m)
	case h < 8:
		return two(h, "h", m%60, "m")
	case h < 48:
		return fmt.Sprintf("%dh", h)
	case h < 192:
		return two(h/24, "d", h%24, "h")
	case h < 24*365*2:
		return fmt.Sprintf("%dd", h/24)
	}
	return two(h/24/365, "y", h/24%365, "d")
}

// kubeTable is what kubectl asks for: rows for a terminal.
func kubeTable(r *web.Req, x resource, l []kobj) web.O {
	cols := columns(x.name)
	defs, rows := web.A{}, web.A{}
	for _, c := range cols {
		kind := "string"
		if len(l) > 0 {
			if _, ok := c.cell(l[0], "").(int); ok {
				kind = "integer"
			}
		}
		defs = append(defs, web.O{"name", c.name, "type", kind, "format", pick(c.name == "Name", "name", ""), "description", "", "priority", pick(c.wide, 1, 0)})
	}
	for _, k := range l {
		made, _ := time.Parse(time.RFC3339, web.Str(k.obj, "metadata", "creationTimestamp"))
		age, cells := kubeAge(r.Now.Sub(made)), web.A{}
		for _, c := range cols {
			cells = append(cells, c.cell(k, age))
		}
		rows = append(rows, web.O{"cells", cells, "object", web.O{"kind", "PartialObjectMetadata", "apiVersion", "meta.k8s.io/v1", "metadata", web.At(k.obj, "metadata")}})
	}
	return web.O{"kind", "Table", "apiVersion", "meta.k8s.io/v1", "metadata", web.O{"resourceVersion", kubeRev(r.M, r.Now)}, "columnDefinitions", defs, "rows", rows}
}
