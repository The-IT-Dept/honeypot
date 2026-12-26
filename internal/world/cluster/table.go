package cluster

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Column is one of a table for kubectl. Those that are Wide are shown with -o wide only.
type Column struct {
	Name string
	Wide bool
	Cell func(k Obj, now time.Time) any
}

// at is a column that shows a field, or none if it is not set.
func at(name string, path ...string) Column {
	return Column{name, false, func(k Obj, _ time.Time) any {
		if v := web.At(k.Obj, path...); v != nil && v != "" {
			return v
		}
		return "<none>"
	}}
}

// plain is at for a field that is empty if it is not set.
func plain(name string, path ...string) Column {
	return Column{name, false, func(k Obj, _ time.Time) any { return web.Str(k.Obj, path...) }}
}

// num is at for a number, which is 0 if it is not set.
func num(name string, path ...string) Column {
	return Column{name, false, func(k Obj, _ time.Time) any { return web.Int(k.Obj, 0, 0, 1<<30, path...) }}
}

func (c Column) onWide() Column { c.Wide = true; return c }

var (
	colName = Column{"Name", false, func(k Obj, _ time.Time) any { return k.Name }}
	colAge  = Column{"Age", false, func(k Obj, now time.Time) any { return since(k.Obj, now, "metadata", "creationTimestamp") }}
)

// since is the age of a time in an object.
func since(o web.O, now time.Time, path ...string) string {
	at, err := time.Parse(time.RFC3339, web.Str(o, path...))
	if err != nil {
		return "<unknown>"
	}
	return Age(now.Sub(at))
}

// template is the pod that an object makes, or its own.
func template(k Obj) any {
	if s := PodSpec(k.Obj); s != nil {
		return s
	}
	return web.O{}
}

func images(name, field string) Column {
	return Column{name, true, func(k Obj, _ time.Time) any {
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

var colSelector = Column{"Selector", true, func(k Obj, _ time.Time) any {
	if m := web.At(k.Obj, "spec", "selector", "matchLabels"); m != nil {
		return pairs(m)
	}
	return pairs(web.At(k.Obj, "spec", "selector"))
}}

func of(name, sub string, n, m []string) Column {
	return Column{name, false, func(k Obj, _ time.Time) any {
		return fmt.Sprintf("%d/%d", web.Int(k.Obj, 0, 0, 1<<30, n...), web.Int(k.Obj, pick(sub == "", 0, 1), 0, 1<<30, m...))
	}}
}

// Columns are those of the table of a kind.
func Columns(name string) []Column {
	pod := []Column{images("Containers", "name"), images("Images", "image"), colSelector}
	switch name {
	case "pods":
		return []Column{colName, {"Ready", false, func(k Obj, _ time.Time) any {
			up, l := 0, web.List(k.Obj, "status", "containerStatuses")
			for _, c := range l {
				if web.Bool(c, "ready") {
					up++
				}
			}
			return fmt.Sprintf("%d/%d", up, len(l))
		}}, {"Status", false, func(k Obj, _ time.Time) any {
			if web.Str(k.Obj, "metadata", "deletionTimestamp") != "" {
				return "Terminating"
			}
			c := web.At(k.Obj, "status", "containerStatuses", "0")
			if w := web.Str(c, "state", "waiting", "reason") + web.Str(c, "state", "terminated", "reason"); w != "" {
				return w
			}
			return web.Str(k.Obj, "status", "phase")
		}}, {"Restarts", false, func(k Obj, now time.Time) any {
			c := web.At(k.Obj, "status", "containerStatuses", "0")
			n := fmt.Sprint(web.Int(c, 0, 0, 1<<30, "restartCount"))
			if last, ok := web.At(c, "lastState").(web.O); ok && len(last) > 0 {
				n += " (" + since(last, now, "terminated", "finishedAt") + " ago)"
			}
			return n
		}}, colAge, at("IP", "status", "podIP").onWide(), at("Node", "spec", "nodeName").onWide(), at("Nominated Node", "status", "nominatedNodeName").onWide(), at("Readiness Gates", "none").onWide()}
	case "nodes":
		version := at("Version", "status", "nodeInfo", "kubeletVersion")
		return []Column{colName, {"Status", false, func(k Obj, _ time.Time) any {
			s := "Unknown"
			for _, c := range web.List(k.Obj, "status", "conditions") {
				if web.Str(c, "type") == "Ready" {
					s = pick(web.Str(c, "status") == "True", "Ready", "NotReady")
				}
			}
			return s + pick(web.Bool(k.Obj, "spec", "unschedulable"), ",SchedulingDisabled", "")
		}}, {"Roles", false, func(k Obj, _ time.Time) any {
			var l []string
			o, _ := web.At(k.Obj, "metadata", "labels").(web.O)
			for i := 0; i+1 < len(o); i += 2 {
				if s, ok := strings.CutPrefix(fmt.Sprint(o[i]), "node-role.kubernetes.io/"); ok {
					l = append(l, s)
				}
			}
			return pick(len(l) == 0, "<none>", strings.Join(l, ","))
		}}, colAge, version, at("Internal-IP", "status", "addresses", "0", "address").onWide(), at("External-IP", "none").onWide(), at("OS-Image", "status", "nodeInfo", "osImage").onWide(), at("Kernel-Version", "status", "nodeInfo", "kernelVersion").onWide(), at("Container-Runtime", "status", "nodeInfo", "containerRuntimeVersion").onWide()}
	case "deployments":
		return append([]Column{colName, of("Ready", "1", []string{"status", "readyReplicas"}, []string{"spec", "replicas"}), num("Up-to-date", "status", "updatedReplicas"), num("Available", "status", "availableReplicas"), colAge}, pod...)
	case "daemonsets":
		return append([]Column{colName, num("Desired", "status", "desiredNumberScheduled"), num("Current", "status", "currentNumberScheduled"), num("Ready", "status", "numberReady"), num("Up-to-date", "status", "updatedNumberScheduled"), num("Available", "status", "numberAvailable"),
			{"Node Selector", false, func(k Obj, _ time.Time) any { return pairs(web.At(template(k), "nodeSelector")) }}, colAge}, pod...)
	case "statefulsets":
		return append([]Column{colName, of("Ready", "1", []string{"status", "readyReplicas"}, []string{"spec", "replicas"}), colAge}, pod[:2]...)
	case "replicasets", "replicationcontrollers":
		return append([]Column{colName, num("Desired", "spec", "replicas"), num("Current", "status", "replicas"), num("Ready", "status", "readyReplicas"), colAge}, pod...)
	case "jobs":
		return append([]Column{colName, {"Status", false, func(k Obj, _ time.Time) any {
			return pick(web.Int(k.Obj, 0, 0, 1000, "status", "succeeded") > 0, "Complete", pick(web.Int(k.Obj, 0, 0, 1000, "status", "failed") > 0, "Failed", "Running"))
		}}, of("Completions", "1", []string{"status", "succeeded"}, []string{"spec", "completions"}), {"Duration", false, func(k Obj, now time.Time) any {
			a, err := time.Parse(time.RFC3339, web.Str(k.Obj, "status", "startTime"))
			z, err2 := time.Parse(time.RFC3339, web.Str(k.Obj, "status", "completionTime"))
			if err != nil {
				return ""
			}
			if err2 != nil {
				z = now
			}
			return Age(z.Sub(a))
		}}, colAge}, pod...)
	case "cronjobs":
		return append([]Column{colName, at("Schedule", "spec", "schedule"), at("Timezone", "spec", "timeZone"), {"Suspend", false, func(k Obj, _ time.Time) any { return pick(web.Bool(k.Obj, "spec", "suspend"), "True", "False") }},
			{"Active", false, func(k Obj, _ time.Time) any { return len(web.List(k.Obj, "status", "active")) }}, at("Last Schedule", "status", "none"), colAge}, pod...)
	case "services":
		return []Column{colName, at("Type", "spec", "type"), at("Cluster-IP", "spec", "clusterIP"), {"External-IP", false, func(k Obj, _ time.Time) any {
			if l := web.Strs(k.Obj, "spec", "externalIPs"); len(l) > 0 {
				return strings.Join(l, ",")
			}
			return pick(web.Str(k.Obj, "spec", "type") == "LoadBalancer", "<pending>", "<none>")
		}}, {"Port(s)", false, func(k Obj, _ time.Time) any {
			var l []string
			for _, p := range web.List(k.Obj, "spec", "ports") {
				node := web.Int(p, 0, 0, 65535, "nodePort")
				l = append(l, fmt.Sprintf("%d%s/%s", web.Int(p, 0, 0, 65535, "port"), pick(node > 0, fmt.Sprint(":", node), ""), pick(web.Str(p, "protocol") == "", "TCP", web.Str(p, "protocol"))))
			}
			return pick(len(l) == 0, "<none>", strings.Join(l, ","))
		}}, colAge, colSelector}
	case "configmaps", "secrets":
		data := Column{"Data", false, func(k Obj, _ time.Time) any { d, _ := web.At(k.Obj, "data").(web.O); return len(d) / 2 }}
		if name == "secrets" {
			return []Column{colName, at("Type", "type"), data, colAge}
		}
		return []Column{colName, data, colAge}
	case "serviceaccounts":
		return []Column{colName, {"Secrets", false, func(k Obj, _ time.Time) any { return len(web.List(k.Obj, "secrets")) }}, colAge}
	case "namespaces":
		return []Column{colName, {"Status", false, func(Obj, time.Time) any { return "Active" }}, colAge}
	case "clusterrolebindings", "rolebindings":
		l := []Column{colName, {"Role", false, func(k Obj, _ time.Time) any {
			return web.Str(k.Obj, "roleRef", "kind") + "/" + web.Str(k.Obj, "roleRef", "name")
		}}, colAge}
		for _, s := range [][2]string{{"Users", "User"}, {"Groups", "Group"}, {"ServiceAccounts", "ServiceAccount"}} {
			l = append(l, Column{s[0], true, func(k Obj, _ time.Time) any {
				var out []string
				for _, x := range web.List(k.Obj, "subjects") {
					if web.Str(x, "kind") == s[1] {
						out = append(out, pick(s[1] == "ServiceAccount", web.Str(x, "namespace")+"/", "")+web.Str(x, "name"))
					}
				}
				return strings.Join(out, ", ")
			}})
		}
		return l
	case "clusterroles", "roles":
		return []Column{colName, at("Created At", "metadata", "creationTimestamp")}
	case "endpoints":
		return []Column{colName, {"Endpoints", false, func(k Obj, _ time.Time) any {
			var l []string
			more := 0
			for _, s := range web.List(k.Obj, "subsets") {
				for _, p := range web.List(s, "ports") {
					for _, a := range web.List(s, "addresses") {
						if len(l) == 3 {
							more++
						} else {
							l = append(l, fmt.Sprint(web.Str(a, "ip"), ":", web.At(p, "port")))
						}
					}
				}
			}
			return pick(len(l) == 0, "<none>", strings.Join(l, ",")) + pick(more > 0, fmt.Sprintf(" + %d more...", more), "")
		}}, colAge}
	case "events":
		return []Column{{"Last Seen", false, func(k Obj, now time.Time) any { return since(k.Obj, now, "lastTimestamp") }}, at("Type", "type"), at("Reason", "reason"), {"Object", false, func(k Obj, _ time.Time) any {
			return strings.ToLower(web.Str(k.Obj, "involvedObject", "kind")) + "/" + web.Str(k.Obj, "involvedObject", "name")
		}}, plain("Subobject", "involvedObject", "fieldPath").onWide(), {"Source", true, func(k Obj, _ time.Time) any {
			return web.Str(k.Obj, "source", "component") + pick(web.Str(k.Obj, "source", "host") == "", "", ", "+web.Str(k.Obj, "source", "host"))
		}}, plain("Message", "message"), {"First Seen", true, func(k Obj, now time.Time) any { return since(k.Obj, now, "firstTimestamp") }}, num("Count", "count").onWide(), {"Name", true, colName.Cell}}
	case "componentstatuses":
		return []Column{colName, {"Status", false, func(Obj, time.Time) any { return "Healthy" }}, {"Message", false, func(k Obj, _ time.Time) any { return web.Str(k.Obj, "conditions", "0", "message") }}, plain("Error", "none")}
	case "priorityclasses":
		return []Column{colName, num("Value", "value"), {"Global-Default", false, func(k Obj, _ time.Time) any { return web.Bool(k.Obj, "globalDefault") }}, colAge, at("PreemptionPolicy", "preemptionPolicy")}
	case "apiservices":
		return []Column{colName, {"Service", false, func(k Obj, _ time.Time) any {
			if s := web.At(k.Obj, "spec", "service"); s != nil {
				return web.Str(s, "namespace") + "/" + web.Str(s, "name")
			}
			return "Local"
		}}, {"Available", false, func(k Obj, _ time.Time) any { return web.Str(k.Obj, "status", "conditions", "0", "status") }}, colAge}
	case "workflows":
		return []Column{colName, at("Status", "status", "phase"), colAge, at("Message", "status", "message")}
	case "ingressclasses":
		return []Column{colName, at("Controller", "spec", "controller"), {"Parameters", false, func(Obj, time.Time) any { return "<none>" }}, colAge}
	case "validatingwebhookconfigurations", "mutatingwebhookconfigurations":
		return []Column{colName, {"Webhooks", false, func(k Obj, _ time.Time) any { return len(web.List(k.Obj, "webhooks")) }}, colAge}
	case "customresourcedefinitions":
		return []Column{colName, at("Created At", "metadata", "creationTimestamp")}
	case "servicecidrs":
		return []Column{colName, {"CIDRs", false, func(k Obj, _ time.Time) any { return strings.Join(web.Strs(k.Obj, "spec", "cidrs"), ",") }}, colAge}
	case "leases":
		return []Column{colName, at("Holder", "spec", "holderIdentity"), colAge}
	case "networkpolicies":
		return []Column{colName, {"Pod-Selector", false, func(k Obj, _ time.Time) any { return pairs(web.At(k.Obj, "spec", "podSelector", "matchLabels")) }}, colAge}
	case "ingresses":
		return []Column{colName, at("Class", "spec", "ingressClassName"), {"Hosts", false, func(k Obj, _ time.Time) any {
			var l []string
			for _, x := range web.List(k.Obj, "spec", "rules") {
				l = append(l, web.Str(x, "host"))
			}
			return pick(len(l) == 0, "*", strings.Join(l, ","))
		}}, {"Address", false, func(Obj, time.Time) any { return "" }}, {"Ports", false, func(k Obj, _ time.Time) any { return pick(web.List(k.Obj, "spec", "tls") != nil, "80, 443", "80") }}, colAge}
	}
	return []Column{colName, colAge}
}

// Age words a time as kubectl does.
func Age(d time.Duration) string {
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
