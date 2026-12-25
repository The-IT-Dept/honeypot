package cluster

import (
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Wrong lists what the server refuses in an object that makes pods, as its messages have it.
func Wrong(x Resource, in web.O) (l []string) {
	at := []string{"spec"}
	switch x.Name {
	case "pods":
	case "jobs", "replicationcontrollers":
		at = []string{"spec", "template", "spec"}
	case "cronjobs":
		at = []string{"spec", "jobTemplate", "spec", "template", "spec"}
	case "deployments", "daemonsets", "statefulsets", "replicasets":
		at = []string{"spec", "template", "spec"}
		want, _ := web.At(in, "spec", "selector", "matchLabels").(web.O)
		some := len(want) > 0 || len(web.List(in, "spec", "selector", "matchExpressions")) > 0
		if !some {
			l = append(l, "spec.selector: Required value")
		}
		labels, _ := web.At(in, "spec", "template", "metadata", "labels").(web.O)
		fits := some
		for i := 0; i+1 < len(want); i += 2 {
			k, _ := want[i].(string)
			fits = fits && labels.Get(k) == want[i+1]
		}
		if !fits {
			shown := "null"
			if labels != nil {
				shown = web.Compact.JSON(labels)
			}
			l = append(l, "spec.template.metadata.labels: Invalid value: "+shown+": `selector` does not match template `labels`")
		}
	default:
		return nil
	}
	if c := web.List(in, append(at, "containers")...); len(c) == 0 {
		l = append(l, strings.Join(at, ".")+".containers: Required value")
	} else if slices.ContainsFunc(c, func(c any) bool { return web.Str(c, "name") == "" }) {
		l = append(l, strings.Join(at, ".")+".containers[0].name: Required value")
	}
	return l
}

// Refusal is the message of the server for what Wrong found.
func Refusal(x Resource, name string, l []string) string {
	s := strings.Join(l, ", ")
	if len(l) > 1 {
		s = "[" + s + "]"
	}
	return x.Full(x.Kind) + ` "` + name + `" is invalid: ` + s
}
