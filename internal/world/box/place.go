package box

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// labels are those of a node that people choose by.
func labels(m *identity.Machine, node string) map[string]string {
	l := map[string]string{"kubernetes.io/arch": "amd64", "kubernetes.io/os": "linux", "kubernetes.io/hostname": node, "beta.kubernetes.io/arch": "amd64", "beta.kubernetes.io/os": "linux"}
	if node == world.Peers(m)[7].Name {
		l["node-role.kubernetes.io/control-plane"] = ""
		return l
	}
	l["node-role.kubernetes.io/worker"], l["nvidia.com/gpu.present"], l["nvidia.com/gpu.count"], l["nvidia.com/gpu.product"] = "", "true", "8", strings.ReplaceAll(m.GPUName, " ", "-")
	return l
}

// scheduled is the part of a pod that says where it may run.
type scheduled struct {
	NodeName     string
	NodeSelector map[string]string
	Tolerations  []any
	Affinity     struct {
		NodeAffinity struct {
			Required struct {
				NodeSelectorTerms []struct{ MatchExpressions, MatchFields []wish }
			} `json:"requiredDuringSchedulingIgnoredDuringExecution"`
		}
	}
}

type wish struct {
	Key, Operator string
	Values        []string
}

func (w wish) fits(v string, there bool) bool {
	switch w.Operator {
	case "In":
		return there && slices.Contains(w.Values, v)
	case "NotIn":
		return !there || !slices.Contains(w.Values, v)
	case "DoesNotExist":
		return !there
	}
	return there
}

// Places are the nodes that a pod with this specification may go to, the one that visitors came to first if it is among them. One that fits
// nowhere goes there all the same.
func Places(m *identity.Machine, spec json.RawMessage) (l []string) {
	var s scheduled
	_ = json.Unmarshal(spec, &s)
	head := world.Peers(m)[7].Name
	for _, n := range append([]string{m.Hostname}, elsewhere(m)...) {
		has := labels(m, n)
		ok := n != head || Tolerates(s.Tolerations)
		for k, v := range s.NodeSelector {
			w, there := has[k]
			ok = ok && there && w == v
		}
		terms := s.Affinity.NodeAffinity.Required.NodeSelectorTerms
		some := len(terms) == 0
		for _, t := range terms {
			all := true
			for _, w := range t.MatchExpressions {
				v, there := has[w.Key]
				all = all && w.fits(v, there)
			}
			for _, w := range t.MatchFields {
				all = all && w.fits(n, w.Key == "metadata.name")
			}
			some = some || all
		}
		if ok && some {
			l = append(l, n)
		}
	}
	if len(l) == 0 {
		return []string{m.Hostname}
	}
	return l
}

// placed is a pod with the node that it goes to, if that is another than the one that takes everything.
func placed(m *identity.Machine, body json.RawMessage) json.RawMessage {
	var o map[string]any
	if json.Unmarshal(body, &o) != nil {
		return body
	}
	spec, _ := o["spec"].(map[string]any)
	if spec == nil || spec["nodeName"] != nil && spec["nodeName"] != "" {
		return body
	}
	b, _ := json.Marshal(spec)
	n := Places(m, b)[0]
	if n == m.Hostname {
		return body
	}
	spec["nodeName"] = n
	if b, err := json.Marshal(o); err == nil {
		return b
	}
	return body
}
