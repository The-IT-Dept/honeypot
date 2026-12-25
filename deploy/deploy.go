// Package deploy holds the example configuration, which "honeypot init" starts from.
package deploy

import (
	_ "embed"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// Example is honeypot.example.yaml. In it the listeners stand in groups, and only those of Default are not comments.
//
//go:embed honeypot.example.yaml
var Example string

// Owner is the group that the example has on. Default is a few of it, as the seed has them, which is what there is
// unless another is asked for: the same ports on every install would find them all with one scan. Everything is the word
// for all groups.
const (
	Owner      = "gpu-server"
	Default    = "typical"
	Everything = "everything"
)

// common are the services of Owner that a machine may have besides SSH and a web site, with the ports that people give
// them; the usual one is there more often. Docker, vLLM and the exporter keep theirs, which their containers publish.
var common = []struct {
	service string
	ports   []int
}{{"docker", []int{2375}}, {"litellm", []int{4000, 4000, 4001}}, {"redis", []int{6379, 6379, 6379, 6380}}, {"vllm", []int{8000}}, {"ray", []int{8265}},
	{"jupyter", []int{8888, 8888, 8889, 8890}}, {"prometheus", []int{9090}}, {"dcgm-exporter", []int{9400}}, {"ollama", []int{11434}}}

// typical chooses what is on, by service, with its port. of is a number below n that the seed has for a label.
func typical(of func(label string, n int) int) map[string]int {
	on := map[string]int{"ssh :22": 22, "http :80": 80}
	if of("init/https", 3) > 0 {
		on["https :443"] = 443
	}
	left, taken := slices.Clone(common), map[int]bool{}
	for i := range 3 + of("init/services", 4) {
		k := of(fmt.Sprint("init/service/", i), len(left))
		x := left[k]
		left = slices.Delete(left, k, k+1)
		port := x.ports[of("init/port/"+x.service, len(x.ports))]
		on[x.service], taken[port] = port, true
	}
	if len(on) < 9 && !taken[8080] && of("init/second", 3) == 0 {
		on["http :8080"] = 8080
	}
	return on
}

// Group is a named set of listeners.
type Group struct{ Name, About string }

var (
	header = regexp.MustCompile(`^  # \[([a-z-]+)\] (.*)$`)
	entry  = regexp.MustCompile(`(?m)^  #?- \{service: ([a-z0-9-]+), addr: "(:[0-9]+)"`)
)

// Groups lists the groups in the order they have in the example.
func Groups() []Group {
	var out []Group
	for l := range strings.Lines(Example) {
		if m := header.FindStringSubmatch(strings.TrimSuffix(l, "\n")); m != nil {
			out = append(out, Group{m[1], m[2]})
		}
	}
	return out
}

// Config returns the example with the listeners of a profile: the names of groups with commas between them, Default, or
// Everything, which also has the web ports pose as every product there is. of is what the seed has for a label, below n.
func Config(profile string, of func(label string, n int) int) (string, error) {
	var names []string
	for _, g := range Groups() {
		names = append(names, g.Name)
	}
	if profile == Node || profile == Wide { // the honeypot itself makes the list, whatever is in the file besides
		s := entry.ReplaceAllStringFunc(Example, func(l string) string { return "  #" + strings.TrimLeft(l, " #") })
		return strings.Replace(s, "\nprofile: \"\"\n", "\nprofile: "+profile+"\n", 1), nil
	}
	on := strings.FieldsFunc(profile, func(r rune) bool { return r == ',' || r == ' ' })
	for _, n := range on {
		if n != Everything && n != Default && !slices.Contains(names, n) {
			return "", fmt.Errorf("there is no profile %q: take %s, %s, or several of %s", n, Default, Everything, strings.Join(names, ", "))
		}
	}
	if len(on) == 0 {
		return "", fmt.Errorf("no profile: take %s, %s, or some of %s", Default, Everything, strings.Join(names, ", "))
	}
	all := slices.Contains(on, Everything)
	few := map[string]int{}
	if slices.Contains(on, Default) {
		few = typical(of)
	}
	var b strings.Builder
	in := ""
	for l := range strings.Lines(Example) {
		if m := header.FindStringSubmatch(strings.TrimSuffix(l, "\n")); m != nil {
			in = m[1]
		}
		if m := entry.FindStringSubmatch(l); m != nil {
			_, l, _ = strings.Cut(l, "- ")
			port, chosen := few[m[1]]
			if _, ok := few[m[1]+" "+m[2]]; ok {
				chosen = true
			} else if chosen = chosen && in == Owner; chosen {
				l = strings.Replace(l, m[2], fmt.Sprint(":", port), 1)
			}
			if l = "- " + l; !all && !slices.Contains(on, in) && (!chosen || in != Owner) {
				l = "#" + l
			}
			l = "  " + l
		}
		b.WriteString(l)
	}
	if out := b.String(); !all {
		return out, nil
	}
	return strings.Replace(b.String(), "\nbait: seeded\n", "\nbait: all\n", 1), nil
}
