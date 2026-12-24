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

// Default is the group that is on unless another is asked for, and Everything the word for all of them.
const (
	Default    = "gpu-server"
	Everything = "everything"
)

// Group is a named set of listeners.
type Group struct{ Name, About string }

var (
	header = regexp.MustCompile(`^  # \[([a-z-]+)\] (.*)$`)
	entry  = regexp.MustCompile(`^  #?- \{`)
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

// Config returns the example with the listeners of a profile: the names of groups with commas between them, or
// Everything, which also has the web ports pose as every product there is.
func Config(profile string) (string, error) {
	var names []string
	for _, g := range Groups() {
		names = append(names, g.Name)
	}
	on := strings.FieldsFunc(profile, func(r rune) bool { return r == ',' || r == ' ' })
	for _, n := range on {
		if n != Everything && !slices.Contains(names, n) {
			return "", fmt.Errorf("there is no profile %q: take %s, or several of %s", n, Everything, strings.Join(names, ", "))
		}
	}
	if len(on) == 0 {
		return "", fmt.Errorf("no profile: take %s, or some of %s", Everything, strings.Join(names, ", "))
	}
	all := slices.Contains(on, Everything)
	var b strings.Builder
	in := ""
	for l := range strings.Lines(Example) {
		if m := header.FindStringSubmatch(strings.TrimSuffix(l, "\n")); m != nil {
			in = m[1]
		}
		if entry.MatchString(l) {
			_, l, _ = strings.Cut(l, "- ")
			if l = "- " + l; !all && !slices.Contains(on, in) {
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
