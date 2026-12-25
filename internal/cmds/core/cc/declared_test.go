package cc

import (
	"slices"
	"strings"
	"testing"
)

// TestEveryDeclared checks that what a header declares is there: a program that calls it must link.
func TestEveryDeclared(t *testing.T) {
	names := map[string]bool{}
	for n := range headers() {
		d := newDiag(t.Context())
		p := &parser{prep: &prep{diag: d, once: map[string]bool{}}, unit: &unit{texts: map[string]*sym{}}}
		p.predefine(nil)
		p.enter("x.c", "#define _GNU_SOURCE\n#include <"+n+">\n", false, place{})
		p.scopes = []*scope{{names: map[string]*sym{}, tags: map[string]*typ{}}}
		p.advance()
		for p.tok.kind != eof {
			p.external()
		}
		if d.errors > 0 {
			t.Errorf("%s: %s", n, d.out.String())
		}
		for f, s := range p.scopes[0].names {
			if s.t != nil && s.t.kind == kFunc && s.fn == nil {
				names[f] = true
			}
		}
	}
	var use strings.Builder
	for n := range names {
		use.WriteString("int " + n + "(); void *p_" + n + " = " + n + ";\n")
	}
	use.WriteString("int main(void) { return 0; }\n")
	u := (&Compile{Quiet: true}).Read(Source{Name: "x.c", Text: use.String()})
	if u.Bad {
		t.Fatal(u.Says)
	}
	_, missing, _, _ := Link(t.Context(), []Unit{u}, []string{"m", "pthread", "dl", "crypt", "rt", "resolv", "util"}, false)
	var l []string
	for _, m := range missing {
		l = append(l, m.Name)
	}
	slices.Sort(l)
	if len(l) > 0 {
		t.Errorf("%d are declared and nowhere: %s", len(l), strings.Join(l, " "))
	}
}
