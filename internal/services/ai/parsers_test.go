package ai

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

func FuzzINI(f *testing.F) {
	f.Add("[default]\nsecurity_level = weak\r\n; x\n[other]\na:b", "default")
	f.Fuzz(func(t *testing.T, s, section string) {
		for k := range ini(s, section) {
			if k != strings.TrimSpace(k) || strings.ContainsAny(k, "\r\n=:") {
				t.Errorf("key %q", k)
			}
		}
	})
}

func FuzzStandIns(f *testing.F) {
	f.Add("from langflow.custom import Component as C, x\nfrom lfx.io import (A, B)\nclass Y(Component):\n pass")
	f.Fuzz(func(t *testing.T, s string) {
		if n := len(standIns(s)); n > 100*len(s)+100 {
			t.Errorf("%d bytes became %d", len(s), n)
		}
	})
}

// What n8n keeps of an execution can be read back, whatever it holds.
func FuzzFlatted(f *testing.F) {
	f.Add(`{"a":["x","x",{"b":null}],"c":1.5}`)
	f.Fuzz(func(t *testing.T, s string) {
		v, err := web.Parse([]byte(s))
		if err != nil {
			return
		}
		n8nWalk(v, 0, func(string, string) {})
		if _, err := web.Parse([]byte(flatted(v))); err != nil {
			t.Errorf("%q: %v", flatted(v), err)
		}
	})
}
