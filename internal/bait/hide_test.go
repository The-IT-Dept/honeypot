package bait

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// A key that somebody brings is not kept whole, wherever it stands in an event; one of ours is, and so is all that is no key.
func TestHide(t *testing.T) {
	const ours, theirs, plain = "sk-ant-api03-ours0123456789abcdefghij", "sk-ant-api03-made0up0123456789abcdefgh", "Ma0de1Up2Ma0de1Up2Ma0de1Up2Ma0de"
	l := New([]Item{{Name: "a key", Value: ours}})
	wide := func(s string) (b []byte) {
		for _, c := range []byte(s) {
			b = append(b, c, 0)
		}
		return b
	}
	data := map[string]any{"args": []any{"-H", "x-api-key: " + theirs}, "body": wide(`{"a":"curl -H 'x-api-key: ` + theirs + `'"}`), "headers": map[string]string{"Authorization": "Bearer " + theirs}, "n": 3}
	e := event.Event{Kind: event.Command, Command: "curl https://api.anthropic.com/v1/models -H 'x-api-key: " + theirs + "' -H 'x-api-key: " + ours + "'", URL: "https://generativelanguage.googleapis.com/v1beta/models?key=" + plain, Data: data, Whole: []byte(`{"a":"` + theirs + `"}`)}
	l.Hide(&e)
	if s := l.HideIn("$ curl -H 'x-api-key: " + theirs + "' # not " + ours); strings.Contains(s, theirs) || !strings.Contains(s, ours) {
		t.Errorf("the terminal has %s", s)
	}
	b, _ := json.Marshal(e)
	all := string(b) + string(e.Whole) + strings.ReplaceAll(string(e.Data["body"].([]byte)), "\x00", "")
	if strings.Contains(all, theirs) || strings.Contains(all, plain) {
		t.Errorf("a key is there: %s", all)
	}
	if !strings.Contains(e.Command, ours) || !strings.Contains(e.Command, "sk-ant-a…efgh") {
		t.Errorf("the command is %s", e.Command)
	}
	if data["args"].([]any)[1] != "x-api-key: "+theirs {
		t.Error("what the event was made from has changed")
	}
	for _, s := range []string{"cat /tmp/risk-of-something-long-0123456789", "class=sk-fading-circle-container", "sk-1234", "curl -H 'Authorization: Bearer " + plain + "' http://192.0.2.1/", "ls -la\x00\x01", strings.Repeat("x", 100_000)} {
		e := event.Event{Command: s}
		if l.Hide(&e); e.Command != s {
			t.Errorf("%.200q became %.200q", s, e.Command)
		}
	}
	for _, k := range []string{"sk-proj-", "sk_0123456789abcdef0123", "gsk_", "xai-", "AIza", "AQ.", "pplx-", "hf_", "r8_", "csk-", "fw_", "tgp_v1_", "ABSK", "bedrock-api-key-"} {
		e := event.Event{Whole: []byte(`"` + k + `0123456789abcdef0123456789abcdef"`)}
		if l.Hide(&e); !strings.Contains(string(e.Whole), "…") {
			t.Errorf("%s stays", e.Whole)
		}
	}
	start := time.Now()
	for range 4 {
		e := event.Event{Command: strings.Repeat("sk-a", 100_000), Whole: []byte(strings.Repeat("sk-a api-key: ", 70_000))}
		l.Hide(&e)
	}
	if d := time.Since(start); d > raced.Limit(5*time.Second) {
		t.Errorf("four long ones took %v", d)
	} else {
		t.Log(d)
	}
}
