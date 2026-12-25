package event

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestNormalizeBoundsAHugeEvent(t *testing.T) {
	big := strings.Repeat("A", 10<<20)
	e := Event{Command: big, Password: "\xff\xfe" + big, Data: map[string]any{"a": big, "b": []string{big, big},
		"c": map[string]any{"d": map[string]any{"e": big}}, "f": []byte(big)}}
	e.Normalize()
	b, err := json.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(b) > 80<<10 {
		t.Fatalf("a bounded event is %d bytes", len(b))
	}
}

func TestSafeHidesTerminalControls(t *testing.T) {
	got := Safe("a\x1b]0;pwn\x07\x9b31m\u202eb\nc")
	for _, r := range got {
		if unsafeRune(r) {
			t.Fatalf("%q still holds %U", got, r)
		}
	}
	if want := `a\u{1b}]0;pwn\u{7}`; !strings.HasPrefix(got, want) {
		t.Fatalf("got %q, want prefix %q", got, want)
	}
}

func TestCutKeepsRunes(t *testing.T) {
	long := strings.Repeat("é", 20)
	if got := note(long, 21); !strings.HasSuffix(got, "é…[cut]") || strings.Contains(got, "\uFFFD") {
		t.Errorf("got %q", got)
	}
	if got := Cut(long, 21); got != strings.Repeat("é", 9)+"…" { // a visitor may see it
		t.Errorf("got %q", got)
	}
}

func TestBusEmitAfterCloseIsSafe(t *testing.T) {
	m := &Memory{}
	b := NewBus("s", m)
	b.Emit(Event{Kind: Login})
	b.Close()
	b.Emit(Event{Kind: Login})
	b.Close()
	if n := len(m.Events(Login)); n != 1 {
		t.Fatalf("%d events, want 1", n)
	}
}

func TestLongHeadersAreCut(t *testing.T) {
	long := strings.Repeat("a", 4<<10)
	e := Event{Kind: HTTPRequest, Data: map[string]any{"headers": map[string]string{"x": long}, "body": long}}
	e.Normalize()
	if h := e.Data["headers"].(map[string]string)["x"]; len(h) != maxHeader || e.Data["body"] != long {
		t.Errorf("%d bytes of a header", len(h))
	}
}
