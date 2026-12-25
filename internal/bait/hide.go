package bait

import (
	"bytes"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/event"
)

// Many who come bring keys for models that they took from somebody. Those are other people's secrets, and the log is
// not to be a second place where they can be stolen from: of each it keeps as much as tells it from the rest.

// keyForms are the keys of companies that sell models, by how they begin.
var keyForms = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{20,}|sk_[0-9a-f]{40,}|gsk_[A-Za-z0-9]{20,}|xai-[A-Za-z0-9]{20,}|AIza[\w-]{30,}|AQ\.[\w-]{30,}|pplx-[A-Za-z0-9]{20,}|hf_[A-Za-z0-9]{20,}|r8_[A-Za-z0-9]{20,}|csk-[a-z0-9]{20,}|fw_[A-Za-z0-9]{20,}|tgp_v1_[\w-]{20,}|ABSK[A-Za-z0-9+/=]{30,}|bedrock-api-key-[\w-]{20,})`)

// keyStarts is what one of them has in it. To look for that is a hundred times as fast.
var keyStarts = strings.Fields("sk- sk_ gsk_ xai- AIza AQ. pplx- hf_ r8_ csk- fw_ tgp_v1_ ABSK bedrock-api-key-")

func toFormless(s string) bool {
	s = strings.ToLower(s)
	return slices.ContainsFunc(formless, func(x string) bool { return strings.Contains(s, x) })
}

func mayHaveKey(s []byte) bool {
	return slices.ContainsFunc(keyStarts, func(x string) bool { return bytes.Contains(s, []byte(x)) })
}

// Some companies' keys are only letters. They are looked for where a key stands, in what is sent to one of those.
var (
	formless = strings.Fields("api.mistral.ai api.cohere. .azure.com .elevenlabs.io dashscope generativelanguage.google")
	keyPlace = regexp.MustCompile(`(?i)((?:api[-_]?key|bearer|[?&]key)["']?\s*[:=]?\s*["']?)([A-Za-z0-9_.-]{20,})`)
)

// maxHidden is how much of a text is looked through: more than an event keeps of one.
const maxHidden = 4 * event.MaxField

// Hide takes the keys that are not ours out of an event. Call it after Watch.
func (l *Ledger) Hide(e *event.Event) {
	if l == nil {
		return
	}
	texts := []*string{&e.User, &e.Password, &e.Client, &e.Command, &e.Host, &e.Path, &e.URL, &e.UserAgent, &e.File}
	named := false
	name := func(s string) { named = named || toFormless(s[:min(len(s), maxHidden)]) }
	for _, s := range texts {
		name(*s)
	}
	for _, v := range e.Data {
		each(v, 0, name)
	}
	hide := func(s string) string { return l.hidden(s, named) }
	for _, s := range texts {
		*s = hide(*s)
	}
	if e.Data != nil {
		e.Data = maps.Clone(e.Data) // whoever made it may still have it
		for k, v := range e.Data {
			e.Data[k] = redone(v, 0, hide)
		}
	}
	if len(e.Whole) > 0 && len(e.Whole) <= event.MaxWhole && mayHaveKey(e.Whole) {
		e.Whole = keyForms.ReplaceAllFunc(bytes.Clone(e.Whole), func(k []byte) []byte { return []byte(l.hint(string(k))) })
	}
}

// HideIn is Hide for a text that comes in pieces, such as what a terminal shows: a key that is typed letter by letter
// is not found.
func (l *Ledger) HideIn(s string) string {
	if !slices.ContainsFunc(keyStarts, func(x string) bool { return strings.Contains(s, x) }) {
		return s
	}
	return keyForms.ReplaceAllStringFunc(s, l.hint)
}

func (l *Ledger) hidden(s string, named bool) string {
	if len(s) < 20 {
		return s
	}
	head, rest := s[:min(len(s), maxHidden)], s[min(len(s), maxHidden):]
	if strings.Contains(head, "s\x00k\x00") || strings.Contains(head, "\x00_\x00") || strings.Contains(head, "\x00-\x00") { // UTF-16, in which some send what they have
		if t := strings.ReplaceAll(head, "\x00", ""); keyForms.MatchString(t) || named || toFormless(t) {
			head, named = t, named || toFormless(t)
		}
	}
	head = l.HideIn(head)
	if named {
		head = keyPlace.ReplaceAllStringFunc(head, func(m string) string {
			p := keyPlace.FindStringSubmatch(m)
			return p[1] + l.hint(p[2])
		})
	}
	return head + rest
}

// hint is a key as the log may have it. One of ours stays as it is, and so do words that only look like one.
func (l *Ledger) hint(k string) string {
	if !strings.ContainsAny(k, "0123456789") || len(in(&l.find, k, nil)) > 0 {
		return k
	}
	return k[:min(len(k)/3, 8)] + "…" + k[len(k)-4:]
}

// redone is a value of Data with every text in it changed by f. What it was made from stays.
func redone(v any, depth int, f func(string) string) any {
	if depth > 6 {
		return v
	}
	switch v := v.(type) {
	case string:
		return f(v)
	case []byte:
		if s := string(v[:min(len(v), maxHidden)]); f(s) != s {
			return []byte(f(s))
		}
	case []string:
		out := make([]string, len(v))
		for i, s := range v {
			out[i] = f(s)
		}
		return out
	case map[string]string:
		out := make(map[string]string, len(v))
		for k, s := range v {
			out[k] = f(s)
		}
		return out
	case []any:
		out := make([]any, len(v))
		for i, x := range v {
			out[i] = redone(x, depth+1, f)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, x := range v {
			out[k] = redone(x, depth+1, f)
		}
		return out
	}
	return v
}
