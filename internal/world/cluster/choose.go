package cluster

import (
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// Labels is the column of --show-labels.
var Labels = Column{"Labels", false, func(k Obj, _ time.Time) any { return pairs(web.At(k.Obj, "metadata", "labels")) }}

// Labelled keeps the objects that a selector of labels wants, and Fielded those that one of fields wants.
func Labelled(l []Obj, want string) []Obj {
	return chosen(l, want, func(k Obj, key string) (string, bool) {
		v, ok := web.At(k.Obj, "metadata", "labels", key).(string)
		return v, ok
	})
}

// Fielded is described with Labelled.
func Fielded(l []Obj, want string) []Obj {
	return chosen(l, want, func(k Obj, key string) (string, bool) {
		return web.Str(k.Obj, strings.Split(key, ".")...), true
	})
}

func chosen(l []Obj, want string, of func(k Obj, key string) (string, bool)) []Obj {
	for w := range strings.SplitSeq(want[:min(len(want), 2000)], ",") {
		key, v, exact := strings.Cut(w, "=")
		not := strings.HasSuffix(key, "!") || strings.HasPrefix(key, "!")
		key, v = strings.Trim(strings.TrimSpace(key), "!"), strings.TrimPrefix(v, "=")
		if key == "" || strings.ContainsAny(key, " ()") { // "a in (b, c)" chooses all, which is better than none
			continue
		}
		l = slices.DeleteFunc(l, func(k Obj) bool {
			have, ok := of(k, key)
			return (ok && (!exact || have == v)) == not
		})
	}
	return l
}
