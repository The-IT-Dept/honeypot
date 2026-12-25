package event

import (
	"fmt"
	"time"
)

// Strings gives a list of texts from Data, which is of another type once the event has been read back.
func Strings(v any) (out []string) {
	switch v := v.(type) {
	case []string:
		return v
	case []any:
		for _, x := range v {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
	case string:
		if v != "" {
			return []string{v}
		}
	}
	return out
}

// Number gives a number from Data, which is of another type once the event has been read back.
func Number(v any) float64 {
	switch v := v.(type) {
	case int:
		return float64(v)
	case int64:
		return float64(v)
	case float64:
		return v
	}
	return 0
}

// Span says how long something is, as people do: "4 minutes".
func Span(d time.Duration) string {
	many := func(n int, what string) string {
		if n == 1 {
			return "1 " + what
		}
		return fmt.Sprintf("%d %ss", n, what)
	}
	switch s := max(0, int(d.Seconds())); {
	case s < 120:
		return many(s, "second")
	case s < 120*60:
		return many(s/60, "minute")
	case s < 48*3600:
		return many(s/3600, "hour")
	default:
		return many(s/86400, "day")
	}
}
