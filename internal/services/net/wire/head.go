package wire

import "strings"

// Headers are the lines after the first of a SIP or RTSP message, in order.
type Headers [][2]string

// Get returns the first header that has one of the names.
func (h Headers) Get(names ...string) string {
	for _, f := range h {
		for _, n := range names {
			if strings.EqualFold(f[0], n) {
				return f[1]
			}
		}
	}
	return ""
}

// Head reads a start line and its headers, up to the empty line. Lines before the start line that are empty are skipped.
func (r *Reader) Head(limit int) (start string, h Headers, err error) {
	for left := limit; ; {
		l, err := r.Line(min(left, 8192))
		if err != nil {
			if start == "" {
				start = l
			}
			return start, h, err
		}
		if left -= len(l) + 2; left <= 0 || len(h) == 128 {
			return start, h, ErrTooBig
		}
		switch {
		case start == "":
			start = l
		case l == "":
			return start, h, nil
		case (l[0] == ' ' || l[0] == '\t') && len(h) > 0: // folded
			h[len(h)-1][1] += " " + strings.TrimSpace(l)
		default:
			k, v, _ := strings.Cut(l, ":")
			h = append(h, [2]string{strings.TrimSpace(k), strings.TrimSpace(v)})
		}
	}
}
