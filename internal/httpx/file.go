package httpx

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/taken"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// File is the answer to a request for a file of any size, or for the range of it that the client names. No more of it
// is held than a piece. how is what the record of it says it was taken with.
func (w *Response) File(r *http.Request, f *vfs.File, contentType, how string) {
	from, n, ok := span(r.Header.Get("Range"), f.Size())
	if tag, _ := w.get("Etag"); r.Header.Get("If-Range") != "" && r.Header.Get("If-Range") != tag {
		from, n, ok = 0, f.Size(), true
	}
	if !ok {
		w.Set("Content-Range", fmt.Sprintf("bytes */%d", f.Size()))
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		return
	}
	w.WriteHeader(http.StatusOK)
	w.Set("Content-Length", strconv.FormatInt(n, 10))
	if contentType != "" {
		w.Set("Content-Type", contentType)
	}
	if r.Header.Get("Range") != "" && (from > 0 || n < f.Size() || strings.HasPrefix(r.Header.Get("Range"), "bytes=")) {
		w.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", from, from+n-1, f.Size()))
		w.WriteHeader(http.StatusPartialContent)
	}
	if r.Method == http.MethodHead {
		return
	}
	b := make([]byte, min(n, held))
	for end := from + n; from < end && w.err == nil && r.Context().Err() == nil; {
		k, _ := f.ReadAt(b[:min(int64(len(b)), end-from)], from)
		if k <= 0 {
			w.Last()
			return
		}
		if _, err := w.Write(b[:k]); err != nil {
			return
		}
		if w.c != nil {
			w.c.Sess.Sends(f, from, int64(k), how)
		}
		from += int64(k)
	}
}

// span reads a Range header: from where, and how much. Several ranges at once are answered with all of it.
func span(h string, size int64) (from, n int64, ok bool) {
	h, isRange := strings.CutPrefix(h, "bytes=")
	a, b, two := strings.Cut(strings.TrimSpace(h), "-")
	if !isRange || !two || strings.Contains(h, ",") {
		return 0, size, true
	}
	from, err := strconv.ParseInt(a, 10, 64)
	to, err2 := strconv.ParseInt(b, 10, 64)
	switch {
	case a == "" && err2 == nil && to > 0: // the last so many
		n = min(to, size)
		return size - n, n, size > 0
	case err != nil || from < 0 || b != "" && (err2 != nil || to < from):
		return 0, size, true
	case from >= size:
		return 0, 0, false
	case b == "":
		to = size - 1
	}
	return from, min(to, size-1) - from + 1, true
}

// Took is for a small file whose content a handler has sent in its own way.
func Took(r *http.Request, name string, size int) {
	if c := Conn(r); c != nil {
		c.Sess.Took(taken.Part{Path: name, Size: int64(size), N: int64(size), How: "http"})
	}
}
