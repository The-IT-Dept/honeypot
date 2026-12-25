package cloud

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// TestExport has the whole of a container come in pieces, as from the real engine, and nothing of it missing.
func TestExport(t *testing.T) {
	c := webtest.New(t, "docker")
	_, l := c.Do("GET", "/containers/json", "")
	_, id, _ := strings.Cut(l, `"Id":"`)
	res, body := c.Do("GET", "/containers/"+id[:12]+"/export", "")
	if res.StatusCode != http.StatusOK || res.ContentLength != -1 || res.Header.Get("Content-Type") != "application/x-tar" {
		t.Errorf("%d, %d bytes, %v", res.StatusCode, res.ContentLength, res.Header)
	}
	var in struct {
		Mounts []struct{ Destination string }
	}
	_, about := c.Do("GET", "/containers/"+id[:12]+"/json", "")
	if err := json.Unmarshal([]byte(about), &in); err != nil || len(in.Mounts) == 0 {
		t.Fatalf("%v, no mounts", err)
	}
	names := map[string]bool{}
	for r := tar.NewReader(strings.NewReader(body)); ; {
		h, err := r.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("after %d files: %v", len(names), err)
		}
		names[h.Name] = true
		for _, m := range in.Mounts {
			if strings.HasPrefix(h.Name, strings.TrimPrefix(m.Destination, "/")+"/") && h.Typeflag == tar.TypeReg {
				t.Fatal("exported from a mount: " + h.Name)
			}
		}
	}
	if !names["etc/"] || !names["etc/passwd"] || len(names) < 50 {
		t.Errorf("%d files", len(names))
	}
}
