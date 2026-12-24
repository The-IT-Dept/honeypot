package ai

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

func TestLargeUploadsArrive(t *testing.T) {
	tool := strings.Repeat("\x7fELF miner", 700<<10) // 7 MB
	for _, c := range [][4]string{
		{"jupyter", "PUT", "/api/contents/x.bin", `{"type":"file","format":"base64","content":"` + base64.StdEncoding.EncodeToString([]byte(tool)) + `"}`},
		{"ray", "PUT", "/api/packages/gcs/_ray_pkg_0123456789abcdef.zip", tool},
		{"ollama", "POST", "/api/blobs/sha256:" + strings.Repeat("a", 64), tool},
		{"comfyui", "POST", "/upload/image", "--x\r\nContent-Disposition: form-data; name=\"image\"; filename=\"a.png\"\r\n\r\n" + tool + "\r\n--x--\r\n"},
	} {
		w := webtest.New(t, c[0])
		if res, body := w.Do(c[1], c[2], c[3], "Content-Type: multipart/form-data; boundary=x"); res.StatusCode == http.StatusRequestEntityTooLarge { //nolint:bodyclose // Do has closed it
			t.Errorf("%s: %s %.200s", c[0], res.Status, body)
		}
		if e, ok := w.Find(event.HTTPRequest); !ok || e.Size != int64(len(c[3])) || e.SHA256 == "" {
			t.Errorf("%s: %d bytes, %s", c[0], e.Size, e.SHA256)
		}
	}
}
