package cloud

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
)

// A miner is 3 to 10 MB, and what is dropped is what we are here for.
func TestLargeUploadsArrive(t *testing.T) {
	tool := strings.Repeat("\x7fELF miner", 700<<10) // 7 MB
	h := sha256.Sum256([]byte(tool))
	sum := hex.EncodeToString(h[:])
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	_ = tw.WriteHeader(&tar.Header{Name: "xmrig", Mode: 0o755, Size: int64(len(tool)), Typeflag: tar.TypeReg})
	_, _ = tw.Write([]byte(tool))
	_ = tw.Close()

	w := webtest.New(t, "docker")
	res, body := w.Do("PUT", "/v1.41/containers/dcgm-exporter/archive?path=/tmp", b.String()) //nolint:bodyclose // Do has closed it
	if e, ok := w.Find(event.FileUpload); res.StatusCode != http.StatusOK || !ok || e.SHA256 != sum || e.File != "/tmp/xmrig" {
		t.Errorf("docker cp: %s %.200s, %+v", res.Status, body, e)
	}
	for _, c := range [][3]string{{"registry", "PATCH", "/v2/x/blobs/uploads/1"}, {"minio", "PUT", "/bucket/xmrig"}} {
		w := webtest.New(t, c[0])
		if res, body := w.Do(c[1], c[2], tool, "Authorization: AWS4-HMAC-SHA256 Credential=a/20261224/us-east-1/s3/aws4_request"); res.StatusCode == http.StatusRequestEntityTooLarge { //nolint:bodyclose // Do has closed it
			t.Errorf("%s: %s %.200s", c[0], res.Status, body)
		}
		if e, ok := w.Find(event.HTTPRequest); !ok || e.SHA256 != sum || e.Size != int64(len(tool)) {
			t.Errorf("%s: %+v", c[0], e.Size)
		}
	}
	// Where no file is expected it is refused, but not forgotten.
	w = webtest.New(t, "docker")
	res, _ = w.Do("POST", "/v1.41/containers/create", tool, "X-Mark: MARK413") //nolint:bodyclose // Do has closed it
	if e, ok := w.Find(event.HTTPRequest); res.StatusCode != http.StatusRequestEntityTooLarge || !ok || e.SHA256 != sum || e.Data["headers"].(map[string]string)["X-Mark"] != "MARK413" {
		t.Errorf("%s, %+v", res.Status, e.SHA256)
	}
}
