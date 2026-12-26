package cluster

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Release is what helm keeps of an installed chart, in a secret: the values that somebody gave it are in there too.
type Release struct {
	Name, Namespace, Status  string
	Chart, ChartVersion, App string
	Version                  int
	At                       time.Time
	Values                   web.O
	Manifest, Notes          string
}

const helmType = "helm.sh/release.v1"

var releases sync.Map // the packed ones by seed and name: packing takes longer than the rest of an answer

// ownReleases are the charts that somebody installed here.
func ownReleases(m *identity.Machine) []Release {
	bait, own := world.Bait(m), world.ServingOf(m)
	at := born(m).Add(time.Hour)
	image, tag, _ := strings.Cut(world.VLLMImage(m), ":")
	return []Release{
		{Name: own.App, Namespace: own.Namespace, Chart: own.App, ChartVersion: "0.4.1", App: "1.8.2", Status: "deployed", Version: 1, At: at,
			Values: web.O{"image", web.O{"repository", image, "tag", tag}, "model", own.Model, "replicas", 3, "hub", web.O{"existingSecret", own.HubSecret, "token", bait.HF}, "storage", web.O{"endpoint", "http://" + m.Story.Host("storage") + ":9000", "accessKey", bait.S3ID, "secretKey", bait.S3Secret}, "imageCredentials", web.O{"username", world.Puller, "password", bait.Registry}},
			Manifest: "---\n# Source: " + own.App + "/templates/service.yaml\napiVersion: v1\nkind: Service\nmetadata:\n  name: " + own.App + "\nspec:\n  selector:\n    app: " + own.App + "\n  ports:\n  - port: 8080\n    targetPort: 8080\n---\n# Source: " + own.App + "/templates/deployment.yaml\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: " + own.App +
				"\nspec:\n  replicas: 3\n  selector:\n    matchLabels:\n      app: " + own.App + "\n  template:\n    metadata:\n      labels:\n        app: " + own.App + "\n    spec:\n      containers:\n      - name: " + own.App + "\n        image: " + world.VLLMImage(m) + "\n        args: [\"serve\", \"" + own.Model + "\", \"--port\", \"8080\"]\n        resources:\n          limits:\n            nvidia.com/gpu: 1\n"},
		{Name: "gpu-operator", Namespace: "gpu-operator", Chart: "gpu-operator", ChartVersion: "v25.10.1", App: "v25.10.1", Status: "deployed", Version: 1, At: at.Add(-40 * time.Minute),
			Values:   web.O{"driver", web.O{"enabled", false}, "toolkit", web.O{"enabled", false}, "dcgmExporter", web.O{"enabled", false}},
			Manifest: "---\n# Source: gpu-operator/templates/serviceaccount.yaml\napiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: nvidia-device-plugin\n  namespace: gpu-operator\n"},
	}
}

// secret is the object that holds a release: JSON in gzip in base 64, and that in base 64 once more, as all secrets are.
func (x Release) secret(m *identity.Machine) (name string, o web.O) {
	name = fmt.Sprintf("sh.helm.release.v1.%s.v%d", x.Name, x.Version)
	labels := web.O{"modifiedAt", fmt.Sprint(x.At.Unix()), "name", x.Name, "owner", "helm", "status", x.Status, "version", fmt.Sprint(x.Version)}
	key := string(m.Seed) + "/" + name
	data, ok := releases.Load(key)
	if !ok {
		at := x.At.UTC().Format(time.RFC3339Nano)
		body := web.Go.JSON(web.O{"name", x.Name, "info", web.O{"first_deployed", at, "last_deployed", at, "deleted", "", "description", "Install complete", "status", x.Status}, "chart", web.O{"metadata", web.O{"name", x.Chart, "version", x.ChartVersion, "description", "A Helm chart for Kubernetes", "apiVersion", "v2", "appVersion", x.App, "type", "application"}, "lock", nil, "templates", web.A{}, "values", web.O{}, "schema", nil, "files", nil},
			"config", x.Values, "manifest", x.Manifest, "version", x.Version, "namespace", x.Namespace})
		var b bytes.Buffer
		z, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
		_, _ = io.WriteString(z, body)
		_ = z.Close()
		data = base64.StdEncoding.EncodeToString([]byte(base64.StdEncoding.EncodeToString(b.Bytes())))
		releases.Store(key, data)
	}
	return name, web.O{"metadata", web.O{"labels", labels}, "data", web.O{"release", data}, "type", helmType}
}

// Releases reads what helm installed, the machine's and the source's own.
func (v View) Releases(ns string) (l []Release) {
	x, _ := Find("", "secrets")
	for _, k := range v.All(x, ns) {
		if web.Str(k.Obj, "type") != helmType || len(l) >= 64 {
			continue
		}
		b, _ := base64.StdEncoding.DecodeString(web.Str(k.Obj, "data", "release"))
		b, _ = base64.StdEncoding.DecodeString(string(b))
		z, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			continue
		}
		text, _ := io.ReadAll(io.LimitReader(z, 1<<20))
		o, err := web.Parse(text)
		if err != nil {
			continue
		}
		at, _ := time.Parse(time.RFC3339Nano, web.Str(o, "info", "last_deployed"))
		values, _ := web.At(o, "config").(web.O)
		l = append(l, Release{Name: web.Str(o, "name"), Namespace: k.NS, Chart: web.Str(o, "chart", "metadata", "name"), ChartVersion: web.Str(o, "chart", "metadata", "version"), App: web.Str(o, "chart", "metadata", "appVersion"), Status: web.Str(o, "info", "status"),
			Version: web.Int(o, 1, 1, 1<<20, "version"), At: at, Values: values, Manifest: web.Str(o, "manifest"), Notes: web.Str(o, "info", "notes")})
	}
	return l
}
