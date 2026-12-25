package cloud

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { web.Register("registry", registry) } // 5000

// goSized is Go's server when the product sets Content-Length itself: it then sorts with the rest.
var goSized = func() web.Style {
	s := web.GoHTTP
	s.Order = []string{"*", "Date", "Connection", "Transfer-Encoding"}
	return s
}()

const manifestType = "application/vnd.docker.distribution.manifest.v2+json"

func digest(b []byte) string { h := sha256.Sum256(b); return "sha256:" + hex.EncodeToString(h[:]) }

// shelf is what the registry holds: blobs and manifests by digest, and the tags.
type shelf struct {
	mu    sync.Mutex
	blobs map[string][]byte
	types map[string]string // of manifests
	tags  map[string]string // "repository:tag" to digest
	bytes int
}

func (s *shelf) put(b []byte, typ string) string {
	d := digest(b)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.blobs == nil {
		s.blobs, s.types, s.tags = map[string][]byte{}, map[string]string{}, map[string]string{}
	}
	if s.blobs[d] == nil && s.bytes+len(b) <= 256<<10 && len(s.blobs) < 128 {
		s.blobs[d] = b
		s.bytes += len(b)
	}
	if typ != "" {
		s.types[d] = typ
	}
	return d
}

func (s *shelf) blob(d string) (b []byte, typ string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blobs[d], s.types[d]
}

func (s *shelf) list() map[string]string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make(map[string]string, len(s.tags))
	for k, v := range s.tags {
		out[k] = v
	}
	return out
}

// repositories are the images that the organisation built, by the names that its Git server and Jenkins have for them.
func repositories(m *identity.Machine) (l []string) {
	for _, what := range []string{"inference", "training", "billing"} {
		l = append(l, m.Story.Name(story.Repository, what))
	}
	return l
}

// stock makes the images everybody finds. Each has one small layer, with a settings file somebody forgot in it.
func stock(m *identity.Machine) *shelf {
	s := &shelf{}
	bait := world.Bait(m)
	for i, n := range repositories(m) {
		at := m.Boot.Add(-time.Duration(3+4*i) * 24 * time.Hour).UTC().Truncate(time.Second)
		var raw, gz bytes.Buffer
		t := tar.NewWriter(&raw)
		for _, f := range [][2]string{
			{"app/.env", "HF_TOKEN=" + bait.HF + "\nAWS_ACCESS_KEY_ID=" + bait.AWSID + "\nAWS_SECRET_ACCESS_KEY=" + bait.AWSSecret + "\nDATABASE_URL=postgresql://mlflow:" + bait.DBPassword + "@" + m.Story.Host("head") + ":5432/mlflow\n"},
			{"app/requirements.txt", "fastapi==0.118.0\nuvicorn==0.37.0\nvllm==" + m.Versions.VLLM + "\n"},
			{"app/main.py", "from fastapi import FastAPI\n\napp = FastAPI(title=\"" + n + "\")\n"}} {
			_ = t.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), ModTime: at})
			_, _ = t.Write([]byte(f[1]))
		}
		_ = t.Close()
		z := gzip.NewWriter(&gz)
		_, _ = z.Write(raw.Bytes())
		_ = z.Close()
		layer := s.put(gz.Bytes(), "")
		when := at.Format(time.RFC3339)
		conf := []byte(web.Compact.JSON(web.O{"architecture", "amd64", "config", web.O{"Env", web.A{"PATH=/usr/local/bin:/usr/bin:/bin", "REGISTRY_USER=" + world.ServingOf(m).Puller, "REGISTRY_PASSWORD=" + bait.Registry}, "Cmd", web.A{"uvicorn", "main:app", "--host", "0.0.0.0"}, "WorkingDir", "/app"}, "created", when, "history", web.A{web.O{"created", when, "created_by", "COPY . /app # buildkit"}}, "os", "linux", "rootfs", web.O{"type", "layers", "diff_ids", web.A{digest(raw.Bytes())}}}))
		man := []byte(web.Pretty.JSON(web.O{"schemaVersion", 2, "mediaType", manifestType, "config", web.O{"mediaType", "application/vnd.docker.container.image.v1+json", "size", len(conf), "digest", s.put(conf, "")},
			"layers", web.A{web.O{"mediaType", "application/vnd.docker.image.rootfs.diff.tar.gzip", "size", gz.Len(), "digest", layer}}}))
		d := s.put(man, manifestType)
		s.tags[n+":latest"], s.tags[n+":"+strconv.Itoa(at.Year())+"."+strconv.Itoa(int(at.Month()))] = d, d
	}
	return s
}

func registry(d svc.Deps) *web.App {
	base := stock(d.Machine)
	pushed := &web.PerSource[shelf]{Max: 64}
	fail := func(r *web.Req, code int, id, msg string, detail any) {
		r.JSON(code, web.O{"errors", web.A{web.O{"code", id, "message", msg, "detail", detail}}})
	}
	tags := func(r *web.Req) map[string]string {
		t := base.list()
		for k, v := range pushed.For(r).list() {
			t[k] = v
		}
		return t
	}
	get := func(r *web.Req, dg string) ([]byte, string) {
		if b, t := pushed.For(r).blob(dg); b != nil {
			return b, t
		}
		return base.blob(dg)
	}
	names := func(r *web.Req, repo string) web.A {
		var l []string
		for k := range tags(r) {
			i := strings.LastIndexByte(k, ':')
			if x := pick(repo == "", k[:i], k[i+1:]); (repo == "" || k[:i] == repo) && !slices.Contains(l, x) {
				l = append(l, x)
			}
		}
		slices.Sort(l)
		out := web.A{}
		for _, x := range l {
			out = append(out, x)
		}
		return out
	}
	send := func(r *web.Req, b []byte, typ, dg string) {
		r.W.Set("Docker-Content-Digest", dg)
		r.W.Set("Etag", `"`+dg+`"`)
		r.W.Send(200, typ, string(b))
	}
	manifest := func(r *web.Req, repo, ref string) {
		dg := ref
		if !strings.HasPrefix(ref, "sha256:") {
			dg = tags(r)[repo+":"+ref]
		}
		switch r.Method {
		case http.MethodGet, http.MethodHead:
			b, typ := get(r, dg)
			if b == nil || typ == "" {
				fail(r, 404, "MANIFEST_UNKNOWN", "manifest unknown", web.O{"Tag", event.Cut(ref, 200)})
				return
			}
			r.Command("pull "+repo+":"+ref, nil)
			send(r, b, typ, dg)
		case http.MethodPut:
			if v, err := web.Parse(r.Body); err != nil || web.At(v, "schemaVersion") == nil {
				fail(r, 400, "MANIFEST_INVALID", "manifest invalid", web.O{})
				return
			}
			s := pushed.For(r)
			dg = s.put(r.Body, event.Cut(pick(r.Header.Get("Content-Type") == "", manifestType, r.Header.Get("Content-Type")), 200))
			s.mu.Lock()
			if len(s.tags) < 64 && len(repo)+len(ref) < 300 {
				s.tags[repo+":"+ref] = dg
			}
			s.mu.Unlock()
			r.Command("push "+repo+":"+ref, map[string]any{"manifest": string(r.Body)})
			r.W.Set("Docker-Content-Digest", dg)
			r.W.Set("Location", "http://"+r.Host+"/v2/"+repo+"/manifests/"+dg)
			r.W.WriteHeader(201)
		default:
			r.Command("delete "+repo+":"+ref, nil)
			fail(r, 405, "UNSUPPORTED", "The operation is unsupported.", nil)
		}
	}
	upload := func(r *web.Req, repo, id string) {
		where := "http://" + r.Host + "/v2/" + repo + "/blobs/uploads/" + pick(id == "", web.UUID(), id)
		r.W.Set("Docker-Upload-Uuid", where[strings.LastIndexByte(where, '/')+1:])
		dg := r.Q("digest")
		if len(r.Body) > 0 {
			sum, _ := r.Deps.Quarantine.Put(r.Body)
			r.Log(event.Event{Kind: event.FileUpload, File: repo, SHA256: sum, Size: int64(len(r.Body)), Data: map[string]any{"digest": dg}})
		}
		if r.Method == http.MethodGet || r.Method == http.MethodPatch || dg == "" {
			r.W.Set("Location", where+"?_state="+web.RandomToken(86))
			r.W.Set("Range", "0-"+strconv.Itoa(max(len(r.Body)-1, 0)))
			r.W.WriteHeader(202)
			return
		}
		pushed.For(r).put(r.Body, "")
		r.W.Set("Docker-Content-Digest", dg)
		r.W.Set("Location", "http://"+r.Host+"/v2/"+repo+"/blobs/"+dg)
		r.W.WriteHeader(201)
	}
	style := goSized
	style.JSONType = "application/json; charset=utf-8"
	return &web.App{Style: style, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/v2/"), Missing: func(r *web.Req) { r.Text(404, "404 page not found\n") },
		Headers: [][2]string{{"Docker-Distribution-Api-Version", "registry/2.0"}, {"X-Content-Type-Options", "nosniff"}},
		Routes: []web.Route{
			web.On("GET", "/", func(r *web.Req) { r.W.WriteHeader(200) }),
			web.On("GET", "/v2/", func(r *web.Req) { r.Raw(200, "{}") }), web.On("GET", "/v2", func(r *web.Req) { r.Redirect(301, "/v2/") }),
			web.On("GET", "/v2/_catalog", func(r *web.Req) { r.JSON(200, web.O{"repositories", names(r, "")}) }),
			web.On("", "/v2/{path...}", func(r *web.Req) {
				p := r.Arg("path")
				for _, k := range []string{"/tags/list", "/manifests/", "/blobs/uploads/", "/blobs/"} {
					i := strings.LastIndex(p, k)
					if i <= 0 {
						continue
					}
					repo, ref := p[:i], p[i+len(k):]
					switch {
					case k == "/tags/list" && ref == "":
						l := names(r, repo)
						if len(l) == 0 {
							fail(r, 404, "NAME_UNKNOWN", "repository name not known to registry", web.O{"name", event.Cut(repo, 200)})
							return
						}
						r.JSON(200, web.O{"name", repo, "tags", l})
					case k == "/manifests/" && ref != "":
						manifest(r, repo, ref)
					case k == "/blobs/uploads/":
						upload(r, repo, event.Cut(ref, 64))
					case k == "/blobs/" && ref != "":
						b, _ := get(r, ref)
						if b == nil {
							fail(r, 404, "BLOB_UNKNOWN", "blob unknown to registry", fmt.Sprint(event.Cut(ref, 100)))
							return
						}
						send(r, b, "application/octet-stream", ref)
						if ours, _ := base.blob(ref); ours != nil && r.Method == http.MethodGet {
							r.Sess.SentPacked(ours)
						}
					default:
						r.Text(404, "404 page not found\n")
					}
					return
				}
				r.Text(404, "404 page not found\n")
			}),
		}}
}
