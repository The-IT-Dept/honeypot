package cloud

import (
	"bytes"
	"crypto/md5" //nolint:gosec // the protocol says so
	"encoding/base64"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/longsum"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/data/sqldb"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func init() { web.Register("minio", minio) } // 9000, and with the option console=true 9001

// minioRoot is where the server on the machine keeps its data. What a source uploads goes there in its own file
// system, so a later login finds it, and the file system's quotas hold.
func minioRoot(m *identity.Machine) string {
	if m.Serves() {
		return "/export/minio" // the file server's
	}
	return "/raid/minio"
}

type object struct {
	key  string
	size int64
	at   time.Time
	text string // of the stock objects small enough to be read
	disk string // where the same file is on the machine
	made *vfs.Body
	own  string // where the visitor's own upload is
}

// open is an object as a file.
func (o object) open(r *web.Req, bucket string) *vfs.File {
	var at *vfs.File
	switch {
	case o.own != "":
		at, _ = r.FS().Open(o.own)
	case o.made != nil:
		at = r.FS().View(o.made, "s3://"+bucket+"/"+o.key)
	case o.disk != "":
		at, _ = stocked(r).Stock(o.disk)
	}
	if at == nil {
		at = r.FS().View(vfs.Held([]byte(o.text)), "s3://"+bucket+"/"+o.key)
	}
	return at
}

const (
	wholePart = 16 << 20 // what is longer, clients send in parts of a multiple of this, of which there may be 10000
	maxSummed = 64 << 20 // bytes that are summed for one list
)

// etag is what clients compare what they got with: the MD5 of what was sent at once, and something that they know not to
// compare for what came in parts. left is how much may be read for it.
func (o object) etag(r *web.Req, bucket string, left *int64) string {
	if o.size <= wholePart && *left >= o.size {
		*left -= o.size
		if f := o.open(r, bucket); f.Size() < 256<<10 {
			b := make([]byte, f.Size())
			n, _ := f.ReadAt(b, 0)
			h := md5.Sum(b[:n]) //nolint:gosec // the protocol says so
			return hex.EncodeToString(h[:])
		} else if s := longsum.Of(r.Context(), f, md5.New(), nil); s != "" { //nolint:gosec // as above
			return s
		}
	}
	each := max(1, (o.size+9999*wholePart)/(10000*wholePart)) * wholePart
	return r.M.Seed.Hex("minio/etag/"+bucket+"/"+o.key, 32) + "-" + strconv.FormatInt(max(1, (o.size+each-1)/each), 10)
}

// stocked is the disk that has the models and the datasets: the first machine's, whose files the site's server has too.
func stocked(r *web.Req) *vfs.FS {
	if r.M.Serves() {
		return box.Home(r.Deps).Homes.For(shell.HomeKey(r.Sess.Src.Addr())).As(0, 0)
	}
	return r.FS()
}

// buckets are what everybody finds.
func buckets(r *web.Req) map[string][]object {
	m, b := r.M, world.Bait(r.M)
	at := func(h int) time.Time {
		return m.Installed.Add(time.Duration(h) * time.Hour).UTC().Truncate(time.Millisecond)
	}
	day := r.Now.Truncate(24 * time.Hour).Add(2*time.Hour + 14*time.Minute)
	out := map[string][]object{
		"backups": {{key: "env/mlflow.env", at: at(90), text: "DATABASE_URL=postgresql://mlflow:" + b.DBPassword + "@" + m.Story.Host("head") + ":5432/mlflow\nAWS_ACCESS_KEY_ID=" + b.AWSID + "\nAWS_SECRET_ACCESS_KEY=" + b.AWSSecret + "\n"},
			{key: "env/registry.env", at: at(91), text: "REGISTRY_USER=deploy\nREGISTRY_PASSWORD=" + b.Registry + "\n"}},
		"datasets": {{key: "README.md", at: at(40), text: "# datasets\n\nTokenised shards for pre-training. Do not edit in place.\n"}},
		"models":   {},
	}
	for i := range 7 {
		d := day.AddDate(0, 0, -i)
		x := world.NightlyDump(m, d)
		out["backups"] = append(out["backups"], object{key: "postgres/mlflow-" + d.Format("2006-01-02") + ".sql.gz", size: x.Size(), at: d, made: x})
	}
	// The big ones are copies of what is on the disk of the machine.
	copied := func(bucket, dir string) {
		for n, i := range stocked(r).StockIn(dir) {
			t := i.MTime.UTC().Truncate(time.Second)
			if t.Before(m.Installed) { // it was brought here when there was a bucket for it
				t = at(3).Add(time.Duration(n)*4*time.Minute + time.Duration(m.Seed.Int("minio/"+i.Name, 90_000))*time.Millisecond)
			}
			out[bucket] = append(out[bucket], object{key: path.Base(dir) + "/" + i.Name, size: i.Len(), at: t, disk: i.Path})
		}
	}
	if m.Serves() { // the site's, where MLflow and Terraform keep what they have
		t := sqldb.Tracked(m, r.Now.UTC())
		var kept []object
		for _, x := range t["runs"] {
			for _, a := range sqldb.Left(m, x, t["params"]) {
				kept = append(kept, object{key: x["experiment_id"] + "/" + x["run_uuid"] + "/artifacts/" + a.Path, size: a.Size, at: a.At, text: a.Text})
			}
		}
		out[sqldb.Artifacts(m)] = kept
		out["terraform"] = []object{{key: "state/site.tfstate", at: at(200), text: world.TerraformState(m)}}
	}
	copied("models", path.Join(telemetry.ModelsDir(m.Front()), world.Served(m.Front())))
	copied("datasets", world.CorpusOf(m.Front()))
	return out
}

var minioGone = &web.PerSource[folder]{} // what a source deleted, as "bucket/key"

// contents is what the source sees: the stock and its own uploads, less what it deleted. ok reports whether the bucket
// exists.
func contents(r *web.Req, bucket string) (l []object, ok bool) {
	gone, _ := minioGone.For(r).over(nil)
	stock, ok := buckets(r)[bucket]
	ok = ok && gone[bucket] == ""
	for _, o := range stock {
		if o.text != "" {
			o.size = int64(len(o.text))
		}
		if ok && gone[bucket+"/"+o.key] == "" {
			l = append(l, o)
		}
	}
	f := r.FS()
	root := path.Join(minioRoot(r.M), bucket)
	if st, err := f.Stat(root); err == nil && st.Mode.IsDir() && !strings.HasPrefix(bucket, ".") {
		ok = true
		dirs := []string{root}
		for n := 0; len(dirs) > 0 && n < 200; n++ {
			d := dirs[0]
			dirs = dirs[1:]
			ents, _ := f.ReadDir(d)
			for _, e := range ents {
				p := path.Join(d, e.Name)
				if e.Mode.IsDir() {
					dirs = append(dirs, p)
				} else if e.Mode.IsRegular() && len(l) < 1000 {
					key := strings.TrimPrefix(p, root+"/")
					l = slices.DeleteFunc(l, func(o object) bool { return o.key == key })
					l = append(l, object{key: key, size: e.Len(), at: e.MTime.UTC(), own: p})
				}
			}
		}
	}
	sort.Slice(l, func(i, j int) bool { return l[i].key < l[j].key })
	return l, ok
}

const s3Time = "2006-01-02T15:04:05.000Z"

func xmlText(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// s3XML sends <name xmlns=…>body</name>.
func s3XML(r *web.Req, code int, name, body string) {
	r.W.Send(code, "application/xml", `<?xml version="1.0" encoding="UTF-8"?>`+"\n<"+name+` xmlns="http://s3.amazonaws.com/doc/2006-03-01/">`+body+"</"+name+">")
}

func s3Error(r *web.Req, code int, id, msg string) {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	b := "<Code>" + id + "</Code><Message>" + msg + "</Message>"
	if key != "" {
		b += "<Key>" + xmlText(event.Cut(key, 500)) + "</Key>"
	}
	if bucket != "" {
		b += "<BucketName>" + xmlText(event.Cut(bucket, 100)) + "</BucketName>"
	}
	r.W.Send(code, "application/xml", `<?xml version="1.0" encoding="UTF-8"?>`+"\n<Error>"+b+"<Resource>"+xmlText(event.Cut(r.URL.Path, 500))+"</Resource><RequestId>"+minioRequest(r)+"</RequestId><HostId>"+minioHost(r)+"</HostId></Error>")
}

// minioRequest is the time, as MinIO numbers its requests.
func minioRequest(r *web.Req) string { return fmt.Sprintf("%016X", r.Now.UnixNano()) }

func minioHost(r *web.Req) string { return r.M.Seed.Hex("minio/host", 64) }

// s3Key is the access key a request was signed with, in the header or the query, new form or old.
func s3Key(r *web.Req) string {
	h := r.Header.Get("Authorization")
	if _, v, ok := strings.Cut(h, "Credential="); ok {
		v, _, _ = strings.Cut(v, "/")
		return event.Cut(v, 200)
	}
	if v, ok := strings.CutPrefix(h, "AWS "); ok {
		v, _, _ = strings.Cut(v, ":")
		return event.Cut(v, 200)
	}
	v, _, _ := strings.Cut(r.Q("X-Amz-Credential"), "/")
	return event.Cut(v+r.Q("AWSAccessKeyId"), 200)
}

var errChunk = errors.New("minio: bad chunk")

// awsChunks decodes a body sent in signed chunks: "size;chunk-signature=…\r\n", the data, "\r\n", until a size of 0.
func awsChunks(b []byte) ([]byte, error) {
	var out []byte
	for {
		line, rest, ok := bytes.Cut(b, []byte("\r\n"))
		if !ok || len(line) > 300 {
			return nil, errChunk
		}
		size, _, _ := strings.Cut(string(line), ";")
		n, err := strconv.ParseUint(size, 16, 31)
		if err != nil || n > uint64(len(rest)) {
			return nil, errChunk
		}
		if n == 0 {
			return out, nil
		}
		out = append(out, rest[:n]...)
		if b = rest[n:]; !bytes.HasPrefix(b, []byte("\r\n")) {
			return nil, errChunk
		}
		b = b[2:]
	}
}

func minio(d svc.Deps) *web.App {
	console := d.Options["console"] == "true"
	style := goSized.Waits(30*time.Second, 30*time.Second)
	if !console {
		style = style.With("Accept-Ranges", "bytes")
	}
	const denied = `{"detailedMessage":"invalid Login.","message":"invalid Login."}`
	login := func(r *web.Req) {
		in := r.In()
		if !r.Login(web.Str(in, "accessKey"), web.Str(in, "secretKey"), "minio console", world.Bait(r.M).S3ID) {
			r.Raw(401, denied)
			return
		}
		r.W.Set("Set-Cookie", "token="+web.RandomToken(172)+"; Path=/; Max-Age=43200; HttpOnly; SameSite=Lax")
		r.W.WriteHeader(204)
	}
	user := func(do web.Handler) web.Handler {
		return func(r *web.Req) {
			if c, err := r.Cookie("token"); err != nil || len(c.Value) != 172 {
				r.JSON(403, web.O{"code", 403, "detailedMessage", "invalid session", "message", "invalid session"})
				return
			}
			do(r)
		}
	}
	files := web.Bundle("minio", "1.7.6")
	page := func(r *web.Req) {
		r.HTML(200, `<!doctype html><html lang="en"><head><meta charset="utf-8"/><base href="/"/><meta content="width=device-width,initial-scale=1" name="viewport"/><meta content="#081C42" media="(prefers-color-scheme: light)" name="theme-color"/><meta content="#081C42" media="(prefers-color-scheme: dark)" name="theme-color"/><meta content="MinIO Console" name="description"/><meta name="minio-license" content="agpl"/><link href="./styles/root-styles.css" rel="stylesheet"/><title>MinIO Console</title>`+
			web.Tags(files, `<script defer="defer" src="./static/js/%"></script>`, `<link href="./static/css/%" rel="stylesheet">`)+`</head><body><noscript>You need to enable JavaScript to run this app.</noscript><div id="root"></div></body></html>`)
	}
	routes := []web.Route{
		web.On("GET", "/minio/health/{x}", func(r *web.Req) { r.W.WriteHeader(200) }),
		// Releases before 20 March 2023 give their environment to anyone who asks.
		web.On("POST,GET", "/minio/bootstrap/v1/verify", func(r *web.Req) {
			b := world.Bait(r.M)
			r.Log(event.Event{Kind: event.Command, Command: "read the server's environment", Tags: []string{"exploit"}, Data: map[string]any{"how": "bootstrap verify"}})
			r.Text(200, web.GoLine.JSON(web.O{"MinioEndpoints", web.A{web.O{"Legacy", false, "SetCount", 1, "DrivesPerSet", 4, "Endpoints", web.A{web.O{"Scheme", "http", "Host", r.M.Hostname + ":9000", "Path", minioRoot(r.M), "IsLocal", true}}, "CmdLine", minioRoot(r.M), "Platform", "OS: linux | Arch: amd64"}}, "MinioEnv", web.O{"MINIO_ACCESS_KEY_FILE", "access_key", "MINIO_ROOT_PASSWORD", b.S3Secret, "MINIO_ROOT_USER", b.S3ID, "MINIO_SECRET_KEY_FILE", "secret_key", "MINIO_VOLUMES", minioRoot(r.M)}}))
		}),
		web.On("GET", "/minio/v2/metrics/cluster", func(r *web.Req) { s3Error(r, 403, "AccessDenied", "Access Denied.") }),
		web.On("", "/minio/admin/{x...}", func(r *web.Req) {
			r.Command("admin "+event.Cut(r.Arg("x"), 300), map[string]any{"access_key": s3Key(r)})
			s3Error(r, 403, "AccessDenied", "Access Denied.")
		}),
	}
	if console {
		routes = []web.Route{
			web.On("GET", "/api/v1/login", func(r *web.Req) {
				r.JSON(200, web.O{"loginStrategy", "form", "redirectRules", web.A{}, "isK8S", false})
			}),
			web.On("POST", "/api/v1/login", login),
			web.On("POST", "/api/v1/logout", func(r *web.Req) {
				r.W.Set("Set-Cookie", "token=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax")
				r.W.WriteHeader(200)
			}),
			web.On("GET", "/api/v1/session", user(func(r *web.Req) {
				r.JSON(200, web.O{"features", web.A{}, "permissions", web.O{"arn:aws:s3:::*", web.A{"admin:*", "s3:*"}}, "status", "ok"})
			})),
			web.On("GET", "/api/v1/buckets", user(func(r *web.Req) {
				l := web.A{}
				for _, n := range bucketNames(r) {
					var size int64
					objects, _ := contents(r, n)
					for _, o := range objects {
						size += o.size
					}
					l = append(l, web.O{"creation_date", r.M.Installed.UTC().Format(time.RFC3339), "details", web.O{}, "name", n, "objects", len(objects), "rw_access", web.O{"read", true, "write", true}, "size", size})
				}
				r.JSON(200, web.O{"buckets", l, "total", len(l)})
			})),
			web.On("GET", "/api/v1/buckets/{name}/objects", user(func(r *web.Req) {
				objects, ok := contents(r, r.Arg("name"))
				if !ok {
					r.JSON(404, web.O{"detailedMessage", "The specified bucket does not exist", "message", "The specified bucket does not exist"})
					return
				}
				l, left := web.A{}, int64(maxSummed)
				for _, o := range objects[:min(len(objects), 1000)] {
					if strings.HasPrefix(o.key, r.Q("prefix")) {
						l = append(l, web.O{"etag", o.etag(r, r.Arg("name"), &left), "is_latest", true, "last_modified", o.at.Format(time.RFC3339), "name", o.key, "size", o.size})
					}
				}
				r.JSON(200, web.O{"objects", l, "total", len(l)})
			})),
			web.On("", "/api/{x...}", user(func(r *web.Req) {
				r.JSON(404, web.O{"code", 404, "message", "path " + r.URL.Path + " was not found"})
			})),

			web.On("GET", "/{x...}", page),
		}
	}
	return &web.App{Front: "minio/1.7.6", Style: style, MaxBody: 4 << 20, Room: web.Uploads(32<<20, "/"), Routes: routes, Missing: s3,
		Before: func(r *web.Req) bool {
			for _, h := range [][2]string{{"Server", "MinIO"}, {"Strict-Transport-Security", "max-age=31536000; includeSubDomains"}, {"Vary", "Origin"}, {"X-Amz-Request-Id", minioRequest(r)}, {"X-Content-Type-Options", "nosniff"}, {"X-Xss-Protection", "1; mode=block"}} {
				if !console || h[0] == "Server" {
					r.W.Set(h[0], h[1])
				}
			}
			if console {
				r.W.Set("Server", "MinIO Console")
				return true
			}
			if _, on := world.Answering(r.M, 9001); on && r.URL.Path == "/" && strings.HasPrefix(r.UserAgent(), "Mozilla/") && r.Header.Get("Authorization") == "" {
				host, _, _ := strings.Cut(r.Host, ":")
				r.W.Set("Location", "http://"+host+":9001")
				r.HTML(307, "<a href=\"http://"+xmlText(event.Cut(host, 200))+":9001\">Temporary Redirect</a>.\n\n")
				return false
			}
			return true
		}}
}

// bucketNames lists the buckets that a source sees.
func bucketNames(r *web.Req) (names []string) {
	for n := range buckets(r) {
		names = append(names, n)
	}
	ents, _ := r.FS().ReadDir(minioRoot(r.M))
	for _, e := range ents {
		if e.Mode.IsDir() && !slices.Contains(names, e.Name) && !strings.HasPrefix(e.Name, ".") {
			names = append(names, e.Name)
		}
	}
	slices.Sort(names)
	return slices.DeleteFunc(names, func(n string) bool { _, ok := contents(r, n); return !ok })
}

// s3 serves buckets and objects to anybody who signs a request. The signature is recorded, not checked.
func s3(r *web.Req) {
	bucket, key, _ := strings.Cut(strings.TrimPrefix(path.Clean(r.URL.Path), "/"), "/")
	who := s3Key(r)
	r.Command(strings.TrimSpace("s3 "+r.Method+" "+event.Cut(r.URL.Path, 500)), map[string]any{"access_key": who, "query": event.Cut(r.URL.RawQuery, 500)})
	if who == "" {
		s3Error(r, 403, "AccessDenied", "Access Denied.")
		return
	}
	if bucket == "" {
		body := "<Owner><ID>02d6176db174dc93cb1b899f7c6078f08654445fe8cf1b6ce98d8855f66bdbf4</ID><DisplayName>minio</DisplayName></Owner><Buckets>"
		for _, n := range bucketNames(r) {
			body += "<Bucket><Name>" + xmlText(n) + "</Name><CreationDate>" + r.M.Installed.UTC().Format(s3Time) + "</CreationDate></Bucket>"
		}
		s3XML(r, 200, "ListAllMyBucketsResult", body+"</Buckets>")
		return
	}
	l, ok := contents(r, bucket)
	f, gone := r.FS(), minioGone.For(r)
	file := path.Join(minioRoot(r.M), bucket, key)
	switch {
	case r.Method == http.MethodPut && key == "":
		if strings.ContainsAny(bucket, "%\\<>\"") || len(bucket) < 3 || len(bucket) > 63 {
			s3Error(r, 400, "InvalidBucketName", "The specified bucket is not valid.")
			return
		}
		if ok {
			s3Error(r, 409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded and you already own it.")
			return
		}
		_ = f.MkdirAll(file, 0o755)
		gone.set(bucket, "")
		r.W.Set("Location", "/"+bucket)
		r.W.WriteHeader(200)
	case !ok:
		s3Error(r, 404, "NoSuchBucket", "The specified bucket does not exist")
	case r.Method == http.MethodPut || r.Method == http.MethodPost && key != "":
		s3Put(r, bucket, key, file)
	case r.Method == http.MethodPost && r.Query().Has("delete"):
		var in struct {
			Object []struct{ Key string }
		}
		_ = xml.Unmarshal(r.Body, &in)
		body := ""
		for _, o := range in.Object[:min(len(in.Object), 1000)] {
			s3Delete(r, bucket, o.Key)
			body += "<Deleted><Key>" + xmlText(o.Key) + "</Key></Deleted>"
		}
		s3XML(r, 200, "DeleteResult", body)
	case r.Method == http.MethodDelete:
		if key == "" && len(l) > 0 {
			s3Error(r, 409, "BucketNotEmpty", "The bucket you tried to delete is not empty")
			return
		}
		s3Delete(r, bucket, key)
		r.W.WriteHeader(204)
	case r.Method == http.MethodGet && key == "" && r.Query().Has("location"):
		s3XML(r, 200, "LocationConstraint", "")
	case r.Method == http.MethodGet && key == "" && r.Query().Has("versioning"):
		s3XML(r, 200, "VersioningConfiguration", "")
	case r.Method == http.MethodGet && key == "" && unset(r) != nil:
		no := unset(r)
		s3Error(r, 404, no[1], no[2])
	case key == "" && r.Method == http.MethodHead:
		r.W.WriteHeader(200)
	case key == "" && r.Method == http.MethodGet:
		s3List(r, bucket, l)
	case r.Method == http.MethodGet || r.Method == http.MethodHead:
		i := slices.IndexFunc(l, func(o object) bool { return o.key == key })
		if i < 0 {
			s3Error(r, 404, "NoSuchKey", "The specified key does not exist.")
			return
		}
		o := l[i]
		at, left := o.open(r, bucket), int64(maxSummed)
		r.W.Set("Etag", `"`+o.etag(r, bucket, &left)+`"`)
		r.W.Set("Last-Modified", o.at.Format("Mon, 02 Jan 2006 15:04:05 GMT"))
		if r.W.File(r.Request, at, "application/octet-stream", "s3"); r.W.Status() == http.StatusRequestedRangeNotSatisfiable {
			s3Error(r, 416, "InvalidRange", "The requested range is not satisfiable")
		}
	default:
		s3Error(r, 405, "MethodNotAllowed", "The specified method is not allowed against this resource.")
	}
}

// unset is what nobody has set for a bucket, of what the request asks for: the parameter and the error.
func unset(r *web.Req) []string {
	for _, x := range [][]string{{"policy", "NoSuchBucketPolicy", "The bucket policy does not exist"}, {"lifecycle", "NoSuchLifecycleConfiguration", "The lifecycle configuration does not exist"}, {"tagging", "NoSuchTagSet", "The TagSet does not exist"},
		{"encryption", "ServerSideEncryptionConfigurationNotFoundError", "The server side encryption configuration was not found"}, {"object-lock", "ObjectLockConfigurationNotFoundError", "Object Lock configuration does not exist for this bucket"}, {"replication", "ReplicationConfigurationNotFoundError", "The replication configuration was not found"}} {
		if r.Query().Has(x[0]) {
			return x
		}
	}
	return nil
}

// s3Copy puts an object of the store in another place there.
func s3Copy(r *web.Req, from, bucket, key, file string) {
	from, _ = url.PathUnescape(from)
	b, k, _ := strings.Cut(strings.TrimPrefix(from, "/"), "/")
	l, _ := contents(r, b)
	i := slices.IndexFunc(l, func(o object) bool { return o.key == k })
	if i < 0 {
		s3Error(r, 404, "NoSuchKey", "The specified key does not exist.")
		return
	}
	at, left := l[i].open(r, b), int64(maxSummed)
	head, _ := io.ReadAll(io.LimitReader(at, 1<<20))
	err := r.FS().MkdirAll(path.Dir(file), 0o755)
	if err == nil {
		err = r.FS().WriteSized(file, head, at.Size(), vfs.Made, 0o644)
	}
	if err != nil {
		s3Error(r, 507, "XMinioStorageFull", "Storage backend has reached its minimum free drive threshold. Please delete a few objects to proceed.")
		return
	}
	minioGone.For(r).set(bucket+"/"+key, "")
	s3XML(r, 200, "CopyObjectResult", "<LastModified>"+r.Now.Format(s3Time)+"</LastModified><ETag>&#34;"+l[i].etag(r, b, &left)+"&#34;</ETag>")
}

func s3Put(r *web.Req, bucket, key, file string) {
	if from := r.Header.Get("X-Amz-Copy-Source"); from != "" && r.Method == http.MethodPut {
		s3Copy(r, from, bucket, key, file)
		return
	}
	body := r.Body
	if r.Method == http.MethodPost && r.Query().Has("uploads") {
		s3XML(r, 200, "InitiateMultipartUploadResult", "<Bucket>"+xmlText(bucket)+"</Bucket><Key>"+xmlText(key)+"</Key><UploadId>"+base64.RawURLEncoding.EncodeToString([]byte(web.UUID()))+"</UploadId>")
		return
	}
	if r.Method == http.MethodPost {
		s3XML(r, 200, "CompleteMultipartUploadResult", "<Bucket>"+xmlText(bucket)+"</Bucket><Key>"+xmlText(key)+"</Key><ETag>&#34;"+web.RandomHex(16)+"-1&#34;</ETag>")
		return
	}
	if strings.HasPrefix(r.Header.Get("X-Amz-Content-Sha256"), "STREAMING-") {
		b, err := awsChunks(body)
		if err != nil {
			s3Error(r, 400, "IncompleteBody", "You did not provide the number of bytes specified by the Content-Length HTTP header.")
			return
		}
		body = b
	}
	sum, _ := r.Deps.Quarantine.Put(body)
	r.Log(event.Event{Kind: event.FileUpload, File: event.Cut("s3://"+bucket+"/"+key, 1000), SHA256: sum, Size: int64(len(body))})
	f := r.FS()
	err := f.MkdirAll(path.Dir(file), 0o755)
	if err == nil {
		err = f.WriteFile(file, body, 0o644)
	}
	if err != nil {
		if errors.Is(err, fs.ErrInvalid) || errors.Is(err, fs.ErrExist) {
			s3Error(r, 400, "XMinioInvalidObjectName", "Object name contains unsupported characters.")
			return
		}
		s3Error(r, 507, "XMinioStorageFull", "Storage backend has reached its minimum free drive threshold. Please delete a few objects to proceed.")
		return
	}
	minioGone.For(r).set(bucket+"/"+key, "")
	h := md5.Sum(body) //nolint:gosec // the protocol says so
	r.W.Set("Etag", `"`+hex.EncodeToString(h[:])+`"`)
	r.W.WriteHeader(200)
}

func s3Delete(r *web.Req, bucket, key string) {
	p := path.Join(minioRoot(r.M), bucket, path.Clean("/"+key))
	_ = r.FS().Remove(p)
	minioGone.For(r).set(strings.TrimSuffix(bucket+"/"+event.Cut(key, 1000), "/"), "deleted")
}

func s3List(r *web.Req, bucket string, l []object) {
	prefix, delim := r.Q("prefix"), r.Q("delimiter")
	limit := 1000
	if n, err := strconv.Atoi(r.Q("max-keys")); err == nil && n >= 0 && n < limit {
		limit = n
	}
	after := r.Q("start-after") + r.Q("marker") + r.Q("continuation-token")
	var b strings.Builder
	n, more, last := 0, false, ""
	seen, left := map[string]bool{}, int64(maxSummed)
	var dirs []string
	for _, o := range l {
		if !strings.HasPrefix(o.key, prefix) || o.key <= after {
			continue
		}
		if delim != "" {
			if i := strings.Index(o.key[len(prefix):], delim); i >= 0 {
				if d := o.key[:len(prefix)+i+len(delim)]; !seen[d] {
					seen[d] = true
					dirs = append(dirs, d)
				}
				continue
			}
		}
		if n == limit {
			more = true
			break
		}
		n++
		last = o.key
		b.WriteString("<Contents><Key>" + xmlText(o.key) + "</Key><LastModified>" + o.at.Format(s3Time) + "</LastModified><ETag>&#34;" + o.etag(r, bucket, &left) + "&#34;</ETag><Size>" + strconv.FormatInt(o.size, 10) + "</Size><StorageClass>STANDARD</StorageClass></Contents>")
	}
	head := "<Name>" + xmlText(bucket) + "</Name><Prefix>" + xmlText(event.Cut(prefix, 1000)) + "</Prefix><KeyCount>" + strconv.Itoa(n+len(dirs)) + "</KeyCount><MaxKeys>" + strconv.Itoa(limit) + "</MaxKeys><Delimiter>" + xmlText(event.Cut(delim, 10)) + "</Delimiter><IsTruncated>" + strconv.FormatBool(more) + "</IsTruncated>"
	if more {
		head += "<NextContinuationToken>" + xmlText(last) + "</NextContinuationToken>"
	}
	for _, d := range dirs {
		b.WriteString("<CommonPrefixes><Prefix>" + xmlText(d) + "</Prefix></CommonPrefixes>")
	}
	s3XML(r, 200, "ListBucketResult", head+b.String())
}
