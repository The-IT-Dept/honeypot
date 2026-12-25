package web

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"encoding/binary"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// packed are the names of copies of everything, of which there is a record when somebody takes one.
var packed = regexp.MustCompile(`(?i)\.(zip|tar|tgz|gz|bz2|xz|7z|rar|sql|dump|bak)$`)

// archives are the backups left in the web root. They are small, whole, and full of bait.
func (s *site) archives(prod string) map[string][]byte {
	m, k := s.m, s.k
	at := deployed(m)
	day := at.Format("2006-01-02")
	files := map[string]string{".env": prod}
	for p, b := range s.repo().work {
		files[p] = b
	}
	sql := dump(m, k, at)
	site, zipped := tarball(files, "html/", at), zipfile(files, at)
	conf, said := "nginx/sites-available/default", "server {\n\tlisten 80 default_server;\n\troot /var/www/html;\n\tindex index.html;\n\tserver_name _;\n\n\tlocation / {\n\t\tproxy_pass http://127.0.0.1:"+appPort(m)+";\n\t}\n}\n"
	if s.caddy {
		conf, said = "caddy/Caddyfile", ":80 {\n\troot * /var/www/html\n\treverse_proxy /login* 127.0.0.1:"+appPort(m)+"\n\tfile_server\n}\n" // it was simpler then
	}
	out := map[string][]byte{
		"/backup/www-" + day + ".tar.gz":                    site,
		"/backup/" + world.AppDB(m) + "-" + day + ".sql.gz": zip1(sql, at),
		"/backup/etc-" + day + ".tar.gz": tarball(map[string]string{conf: said,
			"deploy/registry.env": "REGISTRY=registry." + m.Domain + ":5000\nREGISTRY_USER=ci\nREGISTRY_PASSWORD=" + k.Registry + "\n", "hosts": "127.0.0.1 localhost\n" + m.PrivateIP.String() + " " + m.FQDN() + " " + m.Hostname + "\n"}, "etc/", at),
	}
	for _, p := range s.choose("bait/archive", 1, "/backup.zip", "/web.zip", "/www.zip", "/site.zip") {
		out[p] = zipped
	}
	for _, p := range s.choose("bait/dump", 1, "/backup.sql", "/dump.sql", "/database.sql", "/db.sql") {
		out[p] = []byte(sql)
	}
	return out
}

func dump(m *identity.Machine, k secrets, at time.Time) string {
	var b strings.Builder
	b.WriteString("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)\n-- Dumped by pg_dump version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)\n\nSET statement_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\nCREATE TABLE public.users (\n    id integer NOT NULL,\n    username text NOT NULL,\n    email text NOT NULL,\n    password_hash text NOT NULL,\n    role text NOT NULL,\n    created_at timestamp with time zone NOT NULL\n);\n\nALTER TABLE public.users OWNER TO " + world.AppDB(m) + ";\n\nCOPY public.users (id, username, email, password_hash, role, created_at) FROM stdin;\n")
	made := m.Installed.Add(m.Story.Offset("web/users", 20*time.Hour, 90*time.Hour))
	for i, u := range []string{k.admin, k.person, k.bot} {
		role := "user"
		if i == 0 {
			role = "admin"
		}
		fmt.Fprintf(&b, "%d\t%s\t%s@%s\t$2y$12$%s\t%s\t%s\n", i+1, u, u, m.Domain, world.Token(m.Seed, "web/hash/"+u, letters+"./", 53), role, made.Format("2006-01-02 15:04:05.999999+00"))
		made = made.Add(m.Story.Offset("web/users/"+u, 40*time.Second, 30*time.Hour))
	}
	b.WriteString("\\.\n\nCREATE TABLE public.api_keys (\n    id integer NOT NULL,\n    user_id integer NOT NULL,\n    name text NOT NULL,\n    key text NOT NULL\n);\n\nCOPY public.api_keys (id, user_id, name, key) FROM stdin;\n")
	for i, n := range []string{"gateway", "batch-eval", "notebook"} {
		key := k.gateway
		if i > 0 {
			key = "sk-" + world.Token(m.Seed, "web/key/"+n, letters, 32)
		}
		fmt.Fprintf(&b, "%d\t%d\t%s\t%s\n", i+1, i+1, n, key)
	}
	b.WriteString("\\.\n\n-- Completed on " + at.Format("2006-01-02 15:04:05 UTC") + "\n\n--\n-- PostgreSQL database dump complete\n--\n")
	return b.String()
}

func zip1(s string, at time.Time) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	z.ModTime = at
	_, _ = z.Write([]byte(s))
	_ = z.Close()
	return b.Bytes()
}

func tarball(files map[string]string, prefix string, at time.Time) []byte {
	var b bytes.Buffer
	t := tar.NewWriter(&b)
	_ = t.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: prefix, Mode: 0o755, ModTime: at, Uname: "www-data", Gname: "www-data", Uid: 33, Gid: 33})
	for _, n := range sorted(files) {
		_ = t.WriteHeader(&tar.Header{Name: prefix + n, Mode: 0o644, Size: int64(len(files[n])), ModTime: at, Uname: "www-data", Gname: "www-data", Uid: 33, Gid: 33})
		_, _ = t.Write([]byte(files[n]))
	}
	_ = t.Close()
	return zip1(b.String(), at)
}

func zipfile(files map[string]string, at time.Time) []byte {
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, n := range sorted(files) {
		if w, err := z.CreateHeader(&zip.FileHeader{Name: n, Method: zip.Deflate, Modified: at}); err == nil {
			_, _ = w.Write([]byte(files[n]))
		}
	}
	_ = z.Close()
	return b.Bytes()
}

// dsStore is a macOS .DS_Store that lists names, each with an icon position, in the format its parsers read: a buddy
// allocator holding a B-tree of one leaf. The icons are apart from each other and from the corner of the window.
func dsStore(names []string, left, top, apart uint32) []byte {
	u32 := binary.BigEndian.AppendUint32
	leaf := u32(u32(nil, 0), uint32(len(names)))
	for i, n := range names {
		w := utf16.Encode([]rune(n))
		leaf = u32(leaf, uint32(len(w)))
		for _, c := range w {
			leaf = binary.BigEndian.AppendUint16(leaf, c)
		}
		leaf = append(leaf, "Ilocblob"...)
		leaf = u32(u32(u32(leaf, 16), left+apart*uint32(i%5)), top+apart*uint32(i/5))
		leaf = append(leaf, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0)
	}
	const rootAt, leafAt, treeAt = 0x800, 0x1000, 0x2000
	tree := u32(u32(u32(u32(u32(nil, 2), 0), uint32(len(names))), 1), 0x1000)
	dir := u32(u32(nil, 3), 0)
	for _, a := range []uint32{rootAt | 11, treeAt | 5, leafAt | 12} { // an address, and the power of two of its size
		dir = u32(dir, a)
	}
	dir = append(dir, make([]byte, 4*253)...)
	dir = u32(append(u32(dir, 1), "\x04DSDB"...), 1)
	dir = append(dir, make([]byte, 4*32)...) // no free blocks
	out := make([]byte, 4+treeAt+32)
	head := u32(u32(u32(append(u32(nil, 1), "Bud1"...), rootAt), 0x800), rootAt)
	copy(out, head)
	copy(out[4+rootAt:], dir)
	copy(out[4+leafAt:], leaf)
	copy(out[4+treeAt:], tree)
	return out
}

// heapdump streams a Java heap dump of a few megabytes: a real header and string records, the settings among them, as
// they lie in the memory of a program that has read its configuration. It is made as it goes and held nowhere.
func (q *req) heapdump() {
	m := q.s.m
	w := q.w
	w.WriteHeader(http.StatusOK)
	if q.s.caddy {
		w.Del("Server")
		w.Set("Via", "1.1 Caddy")
	}
	w.Set("Content-Type", "application/octet-stream")
	if q.r.ProtoMinor > 0 && q.r.Method != http.MethodHead {
		w.Set("Transfer-Encoding", "chunked")
	}
	w.Set("Connection", keepAlive(w))
	w.Add("Content-Disposition", `attachment; filename="heapdump"`)
	if q.r.Method == http.MethodHead {
		return
	}
	at := time.Now().UnixMilli()
	head := append([]byte("JAVA PROFILE 1.0.2\x00"), 0, 0, 0, 8)
	head = binary.BigEndian.AppendUint64(head, uint64(at))
	_, _ = w.Write(head)
	r := m.Seed.Rand("web/heap")
	id := uint64(0x7f3a00000000)
	record := func(s string) bool {
		id += 16 + uint64(len(s))&^7
		b := binary.BigEndian.AppendUint32([]byte{1, 0, 0, 0, 0}, uint32(8+len(s)))
		_, err := w.Write(append(binary.BigEndian.AppendUint64(b, id), s...))
		return err == nil
	}
	secret := strings.Split(strings.TrimSpace(env(m, q.s.k, "production")), "\n")
	pkgs := []string{"java/util/", "java/lang/", "org/springframework/boot/", "org/springframework/context/", "org/apache/catalina/", "io/netty/buffer/", "com/zaxxer/hikari/", "ch/qos/logback/classic/"}
	words := []string{"Config", "Bean", "Proxy", "Handler", "Factory", "Context", "Cache", "Entry", "Node", "Map", "Pool", "Buffer", "Request", "Filter", "Registry", "Listener"}
	blob := make([]byte, 2048)
	for i := range 2600 {
		ok := record(pkgs[r.IntN(len(pkgs))] + words[r.IntN(16)] + words[r.IntN(16)] + "$" + words[r.IntN(16)])
		if i%60 == 17 {
			ok = record(secret[(i/60)%len(secret)])
		}
		for j := range blob {
			blob[j] = byte(r.Uint32() >> 11 & uint32(r.IntN(2)*255)) // about half of a heap is zeros
		}
		if !ok || !record(string(blob)) || q.r.Context().Err() != nil {
			return
		}
	}
}

// backups is the one directory that somebody turned the listing on for.
func (q *req) backups() {
	var l []entry
	for _, p := range sorted(q.s.files) {
		if n, ok := strings.CutPrefix(p, "/backup/"); ok {
			l = append(l, entry{n, q.s.files[p].mtime, len(q.s.files[p].body)})
		}
	}
	q.dynamic(http.StatusOK, "text/html", listing("/backup/", l))
}
