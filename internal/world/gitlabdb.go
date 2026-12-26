package world

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
)

const diffRows = 520 // of a part of the dump

// gitlabDump is the database in a backup of GitLab: the users, tokens and projects that the server shows, and what takes
// most of the room in a real one, the commits of every version of every merge request.
func gitlabDump(m *identity.Machine, projects []*Project, at time.Time, size int64) *big.Gzipped {
	seed := m.Seed.Rand("gitlab/dump").Uint64()
	n := max(2, int(size/big.Room))
	began := m.Installed.Add(5 * time.Hour)
	text := func(i int) []byte {
		var b bytes.Buffer
		if i == 0 {
			first, _ := gitlabTables(m, projects, began, at)
			b.WriteString(first)
		}
		var id [32]byte
		for k := range diffRows {
			row := uint64(i*diffRows + k) //nolint:gosec // not negative
			binary.LittleEndian.PutUint64(id[:], big.Mix(seed+row*3))
			binary.LittleEndian.PutUint64(id[8:], big.Mix(seed+row*3+1))
			binary.LittleEndian.PutUint64(id[16:], big.Mix(seed+row*3+2))
			when := began.Add(at.Sub(began) / time.Duration(n*diffRows) * time.Duration(i*diffRows+k)).UTC().Format("2006-01-02 15:04:05")
			who := id[23]%3 + 2
			fmt.Fprintf(&b, "%s\t%s\t%d\t%d\t\\\\x%x\t{}\t%d\t%d\n", when, when, 1+row/7, row%7, id[:20], who, who)
		}
		if i == n-1 {
			_, last := gitlabTables(m, projects, began, at)
			b.WriteString(last)
		}
		return b.Bytes()
	}
	return &big.Gzipped{Text: text, N: n, At: at}
}

// gitlabTables is what stands before and after the rows of the largest table.
func gitlabTables(m *identity.Machine, projects []*Project, began, at time.Time) (first, last string) {
	var b strings.Builder
	stamp := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05.000000") }
	b.WriteString("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 16.10\n-- Dumped by pg_dump version 16.10\n\nSET statement_timeout = 0;\nSET lock_timeout = 0;\nSET idle_in_transaction_session_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\nSELECT pg_catalog.set_config('search_path', '', false);\nSET check_function_bodies = false;\nSET xmloption = content;\nSET client_min_messages = warning;\nSET row_security = off;\n\n")
	type table struct{ name, cols, rows string }
	users := append([]string{"root"}, func() []string { s := Staff(m); return s[:] }()...)
	var people, spaces, routes, repos, vars strings.Builder
	for i, u := range users {
		name, admin := u, "f"
		if i == 0 {
			name, admin = "Administrator", "t"
		}
		mail := u + "@" + m.Domain
		if i == 0 {
			mail = "admin@example.com" // as every new one has it
		}
		seen := m.Story.Ago("gitlab/seen/"+u, time.Duration(6+30*i)*time.Hour, at)
		fmt.Fprintf(&people, "%d\t%s\t%s\t%d\t%s\t%s\t%s\t%s\t%s\t%s\tactive\t0\n", i+1, mail, Bcrypt(m, "gitlab/user/"+u, "$2a$10$"), 3+m.Seed.Int("gitlab/logins/"+u, 200), stamp(at.Add(-seen)), stamp(began), stamp(at.Add(-seen)), name, admin, u)
		fmt.Fprintf(&spaces, "%d\t%s\t%s\t%d\t%s\t%s\tUser\t\\N\t%d\n", i+1, name, u, i+1, stamp(began), stamp(began), 0)
		fmt.Fprintf(&routes, "%d\t%d\tNamespace\t%s\t%s\t%s\n", i+1, i+1, u, stamp(began), stamp(began))
	}
	groups, route, variable := map[string]int{}, len(users), 0
	for _, p := range projects {
		g, ok := groups[p.Group()]
		if !ok {
			g = len(users) + len(groups) + 1
			groups[p.Group()] = g
			route++
			fmt.Fprintf(&spaces, "%d\t%s\t%[2]s\t\\N\t%s\t%[3]s\tGroup\t\\N\t0\n", g, p.Group(), stamp(began))
			fmt.Fprintf(&routes, "%d\t%d\tNamespace\t%s\t%s\t%s\n", route, g, p.Group(), stamp(began), stamp(began))
		}
		route++
		fmt.Fprintf(&repos, "%d\t%s\t%[2]s\t%s\t%s\t%s\t1\t%d\t%s\t0\tdefault\n", p.ID, p.Name(), copyText.Replace(p.About), stamp(p.Created), stamp(p.Active), g, stamp(p.Active))
		fmt.Fprintf(&routes, "%d\t%d\tProject\t%s\t%s\t%s\n", route, p.ID, p.Path, stamp(p.Created), stamp(p.Created))
		for _, v := range p.Variables {
			variable++
			// It is encrypted under a key of gitlab-secrets.json.
			label := "gitlab/var/" + p.Path + "/" + v.Key
			kind := 1
			if v.File {
				kind = 2
			}
			fmt.Fprintf(&vars, "%d\t%s\t%s\\n\t%s\\n\t%d\tt\t%t\t%d\t*\n", variable, v.Key, base64.StdEncoding.EncodeToString(noiseOf(m, label, len(v.Value)+16)), base64.StdEncoding.EncodeToString(noiseOf(m, label+"/iv", 12)), p.ID, v.Masked, kind)
		}
	}
	tokens := ""
	if t := Bait(m).GitLab; t != "" { // its digest has a salt from gitlab-secrets.json, as GitLab makes it
		sum := sha256.Sum256([]byte(t + Token(m.Seed, "gitlab/db", "0123456789abcdef", 128)[:32]))
		tokens = fmt.Sprintf("1\t3\t%s\tf\t\\N\t%s\t%s\t--- []\\n\tf\t%s\n", m.Pick("gitlab/token/name", "cli", "laptop", "clone", "api"), stamp(began.Add(27*time.Hour)), stamp(began.Add(27*time.Hour)), base64.StdEncoding.EncodeToString(sum[:]))
		tokens = strings.Replace(tokens, "--- []", "---\\n- api\\n- read_repository\\n- write_repository", 1)
	}
	tables := []table{
		{"ci_variables", "id bigint NOT NULL; key character varying NOT NULL; encrypted_value text; encrypted_value_iv character varying; project_id bigint NOT NULL; protected boolean DEFAULT false NOT NULL; masked boolean DEFAULT false NOT NULL; variable_type smallint DEFAULT 1 NOT NULL; environment_scope character varying DEFAULT '*'::character varying NOT NULL", vars.String()},
		{"merge_request_diff_commits", "authored_date timestamp without time zone; committed_date timestamp without time zone; merge_request_diff_id bigint NOT NULL; relative_order integer NOT NULL; sha bytea NOT NULL; trailers jsonb DEFAULT '{}'::jsonb; commit_author_id bigint; committer_id bigint", ""},
		{"namespaces", "id bigint NOT NULL; name character varying NOT NULL; path character varying NOT NULL; owner_id bigint; created_at timestamp without time zone; updated_at timestamp without time zone; type character varying DEFAULT 'User'::character varying NOT NULL; parent_id bigint; visibility_level integer DEFAULT 20 NOT NULL", spaces.String()},
		{"personal_access_tokens", "id bigint NOT NULL; user_id bigint NOT NULL; name character varying NOT NULL; revoked boolean DEFAULT false; expires_at date; created_at timestamp without time zone NOT NULL; updated_at timestamp without time zone NOT NULL; scopes character varying DEFAULT '--- []\n'::character varying NOT NULL; impersonation boolean DEFAULT false NOT NULL; token_digest character varying", tokens},
		{"projects", "id bigint NOT NULL; name character varying; path character varying; description text; created_at timestamp without time zone; updated_at timestamp without time zone; creator_id bigint; namespace_id bigint NOT NULL; last_activity_at timestamp without time zone; visibility_level integer DEFAULT 0 NOT NULL; repository_storage character varying DEFAULT 'default'::character varying NOT NULL", repos.String()},
		{"routes", "id bigint NOT NULL; source_id bigint NOT NULL; source_type character varying NOT NULL; path character varying NOT NULL; created_at timestamp without time zone; updated_at timestamp without time zone", routes.String()},
		{"users", "id bigint NOT NULL; email character varying DEFAULT ''::character varying NOT NULL; encrypted_password character varying DEFAULT ''::character varying NOT NULL; sign_in_count integer DEFAULT 0; current_sign_in_at timestamp without time zone; created_at timestamp without time zone; updated_at timestamp without time zone; name character varying; admin boolean DEFAULT false NOT NULL; username character varying; state character varying; failed_attempts integer DEFAULT 0", people.String()},
	}
	about := func(name, kind string) string {
		return "--\n-- " + pick(kind == "TABLE DATA", "Data for ", "") + "Name: " + name + "; Type: " + kind + "; Schema: public; Owner: -\n--\n\n"
	}
	for _, t := range tables {
		b.WriteString(about(t.name, "TABLE") + "CREATE TABLE public." + t.name + " (\n    " + strings.ReplaceAll(t.cols, "; ", ",\n    ") + "\n);\n\n\n")
	}
	for _, t := range tables {
		var names []string
		for c := range strings.SplitSeq(t.cols, "; ") {
			n, _, _ := strings.Cut(c, " ")
			names = append(names, n)
		}
		b.WriteString(about(t.name, "TABLE DATA") + "COPY public." + t.name + " (" + strings.Join(names, ", ") + ") FROM stdin;\n" + t.rows)
		if t.name == "merge_request_diff_commits" { // its rows come here
			first = b.String()
			b.Reset()
		}
		b.WriteString("\\.\n\n\n")
	}
	for _, t := range tables {
		if t.name != "merge_request_diff_commits" {
			b.WriteString("ALTER TABLE ONLY public." + t.name + "\n    ADD CONSTRAINT " + t.name + "_pkey PRIMARY KEY (id);\n\n\n")
		}
	}
	b.WriteString("--\n-- PostgreSQL database dump complete\n--\n\n")
	return first, b.String()
}

var copyText = strings.NewReplacer("\\", `\\`, "\n", `\n`, "\r", `\r`, "\t", `\t`)

// packedFiles is one of the archives in a backup of GitLab: a gzipped tar file of what people uploaded, which is packed
// itself and looks like noise.
func packedFiles(m *identity.Machine, kind string, at time.Time, size int64) *big.Gzipped {
	const parts, room = 4, 31_000 // of each file, and what of it goes into one part
	seed := m.Seed.Rand("gitlab/files/" + kind).Uint64()
	n := max(1, int(size/big.Room/parts))
	return &big.Gzipped{N: n * parts, At: at, Text: func(i int) []byte {
		file, k := i/parts, i%parts
		x := big.Mix(seed + uint64(file)) //nolint:gosec // not negative
		whole := (parts-1)*room + int(x>>40)%room
		var b bytes.Buffer
		if k == 0 {
			if i == 0 {
				_ = tar.NewWriter(&b).WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0o700, Uid: 998, Gid: 998, Uname: "git", Gname: "git", ModTime: m.Installed, Format: tar.FormatGNU})
			}
			when := m.Installed.Add(at.Sub(m.Installed) / time.Duration(n) * time.Duration(file)).Truncate(time.Second)
			h := fmt.Sprintf("%016x%016x%016x%016x", x, big.Mix(x), big.Mix(x+1), big.Mix(x+2))
			name := map[string]string{
				"uploads":   "./@hashed/" + h[:2] + "/" + h[2:4] + "/" + h + "/" + h[32:] + "/image.png",
				"builds":    "./" + when.Format("2006_01") + "/" + strconv.Itoa(int(x%9)+1) + "/" + strconv.Itoa(1000+file) + ".log.gz",
				"artifacts": "./" + h[:2] + "/" + h[2:4] + "/" + h + "/" + when.Format("2006_01_02") + "/" + strconv.Itoa(1000+file) + "/" + strconv.Itoa(2000+3*file) + "/artifacts.zip",
				"lfs":       "./" + h[:2] + "/" + h[2:4] + "/" + h[4:],
				"packages":  "./" + h[:2] + "/" + h[2:4] + "/" + h + "/packages/" + strconv.Itoa(file/3+1) + "/files/" + strconv.Itoa(file+1) + "/package.tgz",
			}[kind]
			_ = tar.NewWriter(&b).WriteHeader(&tar.Header{Name: name, Size: int64(whole), Mode: 0o644, Uid: 998, Gid: 998, Uname: "git", Gname: "git", ModTime: when, Format: tar.FormatGNU})
		}
		left := min(room, whole-k*room)
		p := make([]byte, (left+7)&^7)
		for o := 0; o < len(p); o += 8 {
			binary.LittleEndian.PutUint64(p[o:], big.Mix(x^uint64(k*room+o)<<8)) //nolint:gosec // not negative
		}
		b.Write(p[:left])
		if k == parts-1 {
			b.Write(make([]byte, -whole&511))
		}
		if i == n*parts-1 {
			b.Write(make([]byte, 1024))
		}
		return b.Bytes()
	}}
}

// noFiles is a gzipped tar file of an empty directory.
func noFiles(at time.Time) []byte {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	w := tar.NewWriter(z)
	_ = w.WriteHeader(&tar.Header{Typeflag: tar.TypeDir, Name: "./", Mode: 0o700, Uid: 998, Gid: 998, Uname: "git", Gname: "git", ModTime: at.Truncate(time.Second), Format: tar.FormatGNU})
	_ = w.Close()
	_ = z.Close()
	return b.Bytes()
}
