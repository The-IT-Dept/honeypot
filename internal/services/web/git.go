package web

import (
	"bytes"
	"compress/zlib"
	"crypto/sha1" //nolint:gosec // git's object names
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

// repo is the website's git repository, whole enough for the tools that rebuild one from an exposed .git directory.
type repo struct {
	dotGit map[string][]byte // files under .git
	work   map[string]string // the checked-out files
}

func (r *repo) object(kind string, data []byte) string {
	b := append(fmt.Appendf(nil, "%s %d\x00", kind, len(data)), data...)
	sum := sha1.Sum(b) //nolint:gosec // git's object names
	id := hex.EncodeToString(sum[:])
	var z bytes.Buffer
	w := zlib.NewWriter(&z)
	_, _ = w.Write(b)
	_ = w.Close()
	r.dotGit["objects/"+id[:2]+"/"+id[2:]] = z.Bytes()
	return id
}

// tree writes the directory at prefix and everything below it.
func (r *repo) tree(files map[string]string, prefix string) string {
	kids := map[string]string{} // name, with a slash for a directory as git sorts them, to object
	for p, body := range files {
		rest, ok := strings.CutPrefix(p, prefix)
		if !ok {
			continue
		}
		if dir, _, deeper := strings.Cut(rest, "/"); deeper {
			if kids[dir+"/"] == "" {
				kids[dir+"/"] = r.tree(files, prefix+dir+"/")
			}
		} else {
			kids[rest] = r.object("blob", []byte(body))
		}
	}
	var b []byte
	for _, n := range sorted(kids) {
		mode := "100644"
		if strings.HasSuffix(n, "/") {
			mode = "40000"
		}
		id, _ := hex.DecodeString(kids[n])
		b = append(append(b, mode+" "+strings.TrimSuffix(n, "/")+"\x00"...), id...)
	}
	return r.object("tree", b)
}

func sorted[V any](m map[string]V) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

func repository(m *identity.Machine, k secrets) *repo {
	r := &repo{dotGit: map[string][]byte{}}
	at := deployed(m)
	project := m.Story.Name(story.Repository, "web")
	name := path.Base(project)
	say := func(label string, l ...string) string { return m.Seed.Pick("web/git/"+label, l...) }
	first := map[string]string{
		"README.md":         "# " + name + "\n\n" + say("about", "The page and API in front of vLLM on the GPU nodes.", "Portal for jobs and models.", "What "+m.Story.Team+" uses to submit work.", "Web front end of "+m.Story.Project+".") + "\n\n    docker compose up -d\n\nDeploys from main with `.gitlab-ci.yml`.\n",
		".gitignore":        "/vendor/\n/node_modules/\n/uploads/\n*.log\n",
		"public/index.php":  "<?php\n\nrequire __DIR__ . '/../vendor/autoload.php';\n\n$app = require __DIR__ . '/../bootstrap/app.php';\n$app->run();\n",
		"config/deploy.yml": fmt.Sprintf("service: "+name+"\nservers:\n  - %s\nuser: %s\nregistry: registry.%s:5000\n", m.Hostname, k.bot, m.Domain),
		".env":              env(m, k, "production"),
	}
	r.work = map[string]string{}
	for p, b := range first {
		if p != ".env" {
			r.work[p] = b
		}
	}
	r.work[".gitignore"] += ".env\n.env.*\n"
	r.work["docker-compose.yml"] = fmt.Sprintf("services:\n  gateway:\n    image: registry.%s:5000/"+name+":latest\n    env_file: .env\n    network_mode: host\n    restart: unless-stopped\n  postgres:\n    image: postgres:16\n    environment:\n      POSTGRES_USER: %[3]s\n      POSTGRES_PASSWORD: %[2]s\n      POSTGRES_DB: %[3]s\n    ports:\n      - \"5432:5432\"\n  redis:\n    image: redis:6\n    ports:\n      - \"6379:6379\"\n", m.Domain, k.DBPassword, world.AppDB(m))
	r.work[".gitlab-ci.yml"] = fmt.Sprintf("stages: [build, deploy]\n\nbuild:\n  stage: build\n  script:\n    - docker login -u ci -p $REGISTRY_PASSWORD registry.%s:5000\n    - docker build -t registry.%[1]s:5000/"+name+":latest .\n    - docker push registry.%[1]s:5000/"+name+":latest\n\ndeploy:\n  stage: deploy\n  only: [main]\n  script:\n    - ssh %s@%s ./deploy.sh "+name+":latest\n", m.Domain, k.bot, m.Hostname)

	var logs strings.Builder
	parent := ""
	commit := func(files map[string]string, who string, when time.Time, message, verb string) {
		by := fmt.Sprintf("%s <%s@%s> %d +0000", who, who, m.Domain, when.Unix())
		b := "tree " + r.tree(files, "") + "\n"
		old := strings.Repeat("0", 40)
		if parent != "" {
			b += "parent " + parent + "\n"
			old = parent
		}
		parent = r.object("commit", []byte(b+"author "+by+"\ncommitter "+by+"\n\n"+message+"\n"))
		fmt.Fprintf(&logs, "%s %s %s\t%s: %s\n", old, parent, by, verb, message)
	}
	commit(first, k.person, m.Installed.Add(40*time.Hour), say("first", "import", "first commit", "initial import", "init", "add portal", "start"), "commit (initial)")
	second := map[string]string{}
	for p, b := range first {
		second[p] = b
	}
	delete(second, ".env")
	second[".gitignore"] = r.work[".gitignore"]
	commit(second, k.person, m.Installed.Add(41*time.Hour), say("oops", "remove .env from repo, oops", "untrack .env", "ignore env files", "rm secrets", "stop tracking .env", "move settings out of the repo"), "commit")
	last := say("last", "compose file and CI", "add docker-compose", "pipeline", "deploy from CI", "compose + deploy job", "build image in CI")
	commit(r.work, k.admin, at.Add(-20*time.Minute), last, "commit")

	put := func(p, s string) { r.dotGit[p] = []byte(s) }
	put("HEAD", "ref: refs/heads/main\n")
	put("refs/heads/main", parent+"\n")
	put("refs/remotes/origin/main", parent+"\n")
	put("logs/HEAD", logs.String())
	put("logs/refs/heads/main", logs.String())
	put("logs/refs/remotes/origin/main", logs.String())
	put("config", fmt.Sprintf("[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n[remote \"origin\"]\n\turl = https://%s:%s@git.%s/"+project+".git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n", k.person, k.GitLab, m.Domain))
	put("description", "Unnamed repository; edit this file 'description' to name the repository.\n")
	put("info/exclude", "# git ls-files --others --exclude-from=.git/info/exclude\n# Lines that start with '#' are comments.\n# For a project mostly in C, the following would be a good set of\n# exclude patterns (uncomment them if you want to use them):\n# *.[oa]\n# *~\n")
	put("COMMIT_EDITMSG", last+"\n")
	r.dotGit["index"] = r.index(at)
	return r
}

// index is the staging area, version 2, as it is just after a checkout.
func (r *repo) index(at time.Time) []byte {
	b := binary.BigEndian.AppendUint32([]byte("DIRC\x00\x00\x00\x02"), uint32(len(r.work)))
	for i, p := range sorted(r.work) {
		start := len(b)
		for _, v := range []uint32{uint32(at.Unix()), 0, uint32(at.Unix()), 0, 2306, uint32(7340100 + i), 0o100644, 33, 33, uint32(len(r.work[p]))} {
			b = binary.BigEndian.AppendUint32(b, v)
		}
		data := append(fmt.Appendf(nil, "blob %d\x00", len(r.work[p])), r.work[p]...)
		sum := sha1.Sum(data) //nolint:gosec // git's object names
		b = binary.BigEndian.AppendUint16(append(b, sum[:]...), uint16(len(p)))
		b = append(b, p...)
		b = append(b, make([]byte, 8-(len(b)-start)%8)...)
	}
	sum := sha1.Sum(b) //nolint:gosec // git's checksum
	return append(b, sum[:]...)
}
