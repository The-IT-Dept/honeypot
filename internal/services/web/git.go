package web

import (
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/git"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

// repo is the website's git repository, whole enough for the tools that rebuild one from an exposed .git directory.
type repo struct {
	dotGit map[string][]byte // files under .git
	work   map[string]string // the checked-out files
}

func sorted[V any](m map[string]V) []string {
	l := make([]string, 0, len(m))
	for k := range m {
		l = append(l, k)
	}
	sort.Strings(l)
	return l
}

// repo is the one that the site was deployed from.
func (s *site) repo() *repo {
	s.cloned.Do(func() { s.work = repository(s.m, s.k, s.own.Files) })
	return s.work
}

// uploads is the directory that the site keeps out of it.
func repository(m *identity.Machine, k secrets, uploads string) *repo {
	r := &repo{dotGit: map[string][]byte{}}
	at := deployed(m)
	project := m.Story.Name(story.Repository, "web")
	name := path.Base(project)
	pick := func(label string, l ...string) string { return m.Pick("web/git/"+label, l...) }
	first := map[string]string{
		"README.md":         "# " + name + "\n\n" + pick("about", "The page and API in front of vLLM on the GPU nodes.", "Portal for jobs and models.", "What "+m.Story.Team+" uses to submit work.", "Web front end of "+m.Story.Project+".") + "\n\n" + say(m, "    docker compose up -d\n|    docker compose up -d --build\n|Run `docker compose up`.\n|Copy `.env` from the old host first.\n") + say(m, "|\nDeploys from main with `.gitlab-ci.yml`.\n|\nCI deploys main.\n"),
		".gitignore":        ignored(m, uploads),
		"public/index.php":  "<?php\n" + say(m, "|\n|\ndeclare(strict_types=1);\n\n") + say(m, "|// "+name+"\n|/* "+name+", "+m.Story.Team+" */\n") + "require " + say(m, "__DIR__ . '/../vendor/autoload.php'|dirname(__DIR__) . '/vendor/autoload.php'|__DIR__.'/../vendor/autoload.php'|'../vendor/autoload.php'") + ";\n" + say(m, "|\n") + say(m, "$app|$application|$kernel|$site") + " = require " + say(m, "__DIR__ . '/../bootstrap/app.php'|__DIR__.'/../bootstrap.php'|'../app/bootstrap.php'") + ";\n" + say(m, "$app|$application|$kernel|$site") + "->" + say(m, "run|handle|start|serve") + "();\n",
		"config/deploy.yml": fmt.Sprintf("service: "+name+"\nservers:\n  - %s\nuser: %s\nregistry: registry.%s:5000\n", m.Hostname, k.bot, m.Domain),
		".env":              env(m, k, "production"),
	}
	r.work = map[string]string{}
	for p, b := range first {
		if p != ".env" {
			r.work[p] = b
		}
	}
	r.work[".gitignore"] += say(m, ".env\n|.env\n.env.*\n|.env*\n|/.env\n|.env\n!.env.example\n")
	r.work["docker-compose.yml"] = fmt.Sprintf("services:\n  gateway:\n    image: registry.%s:5000/"+name+":latest\n    env_file: .env\n    network_mode: host\n    restart: unless-stopped\n  postgres:\n    image: postgres:16\n    environment:\n      POSTGRES_USER: %[3]s\n      POSTGRES_PASSWORD: %[2]s\n      POSTGRES_DB: %[3]s\n    ports:\n      - \"5432:5432\"\n  redis:\n    image: redis:6\n    ports:\n      - \"6379:6379\"\n", m.Domain, k.DBPassword, world.AppDB(m))
	r.work[".gitlab-ci.yml"] = fmt.Sprintf("stages: [build, deploy]\n\nbuild:\n  stage: build\n  script:\n    - docker login -u ci -p $REGISTRY_PASSWORD registry.%s:5000\n    - docker build -t registry.%[1]s:5000/"+name+":latest .\n    - docker push registry.%[1]s:5000/"+name+":latest\n\ndeploy:\n  stage: deploy\n  only: [main]\n  script:\n    - ssh %s@%s ./deploy.sh "+name+":latest\n", m.Domain, k.bot, m.Hostname)

	disk := git.Repo{Disk: git.Memory(r.dotGit)}
	host := fmt.Sprintf("https://%s:%s@git.%s/"+project+".git", k.person, k.GitLab, m.Domain)
	_ = git.Create(disk.Disk, "main", "[remote \"origin\"]\n\turl = "+host+"\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n")
	var parents []string
	var tree map[string]git.File
	commit := func(files map[string]string, who string, when time.Time, message, verb string) {
		by := git.Person{Name: who, Email: who + "@" + m.Domain, At: when.UTC()}
		tree = map[string]git.File{}
		for p, b := range files {
			id, _ := disk.Put("blob", []byte(b))
			tree[p] = git.File{Mode: git.Plain, ID: id}
		}
		id, _ := disk.PutTree(tree)
		id, _ = disk.PutCommit(git.Commit{Tree: id, Parents: parents, Author: by, Committer: by, Message: message + "\n"})
		_ = disk.SetRef("refs/heads/main", id, by, verb+": "+message)
		_ = disk.SetRef("refs/remotes/origin/main", id, by, "update by push")
		parents = []string{id}
	}
	began := m.Installed.Add(m.Story.Offset("web/git/first", 25*time.Hour, 200*time.Hour))
	commit(first, k.person, began, pick("first", "import", "first commit", "initial import", "init", "add portal", "start"), "commit (initial)")
	second := map[string]string{}
	for p, b := range first {
		second[p] = b
	}
	delete(second, ".env")
	second[".gitignore"] = r.work[".gitignore"]
	commit(second, k.person, began.Add(m.Story.Offset("web/git/second", 3*time.Minute, 90*time.Hour)), pick("oops", "remove .env from repo, oops", "untrack .env", "ignore env files", "rm secrets", "stop tracking .env", "move settings out of the repo"), "commit")
	last := pick("last", "compose file and CI", "add docker-compose", "pipeline", "deploy from CI", "compose + deploy job", "build image in CI")
	kept := parents[0]
	commit(r.work, k.admin, at.Add(-m.Story.Offset("web/git/last", 2*time.Minute, 5*time.Hour)), last, "commit")

	// What else a repository in use has: another branch, a release, and something put aside in a hurry.
	head, by := parents[0], git.Person{Name: k.admin, Email: k.admin + "@" + m.Domain, At: at.UTC()}
	aside := map[string]git.File{}
	for p, f := range tree {
		aside[p] = f
	}
	id, _ := disk.Put("blob", []byte(first["config/deploy.yml"]+"registry_user: ci\nregistry_password: "+k.Registry+"\n"))
	aside["config/deploy.yml"] = git.File{Mode: git.Plain, ID: id}
	on := " on main: " + git.Short(head) + " " + last
	id, _ = disk.PutTree(tree)
	staged, _ := disk.PutCommit(git.Commit{Tree: id, Parents: []string{head}, Author: by, Committer: by, Message: "index" + on + "\n"})
	id, _ = disk.PutTree(aside)
	id, _ = disk.PutCommit(git.Commit{Tree: id, Parents: []string{head, staged}, Author: by, Committer: by, Message: "WIP" + on + "\n"})
	_ = disk.SetRef("refs/stash", id, by, "WIP"+on)
	branch := pick("branch", "develop", "dev", "staging", "develop", "master", "next")
	_ = disk.Pack(map[string]string{"refs/heads/" + branch: kept, "refs/remotes/origin/" + branch: kept, "refs/tags/v" + pick("tag", "0.1", "0.1.0", "0.2", "1.0", "1.0.0"): kept})
	r.dotGit["ORIG_HEAD"] = []byte(kept + "\n")
	r.dotGit["FETCH_HEAD"] = []byte(head + "\t\tbranch 'main' of https://git." + m.Domain + "/" + project + "\n" + kept + "\tnot-for-merge\tbranch '" + branch + "' of https://git." + m.Domain + "/" + project + "\n")
	// Its hook keeps the two lists that a clone by plain HTTP begins with.
	r.dotGit["hooks/post-update"] = []byte("#!/bin/sh\nexec git update-server-info\n")
	var refs strings.Builder
	all := disk.Refs("refs")
	for _, n := range sorted(all) {
		refs.WriteString(all[n] + "\t" + n + "\n")
	}
	r.dotGit["info/refs"], r.dotGit["objects/info/packs"] = []byte(refs.String()), []byte("\n")

	r.dotGit["COMMIT_EDITMSG"] = []byte(last + "\n")
	dev, inode := 2048+m.Seed.Int("web/git/disk", 700), 1<<18+m.Seed.Int("web/git/inode", 60<<20)
	var index []git.Staged // as it is just after a checkout
	for i, p := range sorted(tree) {
		index = append(index, git.Staged{Path: p, File: tree[p], Size: int64(len(r.work[p])), At: at.Truncate(time.Second), Dev: dev, Inode: inode + i, UID: 33, GID: 33})
	}
	_ = disk.SetIndex(index)
	return r
}

// ignored is what the project keeps out of its repository: some of what such projects do.
func ignored(m *identity.Machine, uploads string) string {
	l := []string{uploads + "/"}
	for _, x := range []string{"vendor/|/vendor|/vendor/", "node_modules/|/node_modules|node_modules", "*.log|logs/|/storage/*.log|npm-debug.log", ".DS_Store|Thumbs.db|*.swp|.idea/|.vscode/", "/public/build|/dist|dist/|build/|public/hot", "__pycache__/|*.pyc|.venv/|.phpunit.result.cache|.phpunit.cache", "*.sql|*.sql.gz|*.bak|/backup/", "docker-compose.override.yml|auth.json|*.pem|*.key"} {
		if m.Seed.Int("web/git/ignore/"+x, 3) > 0 {
			l = append(l, say(m, x))
		}
	}
	m.Seed.Rand("web/git/ignore").Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	return say(m, "|# dependencies and builds\n|# local\n") + strings.Join(l, "\n") + "\n"
}

// SourceOf is the site's repository as the git server has it, and its name there.
func SourceOf(m *identity.Machine) (name string, files git.Memory) {
	s := &site{m: m, k: secretsOf(m)}
	return m.Story.Name(story.Repository, "web"), repository(m, s.k, s.ownPages().Files).dotGit
}
