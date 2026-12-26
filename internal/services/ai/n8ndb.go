package ai

import (
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/world"
)

const n8nPath = "/root/.n8n/database.sqlite"

func init() { world.AddStore(".n8n/database.sqlite", n8nFile.store()) }

var n8nFile = database[flowThings]{file: func(*identity.Machine) string { return n8nPath }, least: 158, more: 60, fill: n8nRows}

// maxRuns is how much of what a source's workflows gave is in the database, in bytes.
const maxRuns = 512 << 10

func n8nBegan(m *identity.Machine) time.Time { return m.Installed.Add(33 * time.Hour) }

// n8nRuns is the number of the last run of a workflow before anybody came. Those runs are gone: they are kept for two weeks.
func n8nRuns(m *identity.Machine) int { return 1200 + m.Seed.Int("n8n/executions", 9000) }

// n8nCredential is one of those that workflows use. The service never gives away what is in it, but it is in the database,
// under the key in the config beside that.
type n8nCredential struct {
	id, name, kind string
	key            string // what its owner is told of it by
	plain          web.O
	at             time.Time
}

func n8nCredentials(m *identity.Machine) []n8nCredential {
	at := m.Installed.Add(50 * time.Hour)
	id := func(n string) string { return world.Token(m.Seed, "n8n/credential/"+n, web.Alnum, 16) }
	return []n8nCredential{
		{id("1"), "OpenAi account", "openAiApi", "OpenAI key", web.O{"apiKey", world.OpenAIKey(m), "organizationId", "", "url", "https://api.openai.com/v1", "header", false}, at},
		{id("2"), "Postgres account", "postgres", "database password", web.O{"host", m.Story.Host("head"), "database", world.AppDB(m), "user", world.AppDB(m), "password", world.Bait(m).DBPassword, "maxConnections", 100, "allowUnauthorizedCerts", false, "ssl", "disable", "port", 5432, "sshTunnel", false}, at},
	}
}

func (c n8nCredential) sealed(m *identity.Machine) string {
	return sealed(world.N8nKey(m), saltOf(m, "n8n/"+c.id), web.Compact.JSON(c.plain))
}

func n8nBait(m *identity.Machine) []bait.Item {
	l := []bait.Item{{Name: "n8n encryption key", Value: world.N8nKey(m)}}
	for _, c := range n8nCredentials(m) {
		l = append(l, bait.Item{Name: c.key, Value: c.sealed(m)})
	}
	return l
}

// write puts the source's workflows and their runs into the database as it sees that.
func (s *flowThings) write(r *web.Req) {
	s.mu.Lock() // until it is written, or an older state might come last
	defer s.mu.Unlock()
	own := &flowThings{flows: slices.Clone(s.flows), runs: slices.Clone(s.runs), last: s.last}
	n8nFile.write(r, own)
}

func n8nRows(m *identity.Machine, own *flowThings) *sqlitefile.DB {
	text := schema("n8n.sql")
	db := sqlitefile.Read(text)
	began := n8nBegan(m)
	at, first := sqlTime(began), sqlTime(began.Add(-m.Story.Offset("n8n/first", time.Minute, 20*time.Minute)))
	migrated(db, text)
	db.Add("settings", "key value loadOnStartup", []any{"userManagement.isInstanceOwnerSetUp", "true", 1}, []any{"ui.banners.dismissed", `["V1"]`, 1}, []any{"features.ldap", noted(text, "ldap")[0], 1})
	for _, s := range strings.Fields(noted(text, "scopes")[0]) {
		name, about := s, any(nil)
		if s == "annotationTag:create" { // the only one that has words
			name, about = "Create Annotation Tag", "Allows creating new annotation tags."
		}
		db.Add("scope", "slug displayName description", []any{s, name, about})
	}
	last := ""
	for _, l := range noted(text, "role") {
		x := strings.Split(l, "|") // type, slug, name, description, scopes
		db.Add("role", "slug displayName description roleType systemRole createdAt updatedAt", []any{x[1], x[2], x[3], x[0], 1, first, first})
		if x[4] != `"` { // the same as those of the one before
			last = x[4]
		}
		for _, s := range strings.Fields(last) {
			db.Add("role_scope", "roleSlug scopeSlug", []any{x[1], s})
		}
	}
	user, project := m.Seed.UUID("n8n/user"), n8nProject(m)
	name, surname, _ := strings.Cut(m.Story.People[0].Name(), " ")
	db.Add("user", "id email firstName lastName password settings createdAt updatedAt disabled mfaEnabled lastActiveAt roleSlug",
		[]any{user, "admin@" + m.Domain, name, surname, world.Bcrypt(m, "n8n", "$2a$10$"), `{"userActivated":true}`, at, at, 0, 0, m.Boot.UTC().Format("2006-01-02"), "global:owner"})
	id := project.Get("id")
	db.Add("project", "id name type createdAt updatedAt", []any{id, project.Get("name"), "personal", at, at})
	db.Add("project_relation", "projectId userId role createdAt updatedAt", []any{id, user, "project:personalOwner", at, at})
	for _, c := range n8nCredentials(m) {
		db.Add("credentials_entity", "id name data type createdAt updatedAt isManaged", []any{c.id, c.name, c.sealed(m), c.kind, sqlTime(c.at), sqlTime(c.at), 0})
		db.Add("shared_credentials", "credentialsId projectId role createdAt updatedAt", []any{c.id, id, "credential:owner", sqlTime(c.at), sqlTime(c.at)})
	}
	flows, runs := []*n8nFlow{formFlow(m)}, n8nRuns(m)
	if own != nil {
		flows, runs = append(flows, own.flows...), max(runs, own.last)
		n8nExecutions(db, own)
	}
	paths := map[string]bool{}
	for _, f := range flows {
		o := f.json(true)
		part := func(k string) string { return web.Compact.JSON(o.Get(k)) }
		db.Add("workflow_entity", "id name active nodes connections settings pinData versionId triggerCount meta createdAt updatedAt",
			[]any{f.id, f.name, f.active, part("nodes"), part("connections"), part("settings"), part("pinData"), f.version, f.triggers(), part("meta"), sqlTime(f.made), sqlTime(f.last)})
		db.Add("shared_workflow", "workflowId projectId role createdAt updatedAt", []any{f.id, id, "workflow:owner", sqlTime(f.made), sqlTime(f.made)})
		for _, n := range web.List(f.body, "nodes") {
			kind, p := strings.ToLower(web.Str(n, "type")), web.Str(n, "parameters", "path")
			methods := []string{pick(web.Str(n, "parameters", "httpMethod") == "", "GET", web.Str(n, "parameters", "httpMethod"))}
			switch {
			case !f.active || p == "":
				continue
			case strings.HasSuffix(kind, ".formtrigger"):
				methods = []string{"GET", "POST"}
			case !strings.HasSuffix(kind, ".webhook"):
				continue
			}
			for _, x := range methods {
				if k := x + " " + p; !paths[k] {
					paths[k] = true
					db.Add("webhook_entity", "workflowId webhookPath method node", []any{f.id, p, x, web.Str(n, "name")})
				}
			}
		}
	}
	// The workflow that is ours has run that often, for the last time before the runs that are kept.
	ran := m.Boot.Add(-15*24*time.Hour - m.Story.Offset("n8n/ran", time.Minute, 90*time.Hour))
	if since := formFlow(m).last.Add(time.Hour); ran.Before(since) {
		ran = since
	}
	db.Add("workflow_statistics", "count latestEvent name workflowId rootCount", []any{n8nRuns(m), sqlTime(ran), "production_success", formFlow(m).id, n8nRuns(m)}, []any{1, sqlTime(formFlow(m).made.Add(9 * time.Minute)), "data_loaded", formFlow(m).id, 0})
	db.Add("sqlite_sequence", "name seq", []any{"migrations", len(noted(text, "migration"))}, []any{"execution_metadata", 0}, []any{"execution_entity", runs})
	return db
}

// n8nExecutions are the runs of a source's workflows. What the latest gave is there as far as it is not too much.
func n8nExecutions(db *sqlitefile.DB, own *flowThings) {
	left := maxRuns
	whole := make([]bool, len(own.runs))
	for i, x := range slices.Backward(own.runs) {
		if n := weigh(x.data, weigh(x.flow.body, left)); n >= 0 {
			left, whole[i] = n, true
		}
	}
	for i, x := range own.runs {
		db.Add("execution_entity", "id workflowId finished mode startedAt stoppedAt status createdAt", []any{x.id, x.flow.id, !x.failed, x.mode, sqlTime(x.at), sqlTime(x.at.Add(x.took)), pick(x.failed, "error", "success"), sqlTime(x.at)})
		if whole[i] {
			db.Add("execution_data", "executionId workflowData data", []any{x.id, web.Compact.JSON(x.flow.json(true)), flatted(x.data)})
		}
	}
}

// weigh takes what a value is long as JSON, or nearly, from left. It stops when that is below 0, so that what is too
// long costs no more than what is not.
func weigh(v any, left int) int {
	switch v := v.(type) {
	case web.O:
		for i := 0; i < len(v) && left >= 0; i++ {
			left = weigh(v[i], left-1)
		}
	case []any:
		for i := 0; i < len(v) && left >= 0; i++ {
			left = weigh(v[i], left-1)
		}
	case string:
		left -= len(v)
	case web.Raw:
		left -= len(v)
	default:
		left -= 8
	}
	return left - 2
}

// kept is a run as it is remembered: without what is too large in it.
func (x *n8nRun) kept() *n8nRun {
	k := *x
	k.text = strings.Clone(event.Cut(k.text, maxRun))
	if weigh(k.flow.body, 2*maxFlow) < 0 {
		f := *k.flow
		f.body = web.O{}
		k.flow = &f
	}
	if weigh(k.data, maxRuns) < 0 {
		k.data = web.O{"startData", web.O{}, "resultData", web.O{"runData", web.O{}}}
	}
	return &k
}
