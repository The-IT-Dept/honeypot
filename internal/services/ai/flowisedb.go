package ai

import (
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { world.AddStore(".flowise/database.sqlite", flowiseFile.store()) }

var flowiseFile = database[flowiseHouse]{file: func(*identity.Machine) string { return "/root/.flowise/database.sqlite" }, least: 76, more: 60, fill: flowiseRows}

// flowiseCredentials are those that its nodes use, encrypted under the key that lies beside the database.
func flowiseCredentials(m *identity.Machine) []n8nCredential {
	var l []n8nCredential
	for i, c := range []n8nCredential{
		{name: "vllm", kind: "openAIApi", key: "model gateway key", plain: web.O{"openAIApiKey", world.GatewayKey(m)}},
		{name: "openai", kind: "openAIApi", key: "OpenAI key", plain: web.O{"openAIApiKey", world.OpenAIKey(m)}},
		{name: "anthropic", kind: "anthropicApi", key: "Anthropic key", plain: web.O{"anthropicApiKey", world.AnthropicKey(m)}},
		{name: world.AppDB(m), kind: "PostgresApi", key: "database password", plain: web.O{"user", world.AppDB(m), "password", world.Bait(m).DBPassword}},
	} {
		c.id, c.at = m.Seed.UUID("flowise/credential/"+itoa(i)), flowiseAt(m).Add(time.Duration(i*i*9+4)*time.Minute)
		l = append(l, c)
	}
	return l
}

func flowiseSealed(m *identity.Machine, c n8nCredential) string {
	return sealed(world.FlowiseSecret(m), saltOf(m, "flowise/"+c.id), web.Compact.JSON(c.plain))
}

func flowiseBait(m *identity.Machine) []bait.Item {
	l := []bait.Item{{Name: "Flowise encryption key", Value: world.FlowiseSecret(m)}}
	for _, c := range flowiseCredentials(m) {
		l = append(l, bait.Item{Name: c.key, Value: flowiseSealed(m, c)})
	}
	return l
}

// flowiseRole is the identifier of a role: the first is the owner's. SQLite makes them itself, in a form of its own.
func flowiseRole(m *identity.Machine, i int) string {
	label := "flowise/role"
	if i > 0 {
		label += "/" + itoa(i)
	}
	s := []byte(m.Seed.UUID(label))
	s[14], s[19] = '1', '8'
	return string(s)
}

// write puts the source's flows into the database as it sees that.
func (s *flowiseHouse) write(r *web.Req) {
	s.mu.Lock() // until it is written, or an older state might come last
	defer s.mu.Unlock()
	own := &flowiseHouse{flows: slices.Clone(s.flows)}
	flowiseFile.write(r, own)
}

func flowiseRows(m *identity.Machine, own *flowiseHouse) *sqlitefile.DB {
	accounts := m.Story.Release("flowise").Version[0] != '2'
	text := schema(pick(accounts, "flowise3.sql", "flowise2.sql"))
	db := sqlitefile.Read(text)
	migrated(db, text)
	at := flowiseAt(m)
	began := sqlTime(at)
	space, in := m.Seed.UUID("flowise/workspace"), "" // where everything is, in the releases that have such
	add := func(table, cols string, row ...any) {
		if in != "" {
			cols, row = cols+in, append(row, space)
		}
		db.Add(table, cols, row)
	}
	if accounts {
		in = " workspaceId"
		first := at.Add(-m.Story.Offset("flowise/first", time.Minute, 20*time.Minute)).UTC().Format("2006-01-02 15:04:05")
		for i, l := range noted(text, "role") {
			x := strings.SplitN(l, "|", 4)
			db.Add("role", "id name description permissions createdDate updatedDate", []any{flowiseRole(m, i), x[1], x[2], x[3], first, first})
		}
		u := flowiseUser(m, flowiseOwner(m), nil, nil, at)
		id, org := u.Get("id"), m.Seed.UUID("flowise/organization")
		const made = " createdDate updatedDate createdBy updatedBy"
		db.Add("user", "id name email credential status"+made, []any{id, u.Get("name"), u.Get("email"), u.Get("credential"), "active", began, began, id, id})
		db.Add("organization", "id name"+made, []any{org, "Default Organization", began, began, id, id})
		db.Add("organization_user", "organizationId userId roleId status"+made, []any{org, id, flowiseRole(m, 0), "active", began, began, id, id})
		db.Add("workspace", "id name organizationId"+made, []any{space, "Default Workspace", org, began, began, id, id})
		db.Add("workspace_user", "workspaceId userId roleId status lastLogin"+made, []any{space, id, flowiseRole(m, 0), "active", sqlTime(m.Boot.Add(m.Story.Offset("flowise/login", time.Minute, 5*time.Hour))), began, began, id, id})
		k := flowiseKeyRow(m) // the older ones keep it in a file of their own
		db.Add("apikey", "id apiKey apiSecret keyName createdDate updatedDate workspaceId", []any{k.Get("id"), k.Get("apiKey"), k.Get("apiSecret"), k.Get("keyName"), began, began, space})
	}
	for _, c := range flowiseCredentials(m) {
		add("credential", "id name credentialName encryptedData createdDate updatedDate", c.id, c.name, c.kind, flowiseSealed(m, c), sqlTime(c.at), sqlTime(c.at))
	}
	for _, v := range flowiseVariables(m) {
		add("variable", "id name value type createdDate updatedDate", columns(v, "id name value type createdDate updatedDate")...)
	}
	flows := flowiseOwn(m)
	if own != nil {
		flows = append(flows, own.flows...)
	}
	for _, f := range flows {
		const cols = "id name flowData deployed isPublic apikeyid chatbotConfig apiConfig analytic speechToText followUpPrompts category type createdDate updatedDate"
		add("chat_flow", cols, columns(f, cols)...)
	}
	return db
}

// columns are the values of an answer by their names, as TypeORM writes them.
func columns(v any, names string) (l []any) {
	o, _ := v.(web.O)
	for n := range strings.FieldsSeq(names) {
		x := o.Get(n)
		if s, ok := x.(string); ok && strings.HasSuffix(n, "Date") {
			if t, err := time.Parse("2006-01-02T15:04:05.000Z", s); err == nil {
				x = sqlTime(t)
			}
		}
		l = append(l, x)
	}
	return l
}
