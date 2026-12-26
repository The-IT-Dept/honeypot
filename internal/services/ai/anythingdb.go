package ai

import (
	"cmp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { world.AddStore("storage/anythingllm.db", anythingFile.store()) }

var anythingFile = database[anythingRoom]{file: func(m *identity.Machine) string { return world.AnythingHome(m) + "/server/storage/anythingllm.db" }, least: 77, more: 50, fill: anythingRows}

// anythingChats is the number of the last chat before a source came. The product's owners cleared those.
func anythingChats(m *identity.Machine) int { return 39 + m.Seed.Int("anythingllm/chats", 900) }

// write puts what the source made into the database as it sees that.
func (s *anythingRoom) write(r *web.Req) {
	s.mu.Lock() // until it is written, or an older state might come last
	defer s.mu.Unlock()
	own := &anythingRoom{spaces: slices.Clone(s.spaces), users: slices.Clone(s.users), keys: slices.Clone(s.keys), chats: slices.Clone(s.chats)}
	anythingFile.write(r, own)
}

// milliseconds is a time as Prisma keeps it in SQLite. It may come as the product writes it for a client.
func milliseconds(v any) any {
	switch v := v.(type) {
	case time.Time:
		return int(v.UnixMilli())
	case string:
		if t, err := time.Parse("2006-01-02T15:04:05.000Z", v); err == nil {
			return int(t.UnixMilli())
		}
	}
	return v
}

func anythingRows(m *identity.Machine, own *anythingRoom) *sqlitefile.DB {
	text := schema("anythingllm.sql")
	db := sqlitefile.Read(text)
	at := anythingAt(m)
	first := at.Add(-m.Story.Offset("anythingllm/first", time.Minute, 20*time.Minute))
	for i, l := range noted(text, "migration") {
		name, sum, _ := strings.Cut(l, " ")
		began := first.Add(time.Duration(i*3) * time.Millisecond)
		db.Add("_prisma_migrations", "id checksum finished_at migration_name started_at applied_steps_count", []any{m.Seed.UUID("anythingllm/migration/" + name), sum, milliseconds(began.Add(time.Millisecond)), name, milliseconds(began), 1})
	}
	set := func(label, value string, at time.Time) {
		db.Add("system_settings", "label value createdAt lastUpdatedAt", []any{label, value, milliseconds(at), milliseconds(at)})
	}
	set("multi_user_mode", "true", first.Add(3*time.Second))
	set("logo_filename", "anything-llm.png", first.Add(3*time.Second))
	set("telemetry_id", m.Seed.UUID("anythingllm/telemetry/id"), first.Add(5*time.Second))
	users, spaces, keys, chats, last := anythingPeople(m), anythingPlaces(m), []web.O{{"id", 1, "secret", anythingKey(m), "createdBy", 1, "createdAt", anythingKeyAt(m), "lastUpdatedAt", anythingKeyAt(m)}}, []anythingChat(nil), anythingChats(m)
	log := anythingLog(m, users, spaces)
	if own != nil {
		users, spaces, keys, chats = append(users, own.users...), append(spaces, own.spaces...), append(keys, own.keys...), own.chats
	}
	fill := func(table, cols string, l []web.O) {
		for _, o := range l {
			row := columns(o, cols)
			for i, c := range strings.Fields(cols) {
				if strings.HasSuffix(c, "At") {
					row[i] = milliseconds(row[i])
				}
			}
			db.Add(table, cols, row)
		}
	}
	for i, u := range users {
		users[i] = u.With("password", world.Bcrypt(m, "anythingllm/"+web.Str(u, "username"), "$2b$10$"))
	}
	fill("users", "id username password role suspended createdAt lastUpdatedAt pfpFilename seen_recovery_codes dailyMessageLimit bio", users)
	fill("workspaces", "id name slug vectorTag createdAt openAiTemp openAiHistory lastUpdatedAt openAiPrompt similarityThreshold chatModel topN chatMode pfpFilename chatProvider agentModel agentProvider queryRefusalResponse vectorSearchMode", spaces)
	fill("api_keys", "id secret createdBy createdAt lastUpdatedAt", keys)
	for _, s := range spaces {
		db.Add("workspace_users", "user_id workspace_id createdAt lastUpdatedAt", []any{1, s.Get("id"), milliseconds(s.Get("createdAt")), milliseconds(s.Get("createdAt"))})
	}
	fill("event_logs", "event metadata userId occurredAt", log)
	for _, c := range chats {
		answer := web.Compact.JSON(web.O{"text", c.answered, "sources", web.A{}, "type", "chat", "attachments", web.A{}, "metrics", web.O{}})
		db.Add("workspace_chats", "id workspaceId prompt response include user_id createdAt lastUpdatedAt", []any{c.id, c.space, c.asked, answer, 1, 1, milliseconds(c.at), milliseconds(c.at)})
		last = max(last, c.id)
	}
	db.Add("sqlite_sequence", "name seq", []any{"workspace_chats", last})
	return db
}

// anythingLog is the product's own log of what happened in it: who made what, and who came in.
func anythingLog(m *identity.Machine, users, spaces []web.O) []web.O {
	var l []web.O
	add := func(what string, about web.O, who int, at any) {
		l = append(l, web.O{"event", what, "metadata", web.Compact.JSON(about), "userId", who, "occurredAt", milliseconds(at)})
	}
	add("multi_user_mode_enabled", web.O{}, 1, anythingAt(m))
	for i, u := range users[1:] {
		add("user_created", web.O{"userName", u.Get("username"), "createdBy", users[0].Get("username")}, 1, u.Get("createdAt"))
		add("login_event", web.O{"ip", world.Peers(m)[m.Seed.Int("anythingllm/from/"+itoa(i), len(world.Peers(m)))].IP.String(), "username", u.Get("username")}, i+2, m.Boot.Add(m.Story.Offset("anythingllm/login/"+itoa(i), time.Minute, 8*time.Hour)))
	}
	for _, s := range spaces {
		add("workspace_created", web.O{"workspaceName", s.Get("name")}, 1, s.Get("createdAt"))
	}
	add("api_key_created", web.O{"createdBy", users[0].Get("username")}, 1, anythingKeyAt(m))
	slices.SortStableFunc(l, func(a, b web.O) int {
		x, _ := a.Get("occurredAt").(int)
		y, _ := b.Get("occurredAt").(int)
		return cmp.Compare(x, y)
	})
	return l
}
