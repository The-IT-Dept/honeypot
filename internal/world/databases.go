package world

import (
	"crypto/aes"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/sqlitefile"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Store is a file in which a service keeps its data: whoever finds one opens it, so it is a real one of its kind, and what is
// in it is what the service says. Nothing of it is held in memory.
type Store struct {
	Size func(m *identity.Machine) int64 // how large it always is, for whoever lists the directory; not less than what Make gives
	Make func(m *identity.Machine) func(now time.Time) []byte
	Body func(m *identity.Machine) vfs.Maker // instead of Make, of a file too large to make in one piece
}

// stores are they by the last two names of their paths. Those of services in other packages come with AddStore.
var stores = map[string]Store{
	"grafana/grafana.db": {Size: Pages(27, 24), Make: sqlFile(grafanaDB, Pages(27, 24))},
	"data/webui.db":      {Size: Pages(25, 21), Make: sqlFile(webuiDB, Pages(25, 21))},
}

// AddStore says how the file of a service is made. Call it from init.
func AddStore(name string, s Store) { stores[name] = s }

// StoreAt is how the file at a path is made, if a service keeps its data in it.
func StoreAt(p string) (Store, bool) {
	s, ok := stores[path.Join(path.Base(path.Dir(p)), path.Base(p))]
	return s, ok
}

// store makes a node such a file if the path is that of one.
func store(m *identity.Machine, p string, n *vfs.Node) {
	s, ok := StoreAt(p)
	switch {
	case !ok:
	case s.Body != nil:
		n.Data, n.Size, n.Body = nil, s.Size(m), vfs.NewBody(p, s.Body(m), s.Size(m))
	default:
		n.Data, n.Gen, n.Size, n.Rest = nil, s.Make(m), s.Size(m), vfs.Zeros
	}
}

// Pages is a size of so many pages of 4096 bytes and up to some more, for no two installs have as much in their files.
func Pages(least, more int) func(*identity.Machine) int64 {
	return func(m *identity.Machine) int64 {
		return 4096 * int64(least+m.Seed.Int("store/"+strconv.Itoa(least), more))
	}
}

// sqlFile makes a SQLite file of tables. What takes long to work out in them, their maker works out once.
func sqlFile(of func(*identity.Machine) func() []sqlitefile.Table, size func(*identity.Machine) int64) func(*identity.Machine) func(time.Time) []byte {
	return func(m *identity.Machine) func(time.Time) []byte {
		tables, pages := of(m), int(size(m)/4096)
		return func(time.Time) []byte {
			d := sqlitefile.DB{Pages: pages}
			d.Tables(tables()...)
			b, err := d.File()
			if err != nil {
				panic(err) // they are all small
			}
			return b
		}
	}
}

// Bcrypt is a hash of a password that nobody knows, as $2b$12$ and the like begin it.
func Bcrypt(m *identity.Machine, label, begins string) string {
	return begins + Token(m.Seed, label+"/salt", alnum+"./", 21) + Token(m.Seed, label+"/salt/end", ".Oeu", 1) + Token(m.Seed, label+"/hash", alnum+"./", 30) + Token(m.Seed, label+"/hash/end", ".CGKOSWaeimquy26", 1) // the last letters of both have bits to spare
}

// aKey is a key that SQLite makes an index for. Without that the real one takes the file for a broken one.
var aKey = regexp.MustCompile(`PRIMARY KEY \(([^)]*)\)`)

// sqlTable is one by its columns. The first is its key if it says so.
func sqlTable(name, cols string, rows ...[]any) sqlitefile.Table {
	t := sqlitefile.Table{Name: strings.Trim(name, "\""), SQL: "CREATE TABLE " + name + " (\n\t" + strings.ReplaceAll(cols, "; ", ", \n\t") + "\n)", Rows: rows}
	if strings.Contains(strings.SplitN(cols, "; ", 2)[0], "INTEGER PRIMARY KEY") {
		t.Key = 1
	}
	if k := aKey.FindStringSubmatch(cols); k != nil {
		x := sqlitefile.Index{Name: "sqlite_autoindex_" + t.Name + "_1"}
		for _, name := range strings.Split(k[1], ", ") {
			x.Cols = append(x.Cols, slices.IndexFunc(strings.Split(cols, "; "), func(c string) bool { return strings.HasPrefix(c, name+" ") }))
		}
		t.Indexes = append(t.Indexes, x)
	}
	return t
}

// GrafanaBoard is the dashboard that Grafana has, and its uid, title and slug.
const (
	GrafanaBoardUID   = "Oxed_c6Wz"
	GrafanaBoardTitle = "NVIDIA DCGM Exporter Dashboard"
	GrafanaBoardSlug  = "nvidia-dcgm-exporter-dashboard"
	GrafanaBoard      = `{"id":1,"uid":"` + GrafanaBoardUID + `","title":"` + GrafanaBoardTitle + `","panels":[{"id":12,"title":"GPU Temperature","type":"timeseries","datasource":"Prometheus","targets":[{"expr":"DCGM_FI_DEV_GPU_TEMP{instance=~\"${instance}\", gpu=~\"${gpu}\"}","refId":"A"}]},{"id":10,"title":"GPU Power Usage","type":"timeseries","datasource":"Prometheus","targets":[{"expr":"DCGM_FI_DEV_POWER_USAGE{instance=~\"${instance}\", gpu=~\"${gpu}\"}","refId":"A"}]}],"schemaVersion":31,"version":1}`
)

// GrafanaKey is the secret_key of the Grafana here, which everything secret in its database is encrypted with.
func GrafanaKey(m *identity.Machine) string { return m.Seed.Hex("grafana/secret", 32) }

func grafanaDB(m *identity.Machine) func() []sqlitefile.Table {
	word := func(label string, n int) string { return Token(m.Seed, "grafana/"+label, alnum, n) }
	// The hash of a password and the seal of another take long, on purpose.
	slow := sync.OnceValues(func() (hash, sealed string) {
		k, _ := pbkdf2.Key(sha256.New, Bait(m).IPMI, []byte(word("salt/admin", 10)), 10000, 50) // it fails for short keys, in a mode that we do not have
		return hex.EncodeToString(k), grafanaSeal(GrafanaKey(m), word("seal", 8), m.Seed.Hex("grafana/iv", 32), Bait(m).DBPassword)
	})
	return func() []sqlitefile.Table { return grafanaTables(m, slow) }
}

func grafanaTables(m *identity.Machine, slow func() (hash, sealed string)) []sqlitefile.Table {
	admin, password := slow()
	const id = "`id` INTEGER PRIMARY KEY AUTOINCREMENT NOT NULL; "
	at := m.Installed.UTC().Format("2006-01-02 15:04:05")
	word := func(label string, n int) string { return Token(m.Seed, "grafana/"+label, alnum, n) }
	staff := Staff(m)
	var users, members [][]any
	for i, u := range append([]string{"admin"}, staff[:]...) {
		salt, email, hash := word("salt/"+u, 10), u+"@"+m.Domain, m.Seed.Hex("grafana/hash/"+u, 64)+m.Seed.Hex("grafana/hash/more/"+u, 36)
		if i == 0 {
			email, hash = "admin@localhost", admin
		}
		users = append(users, []any{i + 1, 0, u, email, "", hash, salt, word("rands/"+u, 10), "", 1, oneIf(i == 0), 0, "", at, at, 0, m.Boot.UTC().Format("2006-01-02 15:04:05"), 0})
		members = append(members, []any{i + 1, 1, i + 1, pick(i == 0, "Admin", "Viewer"), at, at})
	}
	sealed, _ := json.Marshal(map[string]string{"password": password})
	source := func(id int, uid, kind, name, url, user, db string, first bool, secret string) []any {
		return []any{id, 1, 1, kind, name, "proxy", url, "", user, db, 0, "", "", oneIf(first), "{}", at, at, 0, secret, 1, uid}
	}
	l := []sqlitefile.Table{
		sqlTable("`migration_log`", id+"`migration_id` TEXT NOT NULL; `sql` TEXT NOT NULL; `success` INTEGER NOT NULL; `error` TEXT NOT NULL; `timestamp` DATETIME NOT NULL"),
		sqlTable("`user`", id+"`version` INTEGER NOT NULL; `login` TEXT NOT NULL; `email` TEXT NOT NULL; `name` TEXT NULL; `password` TEXT NULL; `salt` TEXT NULL; `rands` TEXT NULL; `company` TEXT NULL; `org_id` INTEGER NOT NULL; `is_admin` INTEGER NOT NULL; `email_verified` INTEGER NULL; `theme` TEXT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `help_flags1` INTEGER NOT NULL DEFAULT 0; `last_seen_at` DATETIME NULL; `is_disabled` INTEGER NOT NULL DEFAULT 0", users...),
		sqlTable("`temp_user`", id+"`org_id` INTEGER NOT NULL; `version` INTEGER NOT NULL; `email` TEXT NOT NULL; `name` TEXT NULL; `role` TEXT NULL; `code` TEXT NOT NULL; `status` TEXT NOT NULL; `invited_by_user_id` INTEGER NULL; `email_sent` INTEGER NOT NULL; `email_sent_on` DATETIME NULL; `remote_addr` TEXT NULL; `created` INTEGER NOT NULL DEFAULT 0; `updated` INTEGER NOT NULL DEFAULT 0"),
		sqlTable("`star`", id+"`user_id` INTEGER NOT NULL; `dashboard_id` INTEGER NOT NULL"),
		sqlTable("`org`", id+"`version` INTEGER NOT NULL; `name` TEXT NOT NULL; `address1` TEXT NULL; `address2` TEXT NULL; `city` TEXT NULL; `state` TEXT NULL; `zip_code` TEXT NULL; `country` TEXT NULL; `billing_email` TEXT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL", []any{1, 0, "Main Org.", "", "", "", "", "", "", nil, at, at}),
		sqlTable("`org_user`", id+"`org_id` INTEGER NOT NULL; `user_id` INTEGER NOT NULL; `role` TEXT NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL", members...),
		sqlTable("`dashboard_tag`", id+"`dashboard_id` INTEGER NOT NULL; `term` TEXT NOT NULL"),
		sqlTable("`dashboard`", id+"`version` INTEGER NOT NULL; `slug` TEXT NOT NULL; `title` TEXT NOT NULL; `data` TEXT NOT NULL; `org_id` INTEGER NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `updated_by` INTEGER NULL; `created_by` INTEGER NULL; `gnet_id` INTEGER NULL; `plugin_id` TEXT NULL; `folder_id` INTEGER NOT NULL DEFAULT 0; `is_folder` INTEGER NOT NULL DEFAULT 0; `has_acl` INTEGER NOT NULL DEFAULT 0; `uid` TEXT NULL; `is_public` INTEGER NOT NULL DEFAULT 0",
			[]any{1, 1, GrafanaBoardSlug, GrafanaBoardTitle, GrafanaBoard, 1, at, at, 1, 1, 0, "", 0, 0, 0, GrafanaBoardUID, 0}),
		sqlTable("`data_source`", id+"`org_id` INTEGER NOT NULL; `version` INTEGER NOT NULL; `type` TEXT NOT NULL; `name` TEXT NOT NULL; `access` TEXT NOT NULL; `url` TEXT NOT NULL; `password` TEXT NULL; `user` TEXT NULL; `database` TEXT NULL; `basic_auth` INTEGER NOT NULL; `basic_auth_user` TEXT NULL; `basic_auth_password` TEXT NULL; `is_default` INTEGER NOT NULL; `json_data` TEXT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `with_credentials` INTEGER NOT NULL DEFAULT 0; `secure_json_data` TEXT NULL; `read_only` INTEGER NULL; `uid` TEXT NOT NULL DEFAULT 0",
			source(1, "P1809F7CD0C75ACF3", "prometheus", "Prometheus", "http://localhost:9090", "", "", true, "{}"), source(2, "P44368ADAD746BC27", "postgres", "MLflow", m.Story.Host("head")+":5432", "mlflow", "mlflow", false, string(sealed))),
		sqlTable("`api_key`", id+"`org_id` INTEGER NOT NULL; `name` TEXT NOT NULL; `key` TEXT NOT NULL; `role` TEXT NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `expires` INTEGER NULL"),
		sqlTable("`dashboard_snapshot`", id+"`name` TEXT NOT NULL; `key` TEXT NOT NULL; `delete_key` TEXT NOT NULL; `org_id` INTEGER NOT NULL; `user_id` INTEGER NOT NULL; `external` INTEGER NOT NULL; `external_url` TEXT NOT NULL; `dashboard` TEXT NOT NULL; `expires` DATETIME NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `external_delete_url` TEXT NULL; `dashboard_encrypted` BLOB NULL"),
		sqlTable("`quota`", id+"`org_id` INTEGER NULL; `user_id` INTEGER NULL; `target` TEXT NOT NULL; `limit` INTEGER NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL"),
		sqlTable("`plugin_setting`", id+"`org_id` INTEGER NULL; `plugin_id` TEXT NOT NULL; `enabled` INTEGER NOT NULL; `pinned` INTEGER NOT NULL; `json_data` TEXT NULL; `secure_json_data` TEXT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `plugin_version` TEXT NULL"),
		sqlTable("`preferences`", id+"`org_id` INTEGER NOT NULL; `user_id` INTEGER NOT NULL; `version` INTEGER NOT NULL; `home_dashboard_id` INTEGER NOT NULL; `timezone` TEXT NOT NULL; `theme` TEXT NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `team_id` INTEGER NULL; `week_start` TEXT NULL"),
		sqlTable("`alert`", id+"`version` INTEGER NOT NULL; `dashboard_id` INTEGER NOT NULL; `panel_id` INTEGER NOT NULL; `org_id` INTEGER NOT NULL; `name` TEXT NOT NULL; `message` TEXT NOT NULL; `state` TEXT NOT NULL; `settings` TEXT NOT NULL; `frequency` INTEGER NOT NULL; `handler` INTEGER NOT NULL; `severity` TEXT NOT NULL; `silenced` INTEGER NOT NULL; `execution_error` TEXT NOT NULL; `eval_data` TEXT NULL; `eval_date` DATETIME NULL; `new_state_date` DATETIME NOT NULL; `state_changes` INTEGER NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `for` INTEGER NULL"),
		sqlTable("`team`", id+"`name` TEXT NOT NULL; `org_id` INTEGER NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL; `email` TEXT NULL"),
		sqlTable("`user_auth`", id+"`user_id` INTEGER NOT NULL; `auth_module` TEXT NOT NULL; `auth_id` TEXT NOT NULL; `created` DATETIME NOT NULL; `o_auth_access_token` TEXT NULL; `o_auth_refresh_token` TEXT NULL; `o_auth_token_type` TEXT NULL; `o_auth_expiry` DATETIME NULL"),
		sqlTable("`user_auth_token`", id+"`user_id` INTEGER NOT NULL; `auth_token` TEXT NOT NULL; `prev_auth_token` TEXT NOT NULL; `user_agent` TEXT NOT NULL; `client_ip` TEXT NOT NULL; `auth_token_seen` INTEGER NOT NULL; `seen_at` INTEGER NULL; `rotated_at` INTEGER NOT NULL; `created_at` INTEGER NOT NULL; `updated_at` INTEGER NOT NULL; `revoked_at` INTEGER NULL"),
		sqlTable("`kv_store`", id+"`org_id` INTEGER NOT NULL; `namespace` TEXT NOT NULL; `key` TEXT NOT NULL; `value` TEXT NOT NULL; `created` DATETIME NOT NULL; `updated` DATETIME NOT NULL"),
	}
	counts := sqlitefile.Table{Name: "sqlite_sequence", SQL: "CREATE TABLE sqlite_sequence(name,seq)"}
	for i, t := range l {
		name := strings.Trim(t.Name, "`")
		l[i].Name = name
		l[0].Rows = append(l[0].Rows, []any{i + 1, "create " + name + " table", strings.Replace(t.SQL, "CREATE TABLE", "CREATE TABLE IF NOT EXISTS", 1), 1, "", at})
		if n := len(t.Rows); i > 0 && n > 0 {
			counts.Rows = append(counts.Rows, []any{name, n})
		}
	}
	counts.Rows = append(counts.Rows, []any{"migration_log", len(l)})
	return append(l, counts)
}

// grafanaSeal encrypts as Grafana 8 does: a salt, an IV, and AES in the mode CFB under a key made of the salt and secret_key.
func grafanaSeal(secret, salt, iv, text string) string {
	key, _ := pbkdf2.Key(sha256.New, secret, []byte(salt), 10000, 32)
	block, _ := aes.NewCipher(key)
	last, _ := hex.DecodeString(iv)
	out := append([]byte(salt), last...)
	for p := []byte(text); len(p) > 0; {
		k := make([]byte, aes.BlockSize)
		block.Encrypt(k, last)
		n := min(len(p), len(k))
		for i := range n {
			k[i] ^= p[i]
		}
		out, p, last = append(out, k[:n]...), p[n:], k
	}
	return base64.StdEncoding.EncodeToString(out)
}

// WebUIFresh reports whether nobody has an account yet on the Open WebUI here.
func WebUIFresh(m *identity.Machine) bool { return m.Seed.Int("openwebui/fresh", 2) == 0 }

// WebUIUser is the identifier of an account of Open WebUI.
func WebUIUser(m *identity.Machine, email string) string { return m.Seed.UUID("owui/" + email) }

// WebUIUpstream is the proxy that Open WebUI has models from, and the key for it.
func WebUIUpstream(m *identity.Machine) (url, key string) {
	return "http://" + m.Story.Host("head") + ":4000/v1", "sk-" + Token(m.Seed, "litellm/master", alnum, 32)
}

func webuiDB(m *identity.Machine) func() []sqlitefile.Table {
	return func() []sqlitefile.Table { return webuiTables(m) }
}

func webuiTables(m *identity.Machine) []sqlitefile.Table {
	at := int(m.Installed.Unix())
	var users, auths [][]any
	if email := "admin@" + m.Domain; !WebUIFresh(m) {
		id := WebUIUser(m, email)
		users = [][]any{{id, "Admin", email, "admin", "/user.png", at, at, int(m.Boot.Unix()), nil, nil, nil, nil}}
		auths = [][]any{{id, email, Bcrypt(m, "owui", "$2b$12$"), 1}}
	}
	url, key := WebUIUpstream(m)
	config, _ := json.Marshal(map[string]any{"version": 0, "ui": map[string]any{"enable_signup": !WebUIFresh(m), "default_user_role": pick(WebUIFresh(m), "pending", "admin")},
		"openai": map[string]any{"enable": true, "api_base_urls": []string{url}, "api_keys": []string{key}, "api_configs": map[string]any{}}, "ollama": map[string]any{"enable": true, "base_urls": []string{"http://localhost:11434"}, "api_configs": map[string]any{}}})
	when := m.Installed.UTC().Format("2006-01-02 15:04:05")
	return []sqlitefile.Table{
		sqlTable(`"alembic_version"`, "version_num VARCHAR(32) NOT NULL; CONSTRAINT alembic_version_pkc PRIMARY KEY (version_num)", []any{m.Seed.Hex("owui/alembic", 12)}),
		sqlTable(`"auth"`, "id VARCHAR(255) NOT NULL; email VARCHAR(255) NOT NULL; password TEXT NOT NULL; active INTEGER NOT NULL", auths...),
		sqlTable(`"user"`, "id VARCHAR(255) NOT NULL; name VARCHAR(255) NOT NULL; email VARCHAR(255) NOT NULL; role VARCHAR(255) NOT NULL; profile_image_url TEXT NOT NULL; created_at INTEGER NOT NULL; updated_at INTEGER NOT NULL; last_active_at INTEGER NOT NULL; settings TEXT; info TEXT; username VARCHAR(50); bio TEXT", users...),
		sqlTable("config", "id INTEGER PRIMARY KEY NOT NULL; data JSON NOT NULL; version INTEGER NOT NULL; created_at DATETIME DEFAULT (CURRENT_TIMESTAMP) NOT NULL; updated_at DATETIME DEFAULT (CURRENT_TIMESTAMP)", []any{1, string(config), 0, when, when}),
		sqlTable(`"chat"`, `id VARCHAR(255) NOT NULL; user_id VARCHAR(255) NOT NULL; title TEXT NOT NULL; share_id VARCHAR(255); archived INTEGER NOT NULL; created_at DATETIME NOT NULL; updated_at DATETIME NOT NULL; chat JSON; pinned BOOLEAN; meta JSON DEFAULT '{}' NOT NULL; folder_id TEXT`),
		sqlTable(`"document"`, "id INTEGER PRIMARY KEY NOT NULL; collection_name VARCHAR(255) NOT NULL; name VARCHAR(255) NOT NULL; title TEXT NOT NULL; filename TEXT NOT NULL; content TEXT; user_id VARCHAR(255) NOT NULL; timestamp INTEGER NOT NULL"),
		sqlTable(`"file"`, "id TEXT NOT NULL; user_id TEXT NOT NULL; filename TEXT NOT NULL; meta JSON; created_at INTEGER NOT NULL; hash TEXT; data JSON; updated_at BIGINT; path TEXT; access_control JSON"),
		sqlTable(`"function"`, "id TEXT NOT NULL; user_id TEXT NOT NULL; name TEXT NOT NULL; type TEXT NOT NULL; content TEXT NOT NULL; meta TEXT NOT NULL; created_at INTEGER NOT NULL; updated_at INTEGER NOT NULL; valves TEXT; is_active INTEGER NOT NULL; is_global INTEGER NOT NULL"),
		sqlTable(`"memory"`, "id VARCHAR(255) NOT NULL; user_id VARCHAR(255) NOT NULL; content TEXT NOT NULL; updated_at INTEGER NOT NULL; created_at INTEGER NOT NULL"),
		sqlTable(`"model"`, "id TEXT NOT NULL; user_id TEXT NOT NULL; base_model_id TEXT; name TEXT NOT NULL; meta TEXT NOT NULL; params TEXT NOT NULL; created_at INTEGER NOT NULL; updated_at INTEGER NOT NULL; access_control JSON; is_active BOOLEAN DEFAULT (1) NOT NULL"),
		sqlTable(`"prompt"`, "id INTEGER PRIMARY KEY NOT NULL; command VARCHAR(255) NOT NULL; user_id VARCHAR(255) NOT NULL; title TEXT NOT NULL; content TEXT NOT NULL; timestamp INTEGER NOT NULL; access_control JSON"),
		sqlTable(`"tool"`, "id TEXT NOT NULL; user_id TEXT NOT NULL; name TEXT NOT NULL; content TEXT NOT NULL; specs TEXT NOT NULL; meta TEXT NOT NULL; created_at INTEGER NOT NULL; updated_at INTEGER NOT NULL; valves TEXT; access_control JSON"),
		sqlTable("knowledge", "id TEXT NOT NULL; user_id TEXT NOT NULL; name TEXT NOT NULL; description TEXT; data JSON; meta JSON; created_at BIGINT NOT NULL; updated_at BIGINT; access_control JSON; PRIMARY KEY (id)"),
		sqlTable(`"group"`, "id TEXT NOT NULL; user_id TEXT; name TEXT; description TEXT; data JSON; meta JSON; permissions JSON; user_ids JSON; created_at BIGINT; updated_at BIGINT; PRIMARY KEY (id)"),
		sqlTable("folder", "id TEXT NOT NULL; parent_id TEXT; user_id TEXT NOT NULL; name TEXT NOT NULL; items JSON; meta JSON; is_expanded BOOLEAN NOT NULL; created_at BIGINT NOT NULL; updated_at BIGINT NOT NULL; PRIMARY KEY (id, user_id)"),
		sqlTable("feedback", "id TEXT NOT NULL; user_id TEXT; version BIGINT; type TEXT; data JSON; meta JSON; snapshot JSON; created_at BIGINT NOT NULL; updated_at BIGINT NOT NULL; PRIMARY KEY (id)"),
	}
}

func oneIf(b bool) int { return pick(b, 1, 0) }

// N8nKey is what n8n encrypts the credentials in its database with. It is in its config, beside that.
func N8nKey(m *identity.Machine) string { return unitKey(m, "n8n") }

// FlowiseSecret is the same of Flowise, in a file of its own.
func FlowiseSecret(m *identity.Machine) string { return unitKey(m, "flowise") }

// unitKey is 24 bytes in base64 that a daemon made for itself.
func unitKey(m *identity.Machine, unit string) string {
	return Token(m.Seed, "daemon/"+unit, alnum+"+/", 32)
}
