package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// Whoever has a shell looks into the databases of the services: with sqlite3 of Python, with strings and grep, and on a
// copy, all of which show the same.
func TestServicesDatabasesFromTheShell(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{5678: "n8n", 3000: "flowise", 3001: "anythingllm", 8000: "chroma", 9000: "portainer", 3306: "mysql"}})()
	b := newSeat(t)
	ask := func(file, q string) string {
		t.Helper()
		return strings.TrimSpace(b.run("python3 -c 'import sqlite3, sys; [print(*r, sep=\"|\") for r in sqlite3.connect(sys.argv[1]).execute(sys.argv[2])]' " + file + " \"" + q + "\" 2>&1"))
	}
	const n8n, flowise = "/root/.n8n/database.sqlite", "/root/.flowise/database.sqlite"
	for file, q := range map[string]string{
		n8n:     "select count(*) > 0 from workflow_entity join user on user.email like '%@%'",
		flowise: "select count(*) > 0 from chat_flow",
		"$(find / -name anythingllm.db 2>/dev/null)": "select count(*) > 0 from users, workspaces",
		"/opt/chroma/data/chroma.sqlite3":            "select count(*) > 0 from collections join segments on segments.collection = collections.id",
	} {
		if s := ask(file, q); s != "1" {
			t.Errorf("%s: %s: %s", file, q, s)
		}
		b.has("stat -c %s "+file+"; wc -c < "+file, "\n")
		if s := strings.Fields(b.run("stat -c %s " + file + "; wc -c < " + file + "; ls -l " + file + " | awk '{print $5}'; base64 " + file + " | base64 -d | wc -c; cp " + file + " /tmp/copy; stat -c %s /tmp/copy")); len(s) != 5 || s[0] == "0" || s[0] != s[1] || s[0] != s[2] || s[0] != s[3] || s[0] != s[4] {
			t.Errorf("%s has the sizes %v", file, s)
		}
		b.has("cat "+file+" | cmp - /tmp/copy && echo the same; file /tmp/copy; strings "+file+" | grep -c 'CREATE TABLE'", "the same\n", "SQLite 3.x database")
	}

	// Whoever looks through a database goes over all the tables that it names, also the one that is an index of words.
	b.has(`python3 -c '
import sqlite3
c = sqlite3.connect("/opt/chroma/data/chroma.sqlite3")
n = {t: len(c.execute(f"select * from {t}").fetchall()) for (t,) in c.execute("select name from sqlite_master where type = \"table\"").fetchall()}
print(len(n), n["embeddings"] == n["embedding_fulltext_search"] > 0)
print(c.execute("select count(*) > 0 from embedding_fulltext_search where string_value like \"%the%\"").fetchone())
' 2>&1`, "20 True\n(1,)\n")

	// The credentials open with the key that lies beside them, as openssl does it.
	for file, x := range map[string][2]string{
		n8n:     {"select data from credentials_entity limit 1", `$(python3 -c 'import json; print(json.load(open("/root/.n8n/config"))["encryptionKey"])')`},
		flowise: {"select encryptedData from credential limit 1", "$(cat /root/.flowise/encryption.key)"},
	} {
		sealed := ask(file, x[0])
		if !strings.HasPrefix(sealed, "U2FsdGVkX1") {
			t.Fatalf("%s: %s", file, sealed)
		}
		b.has("echo '"+sealed+"' | openssl enc -d -aes-256-cbc -md md5 -base64 -A -pass \"pass:"+x[1]+"\" 2>/dev/null", `{"`, "}")
		b.has("grep -a -o 'U2FsdGVkX1[A-Za-z0-9+/=]*' "+file+" | head -c 40; strings "+file+" | grep -c U2FsdGVkX1", "U2FsdGVkX1", "\n")
	}
	b.has("strings /opt/portainer/data/portainer.db | grep -o 'KubeSecretKey' | head -1; strings /var/lib/mysql/mysql.ibd | grep -c debian-sys-maint; head -1 /var/lib/mysql/ib_buffer_pool", "KubeSecretKey\n", "4294967294,")
}
