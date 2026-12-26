package ai

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5" //nolint:gosec // it is what the format has
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

func install(i int) *identity.Machine {
	return identity.New(identity.Seed(fmt.Sprint("files ", i)), "b300", netip.MustParseAddr("203.0.113.10"), time.Date(2026, 3, 9, 4, 0, 0, 0, time.UTC))
}

// real asks the real SQLite about a file, where there is one.
func real(t *testing.T, b []byte) func(q string) string {
	t.Helper()
	tool, err := exec.LookPath("sqlite3")
	if err != nil {
		t.Skip("no sqlite3 here")
	}
	file := filepath.Join(t.TempDir(), "x.db")
	if err := os.WriteFile(file, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return func(q string) string {
		out, err := exec.Command(tool, "-readonly", file, q).CombinedOutput()
		if err != nil {
			t.Errorf("%s: %v %.300s", q, err, out)
		}
		return strings.TrimSpace(string(out))
	}
}

// The files of the products are sound databases, as large as the directory says and the same each time.
func TestDatabases(t *testing.T) {
	most, least := map[string]int{}, 1<<30
	for i := range 12 {
		m := install(i)
		for _, p := range []string{".n8n/database.sqlite", ".flowise/database.sqlite", "storage/anythingllm.db", "data/chroma.sqlite3"} {
			s, ok := world.StoreAt("/x/" + p)
			if !ok {
				t.Fatalf("nobody makes %s", p)
			}
			b := s.Make(m)(m.Boot)
			if int64(len(b)) != s.Size(m) || !bytes.Equal(b, s.Make(m)(m.Boot.Add(100*time.Hour))) {
				t.Errorf("%s has %d bytes and should have %d, and always the same", p, len(b), s.Size(m))
			}
			ask := real(t, b)
			check := "PRAGMA integrity_check"
			if !strings.Contains(p, "chroma") { // whose own schema names a table that there is not
				check += "; PRAGMA foreign_key_check"
			}
			if s := ask(check); s != "ok" {
				t.Errorf("%s: %s", p, s)
			}
			if n := numeral(ask("PRAGMA freelist_count")); strings.Contains(p, "chroma") {
				least = min(least, n)
			}
			if n := len(b)/4096 - numeral(ask("PRAGMA freelist_count")); n > most[p] {
				most[p] = n
			}
		}
	}
	t.Log("pages that are used:", most, "free ones of Chroma:", least)
}

func numeral(s string) (n int) { _, _ = fmt.Sscan(s, &n); return n }

// unsealed is what "openssl enc -d -aes-256-cbc -md md5 -a" makes of a credential.
func unsealed(password, text string) string {
	b, err := base64.StdEncoding.DecodeString(text)
	if err != nil || len(b) < 32 || string(b[:8]) != "Salted__" || len(b)%16 != 0 {
		return "nothing that was sealed"
	}
	var k, d []byte
	for len(k) < 48 {
		h := md5.Sum(slices.Concat(d, []byte(password), b[8:16])) //nolint:gosec // as above
		d = h[:]
		k = append(k, d...)
	}
	block, _ := aes.NewCipher(k[:32])
	out := b[16:]
	cipher.NewCBCDecrypter(block, k[32:48]).CryptBlocks(out, out)
	return string(out[:len(out)-min(int(out[len(out)-1]), len(out))])
}

// What n8n and Flowise have encrypted opens with the key beside it, is what lies elsewhere on the machine, and is followed.
func TestSealedCredentials(t *testing.T) {
	for i := range 4 {
		m := install(i)
		followed := map[string]string{}
		for _, b := range bait.Of(m) {
			followed[b.Value] = b.Name
		}
		s, _ := world.StoreAt("/root/.n8n/database.sqlite")
		n8n := real(t, s.Make(m)(m.Boot))
		s, _ = world.StoreAt("/root/.flowise/database.sqlite")
		flowise := real(t, s.Make(m)(m.Boot))
		for _, x := range []struct{ got, key, want string }{
			{n8n("SELECT data FROM credentials_entity WHERE type = 'openAiApi'"), world.N8nKey(m), world.OpenAIKey(m)},
			{n8n("SELECT data FROM credentials_entity WHERE type = 'postgres'"), world.N8nKey(m), world.Bait(m).DBPassword},
			{flowise("SELECT encryptedData FROM credential WHERE name = 'vllm'"), world.FlowiseSecret(m), world.GatewayKey(m)},
			{flowise("SELECT encryptedData FROM credential WHERE credentialName = 'anthropicApi'"), world.FlowiseSecret(m), world.AnthropicKey(m)},
			{flowise("SELECT encryptedData FROM credential WHERE credentialName = 'PostgresApi'"), world.FlowiseSecret(m), world.Bait(m).DBPassword},
		} {
			if plain := unsealed(x.key, x.got); !strings.Contains(plain, `"`+x.want+`"`) || followed[x.got] == "" || followed[x.got] != followed[x.want] || followed[x.key] == "" {
				t.Errorf("%s opens as %q, not %q, and is followed as %q", x.got, plain, x.want, followed[x.got])
			}
		}
	}
}

// What a visitor makes in a product is in its database as he sees that, and only as he does. Once he has written to the
// file himself it is his.
func TestDatabasesOfASource(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{5678: "n8n", 3000: "flowise", 3001: "anythingllm"}})()
	const key, inside = "X-N8N-API-KEY: a", "X-Request-From: internal"
	// The directory does not say that a file was last written before what is in it.
	m := install(5)
	tree := world.Build(m, m.Boot.Add(500*time.Hour))
	for file, q := range map[string]string{
		"/root/.n8n/database.sqlite":     "SELECT max(updatedAt) FROM (SELECT updatedAt FROM workflow_entity UNION SELECT updatedAt FROM credentials_entity UNION SELECT latestEvent FROM workflow_statistics)",
		"/root/.flowise/database.sqlite": "SELECT max(updatedDate) FROM (SELECT updatedDate FROM chat_flow UNION SELECT updatedDate FROM credential)",
		anythingFile.file(m):             "SELECT datetime(max(occurredAt) / 1000, 'unixepoch') FROM event_logs",
	} {
		i, err := vfs.NewHomes(tree, 1).For("x").As(0, 0).Stat(file)
		if err != nil {
			t.Fatal(err)
		}
		s, _ := world.StoreAt(file)
		if last := real(t, s.Make(m)(m.Boot))(q); last < "2020" || last > i.MTime.UTC().Format("2006-01-02 15:04:05") {
			t.Errorf("%s is of %v, and what is in it of %s", file, i.MTime, last)
		}
	}
	for _, x := range []struct {
		service, file, q string
		do               func(c *webtest.Client)
	}{
		{"n8n", "/root/.n8n/database.sqlite", "SELECT nodes LIKE '%marked%' FROM workflow_entity WHERE name = 'of mine'; SELECT count(*) FROM execution_data JOIN execution_entity ON id = executionId JOIN sqlite_sequence s ON s.name = 'execution_entity' AND seq = id WHERE workflowData LIKE '%of mine%'", func(c *webtest.Client) {
			v := c.JSON(200, "POST", "/api/v1/workflows", `{"name":"of mine","nodes":[{"name":"marked","type":"n8n-nodes-base.set","parameters":{}}],"connections":{},"settings":{}}`, key)
			c.JSON(200, "POST", "/rest/workflows/"+web.Str(v, "id")+"/run", "", key)
		}},
		{"flowise", "/root/.flowise/database.sqlite", "SELECT flowData LIKE '%marked%' FROM chat_flow WHERE name = 'of mine'; SELECT 1", func(c *webtest.Client) {
			c.JSON(200, "POST", "/api/v1/chatflows", `{"name":"of mine","flowData":"{\"nodes\":[\"marked\"]}"}`, inside, "Authorization: Bearer "+flowiseKey(c.Deps.Machine))
		}},
		{"anythingllm", "", "SELECT count(*) > 1 FROM users; SELECT count(*) FROM workspaces WHERE slug LIKE 'of-mine%'", func(c *webtest.Client) {
			c.JSON(200, "POST", "/api/v1/workspace/new", `{"name":"of mine"}`, "Authorization: Bearer "+anythingKey(c.Deps.Machine))
		}},
	} {
		c := webtest.New(t, x.service)
		m := c.Deps.Machine
		if x.service == "anythingllm" {
			x.file = anythingFile.file(m)
		}
		mine, his := c.Deps.Homes.For(shell.HomeKey(netip.MustParseAddr("127.0.0.1"))).As(0, 0), c.Deps.Homes.For("198.51.100.7").As(0, 0)
		was, err := mine.ReadFile(x.file)
		if err != nil {
			t.Fatal(err)
		}
		x.do(c)
		got, _ := mine.ReadFile(x.file)
		if s := real(t, got)(x.q); s != "1\n1" {
			t.Errorf("%s: %q", x.file, s)
		}
		if b, _ := his.ReadFile(x.file); !bytes.Equal(b, was) {
			t.Errorf("%s is another for somebody else", x.file)
		}
		if err := mine.WriteFile(x.file, []byte("his own"), 0o600); err != nil {
			t.Fatal(err)
		}
		x.do(c)
		if b, _ := mine.ReadFile(x.file); string(b) != "his own" {
			t.Errorf("%s is written over: %.40q", x.file, b)
		}
	}
}

// A run of something large is in the list, but neither it nor the file takes what it had in it.
func TestLargeRuns(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{5678: "n8n"}})()
	c := webtest.New(t, "n8n")
	const key = "X-N8N-API-KEY: a"
	c.JSON(200, "POST", "/api/v1/workflows", `{"name":"small","active":true,"nodes":[{"name":"in","type":"n8n-nodes-base.webhook","parameters":{"path":"here","httpMethod":"POST"}},{"name":"b","type":"x"},{"name":"c","type":"x"}],"connections":{}}`, key)
	big := strings.Repeat("a", 2<<20)
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range 5 {
		c.JSON(200, "POST", "/rest/workflows/none/run", `{"workflowData":{"name":"large","nodes":[{"name":"n","type":"n8n-nodes-base.set","parameters":{"v":"`+big+`"}}]}}`, key)
		c.Do("POST", "/webhook/here", `{"v":"`+big+`"}`, "Content-Type: application/json")
	}
	c.JSON(200, "POST", "/rest/workflows/none/run", `{"workflowData":{"name":"last","nodes":[{"name":"n","type":"n8n-nodes-base.set","parameters":{"v":"=marked"}}]}}`, key)
	runtime.GC()
	runtime.ReadMemStats(&after)
	if mb := (int64(after.HeapAlloc) - int64(before.HeapAlloc)) >> 20; mb > 6 { //nolint:gosec // it is not that large
		t.Errorf("%d MB of them are held", mb)
	}
	mine := c.Deps.Homes.For(shell.HomeKey(netip.MustParseAddr("127.0.0.1"))).As(0, 0)
	runtime.ReadMemStats(&before)
	b, _ := mine.ReadFile("/root/.n8n/database.sqlite")
	runtime.ReadMemStats(&after)
	if mb := (after.TotalAlloc - before.TotalAlloc) >> 20; mb > 40 {
		t.Errorf("the file took %d MB", mb)
	}
	if s := real(t, b)("PRAGMA integrity_check; SELECT count(*) FROM execution_entity; SELECT workflowData LIKE '%marked%' FROM execution_data ORDER BY executionId DESC LIMIT 1"); s != "ok\n11\n1" {
		t.Errorf("%q", s)
	}
}

// Those who make things at the same time do not get the same number for them, which would break the file.
func TestNumbersAtOnce(t *testing.T) {
	defer world.Expose(world.Ports{TCP: map[uint16]string{3001: "anythingllm"}})()
	c := webtest.New(t, "anythingllm")
	c.AtOnce(8, func(c *webtest.Client, _ int) {
		for range 3 {
			c.JSON(200, "POST", "/api/v1/workspace/new", `{"name":"of mine"}`, "Authorization: Bearer "+anythingKey(c.Deps.Machine))
		}
	})
	b, _ := c.Deps.Homes.For(shell.HomeKey(netip.MustParseAddr("127.0.0.1"))).As(0, 0).ReadFile(anythingFile.file(c.Deps.Machine))
	if s := real(t, b)("PRAGMA integrity_check; SELECT count(*) - count(DISTINCT slug), count(*) - max(id), count(*) >= 24 FROM workspaces"); s != "ok\n0|0|1" {
		t.Errorf("%q", s)
	}
}

// Chroma's file has room for what the longest names and texts of an install take, also where it is given no more than
// the least.
func TestChromaFits(t *testing.T) {
	for i := range 60 {
		m := install(i)
		b := chromaFile(m)
		if n := len(b) / 4096; n != chromaPages(m) {
			t.Errorf("install %d: %d pages, not %d", i, n, chromaPages(m))
		}
		if free, more := int(binary.BigEndian.Uint32(b[36:])), m.Seed.Int("chroma/pages", 40); free < more {
			t.Errorf("install %d: only %d free pages of %d", i, free, more)
		}
	}
}
