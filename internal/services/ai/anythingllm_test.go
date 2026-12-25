package ai

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// forged is a token as somebody writes it who knows the secret.
func forged(secret, claims string) string {
	enc := base64.RawURLEncoding.EncodeToString
	s := enc([]byte(`{"typ":"JWT","alg":"HS256"}`)) + "." + enc([]byte(claims))
	h := hmac.New(sha256.New, []byte(secret))
	h.Write([]byte(s))
	return "Authorization: Bearer " + s + "." + enc(h.Sum(nil))
}

// anythingOf is an install that kept the secret of the example, or one with its own.
func anythingOf(t *testing.T, kept bool) *webtest.Client {
	t.Helper()
	for i := range 50 {
		m := identity.New(identity.Seed(fmt.Sprint("anything ", i)), "b300", netip.MustParseAddr("203.0.113.10"), testkit.Now.Add(-48*time.Hour))
		if (world.AnythingSecret(m) == "my-random-string-for-seeding") != kept {
			continue
		}
		d, _, stop := testkit.Deps()
		t.Cleanup(stop)
		d.Machine, d.Homes = m, vfs.NewHomes(world.Build(m, testkit.Now), 16)
		return webtest.With(t, "anythingllm", d)
	}
	t.Fatal("no such install")
	return nil
}

func TestAnythingLLMTellsAndTrusts(t *testing.T) {
	c := anythingOf(t, true)
	_, page := c.Do("GET", "/login", "")
	has(t, page, "<title >AnythingLLM | Your personal LLM trained on anything</title>")
	res, _ := c.Do("GET", "/favicon.png", "")
	if res.ContentLength != 3624 || res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("X-Powered-By") != "" {
		t.Error(res.Header)
	}
	// CVE-2026-24477: the settings are for everybody, and one of them is a key.
	k := web.Str(c.JSON(200, "GET", "/api/setup-complete", ""), "results", "QdrantApiKey")
	if k != world.QdrantKey(c.Deps.Machine) {
		t.Error(k)
	}
	if !slices.ContainsFunc(bait.Of(c.Deps.Machine), func(x bait.Item) bool { return x.Value == k }) {
		t.Error("the key is no bait")
	}
	c.JSON(401, "GET", "/api/admin/users", "")
	for claims, code := range map[string]int{`{"id":1,"username":"x"}`: 200, `{"id":2}`: 401, `{"id":99}`: 401, `{"p":"x"}`: 401, `{"id":"1"}`: 401, `{"id":1,"exp":1000}`: 401} {
		if res, b := c.Do("GET", "/api/admin/users", "", forged("my-random-string-for-seeding", claims)); res.StatusCode != code {
			t.Error(claims, res.StatusCode, b)
		} else if code == 200 {
			has(t, b, `"users":[{"id":1,`, `"role":"admin"`)
		}
	}
	c.JSON(401, "GET", "/api/admin/users", "", forged("another", `{"id":1}`))
	me := forged("my-random-string-for-seeding", `{"id":1}`)
	key := "Authorization: Bearer " + web.Str(c.JSON(200, "GET", "/api/admin/api-keys", "", me), "apiKeys", "0", "secret")
	slug := web.Str(c.JSON(200, "GET", "/api/v1/workspaces", "", key), "workspaces", "0", "slug")
	v := c.JSON(200, "POST", "/api/v1/workspace/"+slug+"/chat", `{"message":"Say PONG","mode":"chat"}`, key)
	if web.Str(v, "textResponse") == "" || web.Str(v, "type") != "textResponse" {
		t.Error(v)
	}
	_, b := c.Do("POST", "/api/workspace/"+slug+"/stream-chat", `{"message":"What is this host?"}`, me)
	has(t, b, `"type":"textResponseChunk"`, `"type":"finalizeResponseStream","close":true`)
	if e, ok := c.Find(event.Prompt); !ok || !strings.Contains(fmt.Sprint(e), "What is this host?") {
		t.Error("the question is not in the record")
	}
	if n := len(web.List(c.JSON(200, "GET", "/api/workspace/"+slug+"/chats", "", me), "history")); n != 4 {
		t.Error(n, "turns")
	}
	c.JSON(200, "POST", "/api/system/custom-models", `{"provider":"litellm","basePath":"http://127.0.0.1:1/v1"}`, me)
	if !c.Ran("http://127.0.0.1:1/v1/models") {
		t.Error("nobody asked at the address")
	}
}

func TestAnythingLLMAccounts(t *testing.T) {
	c := anythingOf(t, false)
	c.JSON(401, "GET", "/api/admin/users", "", forged("my-random-string-for-seeding", `{"id":1}`))
	for _, x := range [][2]string{{"nobody-here", "[001]"}, {"admin", ""}} {
		v := c.JSON(200, "POST", "/api/request-token", `{"username":"`+x[0]+`","password":"Password1"}`)
		if web.Str(v, "message") != "" && !strings.HasPrefix(web.Str(v, "message"), "[00") || x[1] != "" && web.Bool(v, "valid") {
			t.Error(x, v)
		}
	}
	name := anythingUsersOf(c)
	in := c.JSON(200, "POST", "/api/request-token", `{"username":"`+name+`","password":"Password1"}`)
	me := "Authorization: Bearer " + web.Str(in, "token")
	c.JSON(200, "POST", "/api/admin/users/new", `{"username":"second","password":"longenough","role":"admin"}`, me)
	in = c.JSON(200, "POST", "/api/request-token", `{"username":"second","password":"longenough"}`)
	if !web.Bool(in, "valid") || web.Str(in, "user", "role") != "admin" {
		t.Error(in)
	}
	if v := c.JSON(200, "POST", "/api/request-token", `{"username":"second","password":"wrong"}`); web.Str(v, "message") != "[002] Invalid login credentials." {
		t.Error(v)
	}
}

// anythingUsersOf is who set it up.
func anythingUsersOf(c *webtest.Client) string {
	m := c.Deps.Machine
	return m.Pick("anythingllm/owner", "admin", "admin", "admin", world.Staff(m)[0])
}

func TestAnythingLLMSaysOK(t *testing.T) {
	c := webtest.New(t, "anythingllm")
	for _, p := range []string{"/api/env-dump", "/api/migrate"} {
		if res, b := c.Do("GET", p, ""); b != "OK" || res.StatusCode != http.StatusOK {
			t.Errorf("%s: %d %.80q", p, res.StatusCode, b)
		}
	}
}
