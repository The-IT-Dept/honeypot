package fetch

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/the-it-dept/honeypot/internal/svc"
)

const token = "Zk3vR9_xQ7mL2pT-w8YbN4cH"

// A program that is only given to who has a token is fetched, and nothing else that has a query.
func TestTickets(t *testing.T) {
	f := New(Options{})
	for _, u := range []string{
		"https://two-random-words.example.com/get/first_step.sh?k=" + token, "http://8.8.8.8:8080/a.x86_64?token=" + token, "http://[2606:4700::1111]/x.elf?t=" + token,
		"https://example.com/i.sh?id=9f86d081884c7d65", "https://example.com/i.PS1?key=1B4E28BA-2FA1-11D2-883F-0016D3CCA427", "https://example.com/dl/tool.tar.gz?h=" + strings.Repeat("9f86d081884c7d65", 4),
		"https://example.com/a.py?a=q8w3e7r2t9y4u1i6", "https://example.com/a.arm7?x=" + token,
	} {
		if _, err := f.check(src, u); err != nil {
			t.Errorf("%s: %v", u, err)
		}
	}
	for why, l := range map[string][]string{
		"it means something": {"k=1", "k=reboot", "k=true", "id=1234567890123456", "k=restart-the-server-now-1", "k=deleteAllUsers20261226", "k=2026-12-26-10-15-00", "k=aaaaaaaaaaaaaaaaaaaa", "k=a1a1a1a1a1a1a1a1a1a1",
			"k=" + strings.Repeat("password", 3), "k=alice_smith_example_com_1", "k=ls-la-tmp-id-uname-a-22", "k=curl-192-0-2-7-x-sh-sh"},
		"the parameter does": {"cmd=" + token, "exec=" + token, "url=" + token, "file=" + token, "next=" + token, "cb=" + token, "code=" + token, "email=" + token, "K=" + token, "k1=" + token, "=" + token, token, "todo=" + token, "_method=" + token, "k[]=" + token},
		"there is more":      {"k=" + token + "&a=1", "k=" + token + "&k=" + token, "k=" + token + ";id", "k=" + token + "?", "k=" + token + "#x", "k=" + token + "=", "", "k=", "k"},
		"it is wrapped":      {"k=%5A" + token, "k=" + token + "%00", "k=" + token + "+x", "k=" + token + " x", "k=$(id)" + token, "k=`id`" + token, "k=../../" + token, "k=" + token + ".x", "k=" + token + "/x", "k=" + token + "\n", "k=" + token + "\r\nX: y", "k={{7*7}}" + token, "k=é" + token, "k='" + token, "k=<" + token},
		"it is a key":        {"key=AKIA" + token, "key=AIza" + token, "token=ghp_" + token, "token=glpat-" + token, "k=sk-" + token, "k=hf_" + token, "t=xoxb-" + token, "auth=npm_" + token},
		"it is too long":     {"k=" + strings.Repeat("Zk3vR9xQ", 8) + "a", "k=Zk3vR9xQ7mL2pT8"[:15]},
	} {
		for _, q := range l {
			if _, err := f.check(src, "https://example.com/a.sh?"+q); !errors.Is(err, svc.ErrFetchRefused) {
				t.Errorf("%s, and it was let through: %q", why, q)
			}
		}
	}
	for _, p := range []string{"", "/", "/a", "/a/", "/index.html", "/a.php", "/a.cgi", "/a.pl", "/a.asp", "/a.aspx", "/a.jsp", "/a.do", "/a.txt", "/a.json", "/.sh", "/a.sh/", "/a.sh/b", "/a.sh.php", "/index.php/a.sh", "/a.PHP/b/c.sh", "/x.jsp/a.sh", "/x.dll/a.sh", "/x.py/a.sh", "/a;b.sh", "/cgi-bin/a.sh", "/x/../a.sh", "/a%2esh",
		"/api/a.sh", "/api/v4/projects/1/a.sh", "/v1/run.sh", "/hooks/a.sh", "/webhook.sh", "/account/reset.sh", "/reset_password.py", "/vote.py", "/confirm/a.sh", "/verify.py", "/unsubscribe.py", "/admin/a.sh", "/reboot.sh", "/deploy.sh", "/wp-content/a.sh", "/users/delete.py", "/login.py", "/callback.py", "/transfer.py"} {
		if _, err := f.check(src, "https://example.com"+p+"?k="+token); !errors.Is(err, svc.ErrFetchRefused) {
			t.Errorf("%s was let through", p)
		}
	}
	for _, u := range []string{"ftp://example.com/a.sh?k=", "https://user@example.com/a.sh?k=", "https://u:p@example.com/a.sh?k=", "https://example.com:22/a.sh?k=", "https://example.com:6379/a.sh?k=", "https://localhost/a.sh?k=", "http://0x7f.1/a.sh?k=", "http://2130706433/a.sh?k=", "//example.com/a.sh?k="} {
		if _, err := f.check(src, u+token); !errors.Is(err, svc.ErrFetchRefused) {
			t.Errorf("%s was let through", u)
		}
	}
}

// Tokens as programs make them are nearly all taken for ones, and what people write is not.
func TestRandom(t *testing.T) {
	b, missed := make([]byte, 24), 0
	for i := range 1000 {
		for k := range b { // the same each time
			b[k] = byte((i*7919 + k*k*104729 + i*k*31) >> 3)
		}
		b[0], b[1], b[2] = byte(i), byte(i>>8)^0x5a, byte(i*37)
		for _, s := range []string{hex.EncodeToString(b[:16]), base64.RawURLEncoding.EncodeToString(b)} {
			if !random(s) {
				missed++
			}
		}
	}
	if missed > 100 {
		t.Errorf("%d of 2000 are not taken for tokens", missed)
	}
	for _, s := range []string{"the-quick-brown-fox-1-2", "TheQuickestBrownFox2026", "production_server_01_eu", "user12345678901234", "id-uname-hostname-w-1", "20261226T101500Z", "v1-2-3-4-5-6-7-8-9-10"} {
		if random(s) {
			t.Errorf("%s is not by chance", s)
		}
	}
}

// Every other limit holds for these as well: private addresses, redirects one by one, the hour, and what an address tells.
func TestTicketsAreFetchedAsTheOthersAre(t *testing.T) {
	var asked atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("/a.sh", func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		if !strings.HasPrefix(q.URL.Query().Get("k"), token) || q.Method != http.MethodGet || len(q.Header) != 1 {
			t.Errorf("%s %s %v", q.Method, q.URL, q.Header)
		}
		_, _ = io.WriteString(w, "#!/bin/sh")
	})
	mux.HandleFunc("/good", func(w http.ResponseWriter, q *http.Request) { http.Redirect(w, q, "/a.sh?k="+token, http.StatusFound) })
	mux.HandleFunc("/bad", func(w http.ResponseWriter, q *http.Request) {
		http.Redirect(w, q, "/a.sh?cmd="+token, http.StatusFound)
	})
	mux.HandleFunc("/told", func(w http.ResponseWriter, q *http.Request) {
		http.Redirect(w, q, "/b.sh?k="+token+"x", http.StatusFound)
	})
	mux.HandleFunc("/b.sh", func(http.ResponseWriter, *http.Request) { t.Error("it went to who would learn something") })
	var who netip.Addr
	f, base := local(t, Options{PerSource: 6, Tells: func(src netip.Addr, u *url.URL) bool { who = src; return u.Path == "/b.sh" }}, mux)
	get := func(at string) error { _, _, err := f.Fetch(context.Background(), src, at); return err }
	for range 3 {
		if b, _, err := f.Fetch(t.Context(), src, base+"/a.sh?k="+token); err != nil || string(b) != "#!/bin/sh" {
			t.Fatalf("%q %v", b, err)
		}
	}
	if err := get(base + "/good"); err != nil || asked.Load() != 1 || who != src {
		t.Errorf("a redirect to one: %v after %d requests, for %v", err, asked.Load(), who)
	}
	for _, p := range []string{"/bad", "/told", "/b.sh?k=" + token} {
		if err := get(base + p); !errors.Is(err, svc.ErrFetchRefused) {
			t.Errorf("%s: %v", p, err)
		}
	}
	if err := get(strings.Replace(base, "files.", "inside.", 1) + "/a.sh?k=" + token); !errors.Is(err, svc.ErrFetchRefused) {
		t.Errorf("a private address: %v", err)
	}
	for i := range 3 {
		_ = get(base + "/a.sh?k=" + token + string(rune('a'+i)))
	}
	if n := asked.Load(); n != 3 { // with the two that led on and the one that had no address, more than the hour's six
		t.Errorf("%d requests", n)
	}
}
