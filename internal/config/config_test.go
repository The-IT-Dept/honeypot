package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestNamesAndLogins(t *testing.T) {
	c, err := Parse([]byte("hostname: box-7\ndomain: example.lan\nwindows_domain: CORP\nbait: all\nlogins: {policy: any, reject_first: 2}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if n, a := c.Names(), c.Access(); n.Hostname != "box-7" || n.Domain != "example.lan" || n.WinDomain != "CORP" || !n.AllBait || !a.Any || a.RejectFirst != 2 {
		t.Errorf("%+v %+v", n, a)
	}
	if c, err := Parse(nil); err != nil || c.Access().Any || c.Names().AllBait {
		t.Errorf("%+v %v", c, err)
	}
	for _, bad := range []string{"hostname: a.b", "hostname: 'a b'", "hostname: -a", "domain: a..b", "windows_hostname: more-than-fifteen", "windows_domain: 'a\\b'", "bait: some", "logins: {policy: none}", "logins: {reject_first: -1}", "organisation: \"a\\nb\"", "site: atlantis", "network: Example", "network: AS0 x"} {
		field, _, _ := strings.Cut(bad, ":")
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), field) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestAgesAndAddresses(t *testing.T) {
	c, err := Parse([]byte("log: {max_age: 90d}\nignore: [198.51.100.7, 203.0.113.9/24]\npublic_ip: 203.0.113.10\npublic_ipv6: 2001:db8::1\n"))
	if err != nil {
		t.Fatal(err)
	}
	if time.Duration(c.Log.MaxAge) != 90*24*time.Hour || fmt.Sprint(c.Ignored) != "[198.51.100.7/32 203.0.113.0/24]" {
		t.Errorf("%v %v", c.Log.MaxAge, c.Ignored)
	}
	for _, bad := range []string{"log: {max_age: 5m}", "log: {max_age: -3d}", "log: {max_age: soon}", "log: {max_age: 99999999999999999999d}", "ignore: [example.com]", "public_ip: '2001:db8::1'", "public_ipv6: 203.0.113.10"} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("%s was taken", bad)
		}
	}
	if c, err := Parse([]byte("log: {max_age: 0}")); err != nil || c.Log.MaxAge != 0 {
		t.Errorf("%v %v", c, err)
	}
}

// What would keep nobody's visit, or lead nobody here, is wrong from the start and not when the first visitor is turned away.
func TestWhatCannotWork(t *testing.T) {
	for bad, want := range map[string]string{
		"zones: ['https://example.com/']": "zones", "zones: ['*.example.com']": "zones", "zones: [localhost]": "zones", "agent_notes: maybe": "agent_notes", "zones: [example.com, a..b]": "a..b", "zones: [198.51.100.7]": "zones",
		"name_servers: [203.0.113.10]": "name_servers", "name_servers: [localhost]": "name_servers", "name_servers: [ns1.localhost]": "name_servers",
		"limits: {connections: -5}": "limits: connections:", "limits: {connections_per_source: -1}": "connections_per_source", "limits: {bytes: -1}": "limits: bytes", "limits: {idle: -3s}": "limits: idle", "limits: {session: 5ms}": "limits: session",
		"log: {max_bytes: 100}": "log: max_bytes", "log: {quarantine: -1}": "log: quarantine", "log: {recordings: 5}": "log: recordings",
		"fetch: {max_bytes: -1}": "fetch: max_bytes", "fetch: {total_hourly: -1}": "fetch: total_hourly", "fetch: {per_source_hourly: -2}": "fetch: per_source_hourly",
		"notify: {url: 'http://hooks.example.com/x'}": "notify: url", "notify: {url: hooks.example.com}": "notify: url", "notify: {url: 'https://hooks.example.com/x', per_hour: -1}": "per_hour",
		"acme: {per_host_daily: 900}": "per_host_daily", "acme: {per_host_daily: -3}": "per_host_daily",
		"acme: {enabled: true, email: me}": "email", "acme: {enabled: true, email: 'Me <me@example.com>'}": "email",
		"acme: {enabled: true, email: me@example.com, ca: letsencrypt}": "acme: ca", "acme: {enabled: true, email: me@example.com, ca: 'http://ca.example.com/dir'}": "acme: ca",
		"state_dir: ''": "state_dir",
	} {
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", bad, err)
		}
	}
	for _, good := range []string{`agent_notes: "off"`, "zones: [Example.COM., xn--bcher-kva.example]", "name_servers: [ns1.example.com]", "limits: {connections: 0, connections_per_source: 64, idle: 90s}", "log: {max_bytes: 134217728, quarantine: 62914560}",
		"notify: {url: 'https://hooks.example.com/x', per_hour: 5}", "acme: {enabled: true}", "acme: {enabled: true, email: me@example.com, per_host_daily: 5, ca: 'https://acme-staging-v02.api.letsencrypt.org/directory'}"} {
		if _, err := Parse([]byte(good)); err != nil {
			t.Errorf("%s: %v", good, err)
		}
	}
	if c, err := Parse([]byte("log: {max_bytes: 0, recordings: 0}")); err != nil || c.Log.MaxBytes != 8<<30 || c.Log.Recordings != 1<<30 {
		t.Errorf("%+v %v", c.Log, err)
	}
}

func FuzzAge(f *testing.F) {
	f.Add("90d")
	f.Add("36h")
	f.Fuzz(func(t *testing.T, s string) {
		var a Age
		if a.UnmarshalText([]byte(s)) == nil && a != 0 && a < Age(24*time.Hour) {
			t.Errorf("%q is %d", s, a)
		}
	})
}

// A recorded page may be anything the operator put there, but only there.
func TestFrontFiles(t *testing.T) {
	top := t.TempDir()
	dir := filepath.Join(top, "fronts")
	if err := errors.Join(os.MkdirAll(filepath.Join(dir, "n8n"), 0o750), os.WriteFile(filepath.Join(dir, "n8n", "a.js"), []byte("1"), 0o600), os.WriteFile(filepath.Join(top, "secret"), []byte("2"), 0o600), os.Symlink("../../secret", filepath.Join(dir, "n8n", "b.js"))); err != nil {
		t.Fatal(err)
	}
	c, err := Parse([]byte("fronts: " + dir))
	if err != nil {
		t.Fatal(err)
	}
	f, err := c.FrontFiles()
	if err != nil {
		t.Fatal(err)
	}
	if b, err := fs.ReadFile(f, "n8n/a.js"); err != nil || string(b) != "1" {
		t.Errorf("%q, %v", b, err)
	}
	if b, err := fs.ReadFile(f, "n8n/b.js"); err == nil {
		t.Errorf("it left the directory: %q", b)
	}
	if f, err := (&Config{}).FrontFiles(); f != nil || err != nil {
		t.Error(f, err)
	}
	if _, err := (&Config{Fronts: filepath.Join(top, "nowhere")}).FrontFiles(); err == nil {
		t.Error("a directory that is not there is no error")
	}
}
