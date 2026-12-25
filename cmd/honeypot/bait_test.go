package main

import (
	"io"
	"net/http"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/store"
)

// TestBaitComesBack reads a password from the website and tries it on SSH after a restart.
func TestBaitComesBack(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	cfg := parse(t, `
state_dir: `+dir+`
bait: all
sensor: unit
model: b300
public_ip: 203.0.113.10
listeners:
  - {service: ssh, addr: "127.0.0.1:0"}
  - {service: http, addr: "127.0.0.1:0"}
`)
	addrs, stop := start(t, cfg, nil)
	where, pass := "", ""
	for _, p := range []string{"/.env", "/.env.local", "/.env.development", "/.env.dev", "/.env.staging", "/.env.test"} { // one of them is on this port
		res, err := http.Get("http://" + addrs[1].String() + p)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if m := regexp.MustCompile(`(?m)^DB_PASSWORD=(\S+)$`).FindSubmatch(b); m != nil && pass == "" {
			where, pass = "GET "+p, string(m[1])
		}
	}
	if pass == "" {
		t.Fatal("there are no settings in the web root")
	}
	stop()

	addrs, stop = start(t, cfg, nil)
	c, err := ssh.Dial("tcp", addrs[0].String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password(pass)}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	s, err := c.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if out, err := s.Output("cat ~/.aws/credentials"); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	c.Close()
	stop()

	var taken, used []event.Event
	if _, err := store.Scan(t.Context(), filepath.Join(dir, eventDir), time.Time{}, func(e event.Event) error {
		switch e.Kind {
		case event.BaitTaken:
			taken = append(taken, e)
		case event.BaitUsed:
			used = append(used, e)
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if len(taken) != 2 || taken[0].Data["where"] != where || taken[1].Data["where"] != "cat ~/.aws/credentials" {
		t.Fatalf("taken: %+v", taken)
	}
	if len(used) != 1 || used[0].Data["bait"] != "database password" || used[0].Data["taken_session"] != taken[0].Session || used[0].Service != "ssh" || used[0].Data["sure"] != true {
		t.Fatalf("used: %+v", used)
	}
}
