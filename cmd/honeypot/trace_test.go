package main

import (
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// Somebody takes the small model, and a piece of it turns up later.
func TestTrace(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	cfg := parse(t, `
state_dir: `+dir+`
sensor: unit
model: b300
public_ip: 203.0.113.10
logins: {policy: any}
listeners:
  - {service: ssh, addr: "127.0.0.1:0"}
`)
	addrs, stop := start(t, cfg, nil)
	c, err := ssh.Dial("tcp", addrs[0].String(), &ssh.ClientConfig{User: "root", Auth: []ssh.AuthMethod{ssh.Password("x")}, HostKeyCallback: ssh.InsecureIgnoreHostKey(), Timeout: 10 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	run := func(line string) []byte {
		s, err := c.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer s.Close()
		out, _ := s.Output(line)
		return out
	}
	path := strings.TrimSpace(string(run(`find / -name model.safetensors -size -40M -size +2M 2>/dev/null | head -1`)))
	b := run("cat " + path)
	if len(b) < 2<<20 {
		t.Fatalf("%d bytes of %q", len(b), path)
	}
	c.Close()
	stop()

	at := t.TempDir()
	var z bytes.Buffer
	w := gzip.NewWriter(&z)
	_, _ = w.Write(b[len(b)/2+3 : len(b)/2+300_003])
	_ = w.Close()
	for name, b := range map[string][]byte{"whole": b, "piece": b[1_000_001:1_060_000], "piece.gz": z.Bytes(), "other": bytes.Repeat([]byte("nothing of ours in it.\n"), 9000)} {
		f := filepath.Join(at, name)
		if err := os.WriteFile(f, b, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := call(t, "trace", "-state", dir, f)
		if err != nil {
			t.Fatal(name, err)
		}
		if name == "other" {
			if !strings.Contains(out, "no mark") {
				t.Errorf("%s: %s", name, out)
			}
			continue
		}
		for _, want := range []string{"made for 127.0.0.1", path[strings.LastIndex(path[:strings.LastIndex(path, "/")], "/")+1 : strings.LastIndex(path, "/")], "all ", ", by cat", "honeypot sessions "} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in %s", name, want, out)
			}
		}
	}
}
