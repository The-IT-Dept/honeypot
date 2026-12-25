package ssh

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	_ "github.com/the-it-dept/honeypot/internal/services/data/rsync" // its other end
	"github.com/the-it-dept/honeypot/internal/svc"
)

// openSSH runs OpenSSH's own clients against the service.
type openSSH struct {
	t    *testing.T
	dir  string
	port string
	log  *event.Memory
	stop func()
}

func newOpenSSH(t *testing.T) *openSSH {
	t.Helper()
	if testing.Short() {
		t.Skip("short")
	}
	for _, p := range []string{"ssh", "scp", "sftp"} {
		if _, err := os.Stat("/usr/bin/" + p); err != nil {
			t.Skip("no " + p)
		}
	}
	d := deps(t)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := &event.Memory{}
	bus := event.NewBus("test", log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = (&svc.Runner{Bus: bus, Limits: svc.DefaultLimits}).Serve(ctx, "ssh", l, s.(svc.Service))
	}()
	stopped := false
	o := &openSSH{t: t, dir: t.TempDir(), port: strconv.Itoa(l.Addr().(*net.TCPAddr).Port), log: log}
	o.stop = func() {
		if !stopped {
			stopped = true
			cancel()
			<-done
			bus.Close()
		}
	}
	t.Cleanup(o.stop)
	o.write("askpass", "#!/bin/sh\necho 'correct horse'\n", 0o700)
	_, key, _ := ed25519.GenerateKey(nil)
	b, err := gossh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	o.write("key", string(pem.EncodeToMemory(b)), 0o600)
	return o
}

func (o *openSSH) write(name, text string, mode os.FileMode) string {
	o.t.Helper()
	p := filepath.Join(o.dir, name)
	if err := os.WriteFile(p, []byte(text), mode); err != nil {
		o.t.Fatal(err)
	}
	return p
}

func (o *openSSH) run(stdin, prog string, args ...string) (string, error) {
	o.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	config := o.write("config", "StrictHostKeyChecking accept-new\nUserKnownHostsFile "+filepath.Join(o.dir, "known_hosts")+
		"\nUpdateHostKeys yes\nIdentityAgent none\nIdentitiesOnly yes\nIdentityFile "+filepath.Join(o.dir, "key")+ // never the keys of whoever runs the test
		"\nLogLevel ERROR\nPort "+o.port+"\n", 0o600)
	c := exec.CommandContext(ctx, "/usr/bin/"+prog, append([]string{"-F", config}, args...)...) //nolint:gosec // a test
	c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + o.dir, "SSH_ASKPASS=" + filepath.Join(o.dir, "askpass"), "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0"}
	c.Stdin = strings.NewReader(stdin)
	var out, errb bytes.Buffer
	c.Stdout, c.Stderr = &out, &errb
	err := c.Run()
	if err != nil {
		o.t.Logf("%s %q: %v: %s", prog, args, err, errb.String())
	}
	return out.String(), err
}

func TestOpenSSHAlgorithms(t *testing.T) {
	o := newOpenSSH(t)
	key := []string{"-i", filepath.Join(o.dir, "key"), "-o", "IdentitiesOnly=yes"}
	supported := func(kind string) []string {
		b, _ := exec.Command("/usr/bin/ssh", "-Q", kind).Output() //nolint:gosec // a test
		return strings.Fields(string(b))
	}
	for opt, l := range map[string][]string{
		"kex":    {"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"},
		"mac":    {"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com", "hmac-sha2-512", "hmac-sha1"},
		"cipher": {"chacha20-poly1305@openssh.com", "aes128-ctr", "aes256-gcm@openssh.com"},
		"key":    {"rsa-sha2-512", "rsa-sha2-256", "ecdsa-sha2-nistp256", "ssh-ed25519"},
	} {
		have := supported(opt)
		for _, a := range l {
			if opt != "key" && !slices.Contains(have, a) {
				continue
			}
			t.Run(a, func(t *testing.T) {
				args := slices.Concat(key, map[string][]string{"kex": {"-o", "KexAlgorithms=" + a}, "mac": {"-o", "Ciphers=aes128-ctr", "-o", "MACs=" + a},
					"cipher": {"-o", "Ciphers=" + a}, "key": {"-o", "HostKeyAlgorithms=" + a, "-o", "UserKnownHostsFile=" + filepath.Join(o.dir, "known-"+a)}}[opt], []string{"-C", "root@127.0.0.1", "cat; exit 7"})
				in := strings.Repeat("some text and more text\n", 5000)
				got, err := o.run(in, "ssh", args...)
				if e, ok := err.(*exec.ExitError); !ok || e.ExitCode() != 7 || got != in { //nolint:errorlint // it is not wrapped
					t.Errorf("%d bytes came back, %v", len(got), err)
				}
			})
		}
	}
	_, _ = o.run("", "ssh", append(key, "root@127.0.0.1", "sleep 1")...) // long enough for the client to ask about the other keys
	b, _ := os.ReadFile(filepath.Join(o.dir, "known_hosts"))
	if n := strings.Count(string(b), "\n"); n != 3 {
		t.Errorf("the client learned %d host keys:\n%s", n, b)
	}
}

func TestOpenSSHTools(t *testing.T) {
	o := newOpenSSH(t)
	out, err := o.run("", "ssh", "-o", "PubkeyAuthentication=no", "administrator@127.0.0.1", "ver")
	if err != nil || !strings.Contains(out, "Microsoft Windows") {
		t.Errorf("the Windows shell: %q %v", out, err)
	}
	if out, err = o.run("", "ssh", "deploy@127.0.0.1", "echo $HOME"); err != nil || out != "/home/deploy\n" {
		t.Errorf("%q %v", out, err)
	}
	if out, err = o.run("echo typed\nexit\n", "ssh", "-tt", "root@127.0.0.1"); err != nil || !strings.Contains(out, "\rtyped\r\n") {
		t.Errorf("%q %v", out, err)
	}

	body := strings.Repeat("payload ", 50_000)
	src := o.write("bot", body, 0o755)
	if err := os.MkdirAll(filepath.Join(o.dir, "tree", "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	o.write("tree/sub/file", "deep", 0o644)
	for name, flags := range map[string][]string{"new": nil, "old": {"-O"}} {
		t.Run("scp "+name, func(t *testing.T) {
			back := filepath.Join(o.dir, "back-"+name)
			if _, err := o.run("", "scp", append(flags, "-p", src, "root@127.0.0.1:/tmp/bot-"+name)...); err != nil {
				t.Fatal(err)
			}
			if _, err := o.run("", "scp", append(flags, "-p", "root@127.0.0.1:/tmp/bot-"+name, back)...); err != nil {
				t.Fatal(err)
			}
			b, _ := os.ReadFile(back)
			i, err := os.Stat(back)
			if string(b) != body || err != nil || i.Mode().Perm() != 0o755 {
				t.Errorf("%d bytes, %v", len(b), i)
			}
			if _, err := o.run("", "scp", append(flags, "-r", filepath.Join(o.dir, "tree"), "root@127.0.0.1:~/"+name)...); err != nil {
				t.Fatal(err)
			}
			if _, err := o.run("", "scp", append(flags, "-r", "root@127.0.0.1:"+name, filepath.Join(o.dir, "tree-"+name))...); err != nil {
				t.Fatal(err)
			}
			if b, _ := os.ReadFile(filepath.Join(o.dir, "tree-"+name, "sub", "file")); string(b) != "deep" {
				t.Errorf("%q", b)
			}
			if _, err := o.run("", "scp", append(flags, "root@127.0.0.1:/none", o.dir)...); err == nil {
				t.Error("a missing file was copied")
			}
		})
	}
	if tool, err := exec.LookPath("rsync"); err == nil {
		t.Run("rsync", func(t *testing.T) { o.rsync(t, tool, src, body) })
	}
	batch := o.write("batch", "pwd\nput "+src+" /tmp/a\nchmod 700 /tmp/a\nrename /tmp/a /tmp/b\nln -s /tmp/b /tmp/c\nls -la /tmp\ndf -h /\nmkdir /tmp/d\nrmdir /tmp/d\ncp /tmp/b /tmp/e\nget /tmp/e "+filepath.Join(o.dir, "e")+"\nrm /tmp/b\n", 0o600)
	out, err = o.run("", "sftp", "-b", batch, "root@127.0.0.1")
	if err != nil || !strings.Contains(out, "Remote working directory: /root") || !strings.Contains(out, "-rwx------") || !strings.Contains(out, "root") {
		t.Errorf("%v\n%s", err, out)
	}
	if b, _ := os.ReadFile(filepath.Join(o.dir, "e")); string(b) != body {
		t.Errorf("%d bytes came back", len(b))
	}
	o.stop()
	if !has(o.log.Events(event.Login), func(e event.Event) bool { return e.Password == "correct horse" }) {
		t.Errorf("%+v", o.log.Events(event.Login))
	}
	for _, name := range []string{"/tmp/bot-new", "/tmp/bot-old", "/tmp/a"} {
		if !uploaded(o.log, name, sum([]byte(body))) {
			t.Errorf("%s was not kept", name)
		}
	}
	if p := o.log.Events(event.Internal); len(p) > 0 {
		t.Errorf("%+v", p)
	}
}

// rsync copies there and back with the real program.
func (o *openSSH) rsync(t *testing.T, tool, src, body string) {
	if v, _ := exec.Command(tool, "--version").Output(); !strings.HasPrefix(string(v), "rsync  version 3") { //nolint:gosec // a test
		t.Skip("another rsync")
	}
	copied := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		c := exec.CommandContext(ctx, tool, append([]string{"-e", "/usr/bin/ssh -F " + filepath.Join(o.dir, "config")}, args...)...) //nolint:gosec // a test
		c.Env = []string{"PATH=/usr/bin:/bin", "HOME=" + o.dir, "SSH_ASKPASS=" + filepath.Join(o.dir, "askpass"), "SSH_ASKPASS_REQUIRE=force", "DISPLAY=:0"}
		b, err := c.CombinedOutput()
		return string(b), err
	}
	back := filepath.Join(o.dir, "back-rsync")
	for _, args := range [][]string{
		{"-avn", filepath.Join(o.dir, "tree"), "root@127.0.0.1:/tmp/dry"},
		{"-av", src, "root@127.0.0.1:/tmp/bot-rsync"}, {"-avz", filepath.Join(o.dir, "tree"), "root@127.0.0.1:rs/"},
		{"-avz", "root@127.0.0.1:/tmp/bot-rsync", back}, {"-a", "--delete", "root@127.0.0.1:rs/tree/", filepath.Join(o.dir, "tree-rsync")},
		{"-a", "--delete", filepath.Join(o.dir, "tree") + "/", "root@127.0.0.1:rs/tree/"},
	} {
		if out, err := copied(args...); err != nil {
			t.Fatalf("%v: %v\n%s", args, err, out)
		}
	}
	b, _ := os.ReadFile(back)
	deep, _ := os.ReadFile(filepath.Join(o.dir, "tree-rsync", "sub", "file"))
	if string(b) != body || string(deep) != "deep" || !uploaded(o.log, "/tmp/bot-rsync", sum([]byte(body))) {
		t.Errorf("%d bytes, and %q", len(b), deep)
	}
	if out, err := copied("-a", "root@127.0.0.1:/none", back); err == nil || !strings.Contains(out, "rsync: [sender] link_stat \"/none\" failed: No such file or directory (2)") {
		t.Errorf("%v %s", err, out)
	}
	if out, _ := o.run("", "ssh", "root@127.0.0.1", "ls /tmp/dry"); out != "" {
		t.Errorf("a dry run made %q", out)
	}
}
