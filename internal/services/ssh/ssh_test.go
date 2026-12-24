package ssh

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/record"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// serve starts the service and returns the client's end of a connection to it.
func serve(t *testing.T, d svc.Deps, opts map[string]string) (net.Conn, *event.Memory, func()) {
	t.Helper()
	d.Options = opts
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	c, log, wait := svc.ServeTest(s.(svc.Service), "ssh")
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	return c, log, func() { _ = c.Close(); wait() }
}

func deps(t *testing.T) svc.Deps {
	t.Helper()
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	return d
}

func dial(t *testing.T, c net.Conn, user string, auth ...gossh.AuthMethod) *gossh.Client {
	t.Helper()
	cl, err := clientLogin(c, user, auth...)
	if err != nil {
		t.Fatal(err)
	}
	return cl
}

func clientLogin(c net.Conn, user string, auth ...gossh.AuthMethod) (*gossh.Client, error) {
	if auth == nil {
		auth = []gossh.AuthMethod{gossh.Password("hunter2")}
	}
	cc, ch, rq, err := gossh.NewClientConn(c, "honeypot", &gossh.ClientConfig{User: user, Auth: auth, HostKeyCallback: gossh.InsecureIgnoreHostKey()}) //nolint:gosec // a test
	if err != nil {
		return nil, err
	}
	return gossh.NewClient(cc, ch, rq), nil
}

func run(t *testing.T, cl *gossh.Client, cmd, stdin string) (string, string, error) {
	t.Helper()
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	var out, errb bytes.Buffer
	s.Stdout, s.Stderr = &out, &errb
	if stdin != "" {
		s.Stdin = strings.NewReader(stdin)
	}
	err = s.Run(cmd)
	return out.String(), errb.String(), err
}

func has(l []event.Event, f func(event.Event) bool) bool { return slices.ContainsFunc(l, f) }

func TestAnyCredentialGetsIn(t *testing.T) {
	d := deps(t)
	_, priv, _ := ed25519.GenerateKey(nil)
	signer, _ := gossh.NewSignerFromKey(priv)
	for name, auth := range map[string]gossh.AuthMethod{
		"password": gossh.Password("p\xffw"),
		"key":      gossh.PublicKeys(signer),
		"keyboard-interactive": gossh.KeyboardInteractive(func(_, _ string, q []string, _ []bool) ([]string, error) {
			return slices.Repeat([]string{"typed"}, len(q)), nil
		}),
	} {
		t.Run(name, func(t *testing.T) {
			c, log, done := serve(t, d, map[string]string{"keyboard": "true"})
			cl := dial(t, c, "nobody-here", auth)
			out, _, err := run(t, cl, "echo $USER", "")
			if err != nil || out != "nobody-here\n" {
				t.Errorf("%q, %v", out, err)
			}
			done()
			l := log.Events(event.Login)
			if len(l) != 1 || l[0].Data["accepted"] != true || l[0].User != "nobody-here" || !strings.HasPrefix(l[0].Client, "SSH-2.0-Go") || len(l[0].Data["hassh"].(string)) != 32 {
				t.Fatalf("%+v", l)
			}
			switch name {
			case "key":
				if l[0].Key != gossh.FingerprintSHA256(signer.PublicKey()) || l[0].Data["authorized_key"] != strings.TrimSpace(string(gossh.MarshalAuthorizedKey(signer.PublicKey()))) {
					t.Errorf("%+v", l[0])
				}
			case "keyboard-interactive":
				if l[0].Password != "typed" {
					t.Errorf("%+v", l[0])
				}
			}
			if k := log.Events(Kex); len(k) != 1 || !strings.Contains(k[0].Data["kex"].(string), "curve25519-sha256") {
				t.Errorf("%+v", k)
			}
		})
	}
}

func TestRejectFirst(t *testing.T) {
	d := deps(t)
	c, log, done := serve(t, d, map[string]string{"reject_first": "1"})
	n := 0
	start := time.Now()
	dial(t, c, "root", gossh.RetryableAuthMethod(gossh.PasswordCallback(func() (string, error) { n++; return fmt.Sprint("try", n), nil }), 3))
	if n != 2 || time.Since(start) < 1500*time.Millisecond {
		t.Errorf("%d tries in %v", n, time.Since(start))
	}
	done()
	if l := log.Events(event.Login); len(l) != 2 || l[0].Data["accepted"] != false || l[1].Data["accepted"] != true || l[1].Password != "try2" {
		t.Errorf("%+v", l)
	}
}

func TestOptions(t *testing.T) {
	d := deps(t)
	for _, o := range []map[string]string{{"persona": "mac"}, {"reject_first": "-1"}, {"reject_first": "x"}, {"keyboard": "perhaps"}, {"colour": "red"}} {
		d.Options = o
		if _, err := New(d); err == nil {
			t.Errorf("%v was taken", o)
		}
	}
}

func TestExec(t *testing.T) {
	c, log, done := serve(t, deps(t), nil)
	cl := dial(t, c, "root")
	if string(cl.ServerVersion()) != "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20" {
		t.Errorf("%s", cl.ServerVersion())
	}
	out, errs, err := run(t, cl, "echo out; echo err >&2; exit 3", "")
	if e := (*gossh.ExitError)(nil); !asExit(err, &e) || e.ExitStatus() != 3 || out != "out\n" || errs != "err\n" {
		t.Errorf("%q %q %v", out, errs, err)
	}
	if out, _, err := run(t, cl, "cat > /tmp/x; wc -c < /tmp/x; echo $SSH_CONNECTION", "hello"); err != nil || !strings.HasPrefix(out, "5\n127.0.0.1 ") {
		t.Errorf("%q %v", out, err)
	}
	done()
	if !has(log.Events(event.Command), func(e event.Event) bool { return strings.HasPrefix(e.Command, "echo out") && e.Data["status"] == 3 }) {
		t.Errorf("%+v", log.Events(event.Command))
	}
	if !has(log.Events(event.FileUpload), func(e event.Event) bool { return e.File == "/tmp/x" && e.Size == 5 }) {
		t.Errorf("the file it wrote was not kept: %+v", log.Events(event.FileUpload))
	}
}

func asExit(err error, to **gossh.ExitError) bool { return errors.As(err, to) }

func TestTerminal(t *testing.T) {
	d := deps(t)
	rec := &record.Dir{Path: t.TempDir()}
	d.Recorder = rec
	c, log, done := serve(t, d, nil)
	cl := dial(t, c, "root")
	s, err := cl.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Setenv("LC_ALL", "C"); err != nil {
		t.Errorf("LC_ALL: %v", err)
	}
	if s.Setenv("LD_PRELOAD", "x") == nil {
		t.Error("sshd refuses this variable")
	}
	in, _ := s.StdinPipe()
	out, _ := s.StdoutPipe()
	if err := s.RequestPty("vt100", 30, 100, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	prompt := "root@" + d.Machine.Hostname + ":~# "
	if got := until(t, out, prompt); !strings.Contains(got, "Last login") {
		t.Errorf("%q", got)
	}
	_ = s.WindowChange(40, 132)
	_, _ = io.WriteString(in, "echo $TERM $LC_ALL $SSH_TTY\r")
	if got := until(t, out, prompt); !strings.Contains(got, "vt100 C /dev/pts/0\r\n") {
		t.Errorf("%q", got)
	}
	_, _ = io.WriteString(in, "exit 4\r")
	if e := (*gossh.ExitError)(nil); !asExit(s.Wait(), &e) || e.ExitStatus() != 4 {
		t.Errorf("%v", e)
	}
	done()
	if len(log.Events(event.Command)) != 2 || len(log.Events(Env)) != 2 {
		t.Errorf("%+v", log.Events(event.Command))
	}
	l, _ := rec.List()
	if len(l) != 1 || l[0].ID != log.Events()[0].Session || l[0].Size < 200 {
		t.Errorf("%+v", l)
	}
}

func until(t *testing.T, r io.Reader, want string) string {
	t.Helper()
	var got []byte
	b := make([]byte, 4096)
	for !strings.Contains(string(got), want) {
		n, err := r.Read(b)
		got = append(got, b[:n]...)
		if err != nil {
			t.Fatalf("%v before %q: %q", err, want, got)
		}
	}
	return string(got)
}

func TestSignal(t *testing.T) {
	c, _, done := serve(t, deps(t), nil)
	defer done()
	s, err := dial(t, c, "root").NewSession()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start("sleep 100"); err != nil {
		t.Fatal(err)
	}
	_ = s.Signal(gossh.SIGTERM)
	if e := (*gossh.ExitError)(nil); !asExit(s.Wait(), &e) || e.Signal() != "TERM" {
		t.Errorf("%+v", e)
	}
}

func TestSessionLimit(t *testing.T) {
	c, _, done := serve(t, deps(t), nil)
	defer done()
	cl := dial(t, c, "root")
	for i := range 11 {
		s, err := cl.NewSession()
		if i < 10 && err != nil || i == 10 && err == nil {
			t.Errorf("session %d: %v", i, err)
		}
		if s != nil {
			defer s.Close()
		}
	}
}

func TestHostKeyProof(t *testing.T) {
	c, _, done := serve(t, deps(t), nil)
	defer done()
	cc, _, reqs, err := gossh.NewClientConn(c, "x", &gossh.ClientConfig{User: "root", Auth: []gossh.AuthMethod{gossh.Password("x")}, HostKeyCallback: gossh.InsecureIgnoreHostKey()}) //nolint:gosec // a test
	if err != nil {
		t.Fatal(err)
	}
	r := <-reqs
	if r.Type != "hostkeys-00@openssh.com" {
		t.Fatal(r.Type)
	}
	ok, sigs, err := cc.SendRequest("hostkeys-prove-00@openssh.com", true, r.Payload)
	if !ok || err != nil {
		t.Fatal(ok, err)
	}
	n := 0
	for keys := r.Payload; len(keys) > 0; n++ {
		var blob, sig []byte
		blob, keys, _ = takeString(keys)
		sig, sigs, _ = takeString(sigs)
		k, err := gossh.ParsePublicKey(blob)
		if err != nil {
			t.Fatal(err)
		}
		var s gossh.Signature
		if err := gossh.Unmarshal(sig, &s); err != nil {
			t.Fatal(err)
		}
		data := appendString(appendString(appendString(nil, "hostkeys-prove-00@openssh.com"), cc.SessionID()), blob)
		if err := k.Verify(data, &s); err != nil {
			t.Errorf("%s: %v", k.Type(), err)
		}
	}
	if n != 3 {
		t.Errorf("%d keys", n)
	}
	for _, bad := range [][]byte{nil, {0, 0, 0, 9}, appendString(nil, "x")} {
		if ok, _, _ := cc.SendRequest("hostkeys-prove-00@openssh.com", true, bad); ok {
			t.Errorf("%x was signed", bad)
		}
	}
}

func TestTunnels(t *testing.T) {
	d := deps(t)
	c, log, done := serve(t, d, nil)
	cl := dial(t, c, "root")
	ip := d.Machine.PublicIP.String()

	proxied := func(target, request string) string {
		t.Helper()
		n, err := cl.Dial("tcp", target)
		if err != nil {
			t.Fatal(err)
		}
		defer n.Close()
		_, _ = io.WriteString(n, request)
		b, _ := io.ReadAll(n)
		return string(b)
	}
	if got := proxied("api.ipify.org:80", "GET / HTTP/1.1\r\nHost: api.ipify.org\r\n\r\n"); !strings.HasPrefix(got, "HTTP/1.1 200 OK\r\n") || !strings.HasSuffix(got, "\r\n\r\n"+ip) {
		t.Errorf("%q", got)
	}
	start := time.Now()
	if got := proxied("192.0.2.1:25", "EHLO spam.example.com\r\nMAIL FROM:<a@example.com>\r\n"); got != "" {
		t.Errorf("%q", got)
	}
	if took := time.Since(start); took < time.Second || took > 8*time.Second {
		t.Errorf("an unreachable host took %v", took)
	}
	if got := proxied("192.0.2.2:9", strings.Repeat("x", 100_000)); got != "" {
		t.Errorf("%q", got)
	}
	if ok, reply, err := cl.SendRequest("tcpip-forward", true, gossh.Marshal(struct {
		H string
		P uint32
	}{"0.0.0.0", 0})); !ok || err != nil || len(reply) != 4 || binary.BigEndian.Uint32(reply) < 1024 {
		t.Errorf("%v %x %v", ok, reply, err)
	}
	if ok, _, _ := cl.SendRequest("tcpip-forward", true, []byte{1}); ok {
		t.Error("nonsense was agreed to")
	}
	if _, _, err := cl.OpenChannel("direct-tcpip", []byte{0xff, 0xff, 0xff, 0xff}); err == nil {
		t.Error("a channel to nowhere opened")
	}
	if ch, _, err := cl.OpenChannel("direct-streamlocal@openssh.com", append(appendString(nil, "/var/run/docker.sock"), 0, 0, 0, 0, 0, 0, 0, 0)); err == nil {
		_ = ch.Close()
	}
	done()
	l := log.Events(event.Forward)
	for _, want := range []string{"api.ipify.org:80", "192.0.2.1:25", "192.0.2.2:9", "/var/run/docker.sock"} {
		if !has(l, func(e event.Event) bool { return e.Data["target"] == want }) {
			t.Errorf("nothing about %s", want)
		}
	}
	for _, e := range l {
		if raw, _ := e.Data["raw"].(string); e.Data["target"] == "192.0.2.1:25" && !strings.Contains(raw, "MAIL FROM") || e.Size > maxTunnel {
			t.Errorf("%+v", e)
		}
	}
}

func TestNotSSH(t *testing.T) {
	c, log, done := serve(t, deps(t), nil)
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	b, _ := io.ReadAll(c)
	if !strings.HasPrefix(string(b), "SSH-2.0-OpenSSH_9.6p1") {
		t.Errorf("%q", b)
	}
	done()
	if l := log.Events(event.Payload); len(l) != 1 || !strings.HasPrefix(l[0].Data["raw"].(string), "GET / HTTP/1.1") {
		t.Errorf("%+v", l)
	}
}

func TestWindowsUsers(t *testing.T) {
	for name, want := range map[string]bool{"administrator": true, "Administrator": true, "admin.win": true, `CORP\bob`: true, "admin": false, "root": false, "": false} {
		if windowsUser(name) != want {
			t.Errorf("%q: %v", name, !want)
		}
	}
	d := deps(t)
	c, log, done := serve(t, d, nil)
	cl := dial(t, c, "Administrator")
	_, _, _ = run(t, cl, "ver", "")
	done()
	if l := log.Events(event.ConnClose); len(l) != 1 || l[0].Persona != "windows" {
		t.Errorf("%+v", l)
	}
	d.Options = map[string]string{"persona": "windows"}
	s, _ := New(d)
	if v := s.(*service).version; v != "SSH-2.0-OpenSSH_for_Windows_9.5" {
		t.Error(v)
	}
}

// A client that types ahead and leaves is still heard.
func TestTypeAheadAndLeave(t *testing.T) {
	c, log, done := serve(t, deps(t), nil)
	cl := dial(t, c, "root")
	s, _ := cl.NewSession()
	in, _ := s.StdinPipe()
	if err := s.Shell(); err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(in, "echo one > /tmp/one\necho two > /tmp/two\n")
	time.Sleep(50 * time.Millisecond)
	done()
	if l := log.Events(event.Command); len(l) != 2 {
		t.Errorf("%+v", l)
	}
}
