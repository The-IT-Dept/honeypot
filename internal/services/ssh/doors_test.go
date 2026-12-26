package ssh

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/source"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/world"
)

// calling is a connection that comes from an address of the test's choice.
type calling struct {
	net.Conn
	from net.Addr
}

func (c calling) RemoteAddr() net.Addr { return c.from }

// town is a server that connections from anywhere reach.
type town struct {
	t    *testing.T
	d    svc.Deps
	port int
	in   chan net.Conn
}

func (l *town) Accept() (net.Conn, error) {
	if c, ok := <-l.in; ok {
		return c, nil
	}
	return nil, net.ErrClosed
}
func (l *town) Close() error   { return nil }
func (l *town) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(203, 0, 113, 10), Port: 22} }

func newTown(t *testing.T) *town {
	d := deps(t)
	d.Options = nil
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	l := &town{t: t, d: d, port: 40000, in: make(chan net.Conn)}
	r := &svc.Runner{Bus: d.Bus, Limits: svc.DefaultLimits, Budget: d.Budget}
	done := make(chan struct{})
	go func() { defer close(done); _ = r.Serve(context.Background(), "ssh", l, s.(svc.Service)) }()
	t.Cleanup(func() { close(l.in); <-done })
	return l
}

// login is one from an address.
func (l *town) login(from, user string, auth ...gossh.AuthMethod) (*gossh.Client, error) {
	l.t.Helper()
	outer, err := net.Listen("tcp", "127.0.0.1:0") //nolint:noctx // a test
	if err != nil {
		l.t.Fatal(err)
	}
	defer outer.Close()
	c, err := net.Dial("tcp", outer.Addr().String()) //nolint:noctx // a test
	if err != nil {
		l.t.Fatal(err)
	}
	there, err := outer.Accept()
	if err != nil {
		l.t.Fatal(err)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	l.port++
	l.in <- calling{there, net.TCPAddrFromAddrPort(netip.AddrPortFrom(netip.MustParseAddr(from), uint16(l.port)))} //nolint:gosec // a small number
	cl, err := clientLogin(c, user, auth...)
	if err != nil {
		_ = c.Close()
	}
	return cl, err
}

func (l *town) do(from, line string, auth ...gossh.AuthMethod) string {
	l.t.Helper()
	cl, err := l.login(from, "root", auth...)
	if err != nil {
		l.t.Fatalf("%s: %v", from, err)
	}
	defer cl.Close()
	out, _, _ := run(l.t, cl, line, "")
	return out
}

func newKey(t *testing.T) (auth gossh.AuthMethod, line string) {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	s, err := gossh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return gossh.PublicKeys(s), strings.TrimSpace(string(gossh.MarshalAuthorizedKey(s.PublicKey())))
}

// Somebody has a shell by some service, plants a key and comes by SSH from their other address, where they were before
// with another key: they find the machine as they left it, and both addresses in its logs.
func TestAPlantedKeyOpensFromAnywhere(t *testing.T) {
	const a, b, c = "198.18.3.7", "198.18.4.9", "198.18.5.11"
	l := newTown(t)
	first, _ := newKey(t)
	mine, line := newKey(t)
	l.do(b, "echo from-b > /root/of-b", first)
	if _, err := l.login(b, "root", mine); err == nil {
		t.Fatal("a second key that nobody has planted opens")
	}

	web := shell.New(shell.Options{Deps: l.d, Sess: svc.NewSession(l.d.Bus, "ray", netip.MustParseAddrPort(a+":5000"), 8265), User: "root", Stdout: nopWriter{}, Stderr: nopWriter{}})
	web.Run(context.Background(), "echo '"+line+" me@there' >> /root/.ssh/authorized_keys; echo from-a > /root/of-a")

	if s := l.do(b, "cat /root/of-a /root/of-b; tail -n 60 /var/log/auth.log; last | head -3", mine); !strings.HasPrefix(s, "from-a\nfrom-b\n") || strings.Count(s, "Accepted publickey for root from "+b) != 2 ||
		!strings.Contains(s, "Connection closed by authenticating user root "+b) {
		t.Errorf("the machine that the key opens: %s", s)
	}
	if s := l.do(c, "cat /root/of-a; journalctl -u ssh --no-pager | grep -c 'Accepted publickey for root from 198.18.[45].'", mine); s != "from-a\n3\n" {
		t.Errorf("a third address: %q", s)
	}
	if source.Home(netip.MustParseAddr(b)) != source.Of(netip.MustParseAddr(a)) {
		t.Error("they are not joined")
	}

	y := func() *typist {
		cl, err := l.login(b, "root", mine)
		if err != nil {
			t.Fatal(err)
		}
		return sit(t, cl, "root@"+l.d.Machine.Hostname+":~# ")
	}()
	if s := l.do(c, "w -h; who; last -n 3; lastlog | grep root; grep -c "+b+" /var/log/wtmp; grep -c "+b+" /run/utmp", mine); strings.Count(s, b) != 4 || !strings.HasSuffix(s, "\n1\n1\n") {
		t.Errorf("who is there: %s", s)
	}
	if s := l.do(c, "ss -tn | grep -c '198.18.[45]'; lastlog -u root | grep -c "+b, mine); s != "2\n1\n" {
		t.Errorf("the connections of both: %q", s)
	}
	y.run("true")
}

// The logs, ps and the shell itself give one login one process, whatever ran before it, and the greeting says of the
// login before what last says.
func TestALoginHasOneProcess(t *testing.T) {
	const a = "198.18.9.7"
	l := newTown(t)
	pass := gossh.Password("123456")
	l.do(a, "for i in 1 2 3 4 5 6 7 8 9; do /bin/true; done", pass)
	for range 3 {
		s := l.do(a, "echo $PPID; tail -n 9 /var/log/auth.log | grep -o 'sshd.*Accepted'; journalctl -u ssh --no-pager | grep -o 'sshd.*Accepted' | tail -n 1; ps -o args= -p $PPID", pass)
		pid, _, _ := strings.Cut(s, "\n")
		if n := "sshd[" + pid + "]: Accepted\n"; !strings.HasSuffix(s, n+n+"sshd: root@notty\n") {
			t.Errorf("one login: %q", s)
		}
	}
	greeting := func() string {
		cl, err := l.login(a, "root", pass)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		return sit(t, cl, "root@"+l.d.Machine.Hostname+":~# ").banner
	}
	greeting()
	shell.Restart(l.d, netip.MustParseAddr(a), time.Time{}, l.d.Machine.Boot) // which makes the shell forget it, and not the logs
	if s := greeting(); !strings.Contains(s, " from "+a+"\r") {
		t.Errorf("the login before: %q", s)
	}
}

type nopWriter struct{}

func (nopWriter) Write(b []byte) (int, error) { return len(b), nil }

// A password or an account that somebody made works from everywhere too, also when it was given as a hash.
func TestAnAccountOpensFromAnywhere(t *testing.T) {
	l := newTown(t)
	for i, x := range [][3]string{
		{"echo root:Kestrel-over-9-fields | chpasswd", "root", "Kestrel-over-9-fields"},
		{"useradd -m -s /bin/bash svcmon7; echo svcmon7:hello7 | chpasswd", "svcmon7", "hello7"},
		{"useradd -o -u 0 -g 0 -M -d /root -p $(openssl passwd -6 Osprey-in-4-parts) hlpr3", "hlpr3", "Osprey-in-4-parts"},
		{"echo 'hlpr4:'$(openssl passwd -1 Merlin-in-5-parts)':0:0::/root:/bin/bash' >> /etc/passwd", "hlpr4", "Merlin-in-5-parts"},
	} {
		a, b := fmt.Sprintf("198.18.6.%d", i), fmt.Sprintf("198.18.7.%d", i)
		l.do(a, x[0]+"; echo of-a > /tmp/x; chmod 644 /tmp/x", gossh.Password("123456"))
		cl, err := l.login(b, x[1], gossh.Password(x[2]))
		if err != nil {
			t.Errorf("%s: %v", x[1], err)
			continue
		}
		if s, _, _ := run(t, cl, "cat /tmp/x; id -u", ""); !strings.HasPrefix(s, "of-a\n") || i != 1 && s != "of-a\n0\n" {
			t.Errorf("%s: %q", x[1], s)
		}
		_ = cl.Close()
	}
}

// The key that lies about on the machine opens it, and brings whoever comes with it to where it was taken.
func TestAKeyOfOursOpens(t *testing.T) {
	l := newTown(t)
	staff := world.Staff(l.d.Machine)[0]
	s := l.do("198.18.8.7", "cat /home/"+staff+"/.ssh/id_ed25519", gossh.Password("123456"))
	k, err := gossh.ParsePrivateKey([]byte(s))
	if err != nil {
		t.Fatal(err, s)
	}
	other, _ := newKey(t)
	l.do("198.18.8.9", "true", other)
	for _, u := range []string{"root", staff} {
		cl, err := l.login("198.18.8.9", u, gossh.PublicKeys(k))
		if err != nil {
			t.Errorf("%s: %v", u, err)
			continue
		}
		_ = cl.Close()
	}
}
