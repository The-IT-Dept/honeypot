package ftp

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/net/wire/wiretest"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// loopback is a Passive for tests, which counts what is still open.
type loopback struct {
	open int
	last string
}

func (p *loopback) Open(netip.Addr) (uint16, func(context.Context) (net.Conn, error), error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, nil, err
	}
	p.open++
	p.last = l.Addr().String()
	return netip.MustParseAddrPort(p.last).Port(), func(ctx context.Context) (net.Conn, error) {
		defer func() { p.open-- }()
		defer func() { _ = l.Close() }()
		stop := context.AfterFunc(ctx, func() { _ = l.Close() })
		defer stop()
		return l.Accept()
	}, nil
}

func login(c *wiretest.Client, user string) {
	c.T.Helper()
	c.Ask("USER "+user+"\r\nPASS s3cret\r\n", "220 (vsFTPd 3.0.5)\r\n331 Please specify the password.\r\n230 Login successful.\r\n")
}

func TestPassive(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	p := &loopback{}
	d.Passive = p
	s := wiretest.With(t, New, d)
	c := wiretest.Dial(t, s, "ftp")
	login(c, "root")
	c.Ask("PASV\r\n", "227 Entering Passive Mode (203,0,113,10,")
	c.Until("\r\n")
	up, err := net.Dial("tcp", p.last)
	if err != nil {
		t.Fatal(err)
	}
	c.Ask("STOR /tmp/bot\r\n", "150 Ok to send data.\r\n")
	_, _ = io.WriteString(up, "\x7fELF pretend")
	_ = up.Close()
	c.Ask("", "226 Transfer complete.\r\n")
	c.Ask("NOOP\r\n", "200 NOOP ok.\r\n") // the line is written after the answer
	if b, _ := d.Homes.For("127.0.0.1").As(0, 0).ReadFile("/var/log/vsftpd.log"); !strings.Contains(string(b), `] [root] OK UPLOAD: Client "::ffff:127.0.0.1", "/tmp/bot", 12 bytes, `) {
		t.Errorf("the log has %q", b)
	}
	for _, q := range [][2]string{{"RETR /tmp/bot", "\x7fELF pretend"}, {"LIST -la /tmp", "-rw-r--r--    1 0        0              12 "}, {"NLST /tmp", "bot\r\n"}} {
		c.Ask("EPSV\r\n", "229 Entering Extended Passive Mode (|||")
		c.Until("\r\n")
		down, err := net.Dial("tcp", p.last)
		if err != nil {
			t.Fatal(err)
		}
		c.Send(q[0] + "\r\n")
		b, _ := io.ReadAll(down)
		if !strings.Contains(string(b), q[1]) {
			t.Errorf("%s: %q", q[0], b)
		}
		c.Until("226 ")
		c.Until("\r\n")
	}
	c.Send("PASV\r\nPASV\r\n") // offers nobody takes up
	c.Until("227 ")
	c.Until("227 ")
	ev := c.End()
	if p.open != 0 {
		t.Errorf("%d listeners left open", p.open)
	}
	wiretest.Login(t, ev, "root", "s3cret")
	if e := wiretest.Find(t, ev, event.FileUpload, nil); e.File != "/tmp/bot" || e.Size != 12 || e.Data["via"] != "ftp" {
		t.Errorf("%+v", e)
	}
}

// A request to connect to a third party is recorded and never carried out.
func TestBounce(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	port := l.Addr().(*net.TCPAddr).Port
	c := wiretest.Dial(t, wiretest.Make(t, New), "ftp")
	login(c, "anonymous")
	c.Ask("PASV\r\n", "425 Can't open data connection.\r\n")
	c.Ask("LIST\r\n", "425 Use PORT or PASV first.\r\n")
	c.Ask(fmt.Sprintf("PORT 127,0,0,1,%d,%d\r\nLIST\r\n", port>>8, port&255), "200 PORT command successful. Consider using PASV.\r\n425 Failed to establish connection.\r\n")
	c.Ask(fmt.Sprintf("EPRT |1|127.0.0.1|%d|\r\nRETR /etc/passwd\r\n", port), "200 EPRT command successful. Consider using EPSV.\r\n550 Failed to open file.\r\n")
	c.Ask("PORT 8,8,8,8,0,80\r\nEPRT |1|198.51.100.7|4444|\r\nPORT 127,0,0,1,0,25\r\nLIST\r\n", "500 Illegal PORT command.\r\n500 Illegal EPRT command.\r\n500 Illegal PORT command.\r\n425 Use PORT or PASV first.\r\n")
	_ = l.(*net.TCPListener).SetDeadline(time.Now().Add(100 * time.Millisecond))
	if nc, err := l.Accept(); err == nil {
		_ = nc.Close()
		t.Fatal("it connected")
	} else if ne := net.Error(nil); !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatal(err)
	}
	wiretest.Find(t, c.End(), event.Forward, func(e event.Event) bool {
		return e.Data["target"] == "198.51.100.7:4444" && e.Data["elsewhere"] == true
	})
}

// TestAnonymous stays below /srv/ftp, and what it leaves is on the disk that the other services show.
func TestAnonymous(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	p := &loopback{}
	d.Passive = p
	s := wiretest.With(t, New, d)
	c := wiretest.Dial(t, s, "ftp")
	login(c, "ftp")
	c.Ask("PWD\r\nCWD ../../etc\r\nSIZE /etc/passwd\r\nSTOR x\r\n", "257 \"/\" is the current directory\r\n550 Failed to change directory.\r\n550 Could not get file size.\r\n553 Could not create file.\r\n")
	c.Ask("CWD incoming\r\nPWD\r\nEPSV\r\n", "250 Directory successfully changed.\r\n257 \"/incoming\" is the current directory\r\n229 ")
	c.Until("\r\n")
	up, err := net.Dial("tcp", p.last)
	if err != nil {
		t.Fatal(err)
	}
	c.Ask("STOR bot\r\n", "150 Ok to send data.\r\n")
	_, _ = io.WriteString(up, "\x7fELF")
	_ = up.Close()
	c.Ask("", "226 Transfer complete.\r\n")
	c.Ask("SIZE /incoming/bot\r\nMKD /incoming/d\r\n", "213 4\r\n257 \"/incoming/d\" created\r\n")
	c.End()
	if b, err := d.Homes.For("127.0.0.1").As(0, 0).ReadFile("/srv/ftp/incoming/bot"); string(b) != "\x7fELF" {
		t.Errorf("%q, %v", b, err)
	}
	c = wiretest.Dial(t, s, "ftp")
	login(c, "web")
	c.End()
	c = wiretest.Dial(t, s, "ftp")
	c.Ask("USER web\r\nPASS other\r\nPASS\r\n", "220 (vsFTPd 3.0.5)\r\n331 Please specify the password.\r\n530 Login incorrect.\r\n503 Login with USER first.\r\n")
	c.End()
}

func TestCommands(t *testing.T) {
	c := wiretest.Dial(t, wiretest.Make(t, New), "ftp")
	c.Ask("SYST\r\n", "220 (vsFTPd 3.0.5)\r\n530 Please login with USER and PASS.\r\n")
	c.Ask("USER web\r\nPASS \r\n", "331 Please specify the password.\r\n230 Login successful.\r\n")
	c.Ask("PWD\r\n", "257 \"/home/web\" is the current directory\r\n")
	c.Ask("MKD a\r\nCWD a\r\nCDUP\r\nRNFR a\r\nRNTO b\r\nRMD b\r\nRMD b\r\n", "257 \"/home/web/a\" created\r\n250 Directory successfully changed.\r\n250 Directory successfully changed.\r\n350 Ready for RNTO.\r\n250 Rename successful.\r\n250 Remove directory operation successful.\r\n550 Remove directory operation failed.\r\n")
	c.Ask("CWD /root\r\nSTOR /etc/cron.d/x\r\nDELE /etc/passwd\r\nWAT\r\n", "550 Failed to change directory.\r\n553 Could not create file.\r\n550 Delete operation failed.\r\n500 Unknown command.\r\n")
	c.Ask("QUIT\r\n", "221 Goodbye.\r\n")
	c.End()
}

func TestJunk(t *testing.T) {
	in := "USER a\r\nPASS b\r\n"
	wiretest.Junk(t, wiretest.Make(t, New), in+"PORT 1,2,3\r\nPORT a,b,c,d,e,f\r\nEPRT\r\nEPRT |\r\nEPRT |||||\r\n", in+"REST 99999999999999999999\r\nREST -1\r\n", in+"CWD "+strings.Repeat("../", 1000)+"\r\n", in+"SITE CHMOD 99999 x\r\nSITE\r\n", in+strings.Repeat("LIST ", 700)+"\r\n", in+"MKD "+strings.Repeat("a/", 2000)+"\r\n")
}

func FuzzServe(f *testing.F) {
	f.Add([]byte("USER a\r\nPASS b\r\nPWD\r\nLIST -la\r\nMKD x\r\nRNFR x\r\nRNTO y\r\nSTAT /etc\r\nPORT 1,2,3,4,5,6\r\nSTOR z\r\n"))
	f.Add([]byte("USER a\r\nPASS b\r\nEPRT |2|::1|99|\r\nREST 5\r\nAPPE z\r\nSITE CHMOD 777 z\r\nSIZE z\r\nMDTM z\r\n"))
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	s, _ := New(d)
	f.Fuzz(func(t *testing.T, b []byte) { wiretest.Script(t, s, b) })
}

var _ svc.Passive = (*loopback)(nil)

// Without a public address the server gives the pretend machine's, never that of the connection, which is the host's.
func TestPassiveNeverGivesTheHost(t *testing.T) {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	m := *d.Machine
	m.PublicIP = netip.Addr{}
	d.Machine, d.Passive = &m, &loopback{}
	c := wiretest.Dial(t, wiretest.With(t, New, d), "ftp")
	login(c, "root")
	c.Ask("PASV\r\n", "227 Entering Passive Mode ("+strings.ReplaceAll(m.PrivateIP.String(), ".", ",")+",")
}
