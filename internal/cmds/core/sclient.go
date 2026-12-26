package core

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// sclient is openssl s_client: it shows what a TLS server has to say for itself and then passes on what is typed.
func sclient(ctx context.Context, p *shell.Proc, args []string) int {
	host, name, how, old, quiet, all := "", "", "", false, false, false
	for i := 0; i < len(args); i++ {
		value := func() (s string) {
			if i++; i < len(args) {
				s = args[i]
			}
			return s
		}
		switch a := strings.TrimPrefix(args[i], "-"); a { // with one dash or two
		case "connect", "-connect":
			host = value()
		case "servername", "-servername":
			name = value()
		case "starttls", "-starttls":
			how = value()
		case "tls1_2":
			old = true
		case "quiet":
			quiet = true
		case "showcerts":
			all = true
		case "CAfile", "CApath", "cert", "key", "alpn", "proxy", "verify", "cipher", "ciphersuites", "host", "port", "sess_out", "sess_in", "groups", "curves", "sigalgs", "verify_hostname":
			value()
		default:
			if a == args[i] && host == "" {
				host = a
			}
		}
	}
	if host == "" {
		host = "localhost:4433" // where s_server is
	}
	note(p, event.Event{Kind: event.Forward, User: p.User.Name, Data: map[string]any{"target": host, "via": "openssl"}})
	h, port, err := net.SplitHostPort(host)
	if err != nil {
		h, port = strings.Trim(host, "[]"), "4433"
	}
	p.Terminal(true, true)()
	to, err := p.Connect(ctx, h, port, 0)
	if ctx.Err() != nil {
		return 130
	}
	if errors.Is(err, shell.ErrNoHost) {
		warn(p, "%s\nconnect:errno=11", osslError("10080002:BIO routines:BIO_lookup_ex:system lib:../crypto/bio/bio_addr.c:738:Temporary failure in name resolution"))
		return 1
	}
	if err != nil {
		no := syscall.Errno(0)
		code := 111
		if errors.As(err, &no) && no == syscall.EHOSTUNREACH {
			code = 113
		} else if no == syscall.ETIMEDOUT {
			code = 110
		}
		times := map[bool]int{true: 2, false: 1}[h == "localhost"] // ::1 and 127.0.0.1
		for range times {
			warn(p, "%s\n%s", osslError(fmt.Sprintf("800000%02X:system library:BIO_connect:%s:../crypto/bio/bio_sock2.c:114:calling connect()", code, vfs.Errno(err))),
				osslError("10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:116:"))
		}
		warn(p, "connect:errno=%d", code)
		return 1
	}
	defer func() { _ = to.Close() }()
	defer context.AfterFunc(ctx, func() { _ = to.Close() })()
	raw, ok := to.(net.Conn)
	if !ok {
		return 1
	}
	_, _ = io.WriteString(p.Stdout, map[bool]string{false: "CONNECTED(00000003)\n"}[quiet])
	_ = raw.SetDeadline(time.Now().Add(20 * time.Second))
	n := &counted{Conn: raw}
	said := ""
	if how != "" {
		if said, ok = asksTLS(n, how); !ok {
			warn(p, "Didn't find STARTTLS in server response, trying anyway...")
		}
	}
	conf := &tls.Config{InsecureSkipVerify: true, ServerName: name, MinVersion: tls.VersionTLS12} //nolint:gosec // what is wrong with it is told below
	if old {
		conf.MaxVersion = tls.VersionTLS12
	}
	c := tls.Client(n, conf)
	if err := c.HandshakeContext(ctx); err != nil {
		warn(p, "%s", osslError("0A00010B:SSL routines:ssl3_get_record:wrong version number:../ssl/record/ssl3_record.c:354:"))
		if !quiet {
			_, _ = fmt.Fprintf(p.Stdout, "---\nno peer certificate available\n---\nNo client certificate CA names sent\n---\nSSL handshake has read %d bytes and written %d bytes\nVerification: OK\n---\nNew, (NONE), Cipher is (NONE)\nSecure Renegotiation IS NOT supported\nCompression: NONE\nExpansion: NONE\nNo ALPN negotiated\nEarly data was not sent\nVerify return code: 0 (ok)\n---\n", n.in, n.out)
		}
		return 1
	}
	_ = raw.SetDeadline(time.Time{})
	s := c.ConnectionState()
	code, why := certified(s.PeerCertificates, p.Now())
	if name == "" && s.Version == tls.VersionTLS13 {
		warn(p, "Can't use SSL_get_servername")
	}
	if l := s.PeerCertificates; len(l) > 0 {
		top := len(l) - 1
		at := fmt.Sprintf("depth=%d %s\n", top, nameText(l[top].RawSubject, false))
		if code != 0 {
			warn(p, "%sverify error:num=%d:%s\nverify return:1", at, code, why)
		} else {
			warn(p, "depth=%d %s\nverify return:1", top+1, nameText(l[top].RawIssuer, false))
		}
		for i := top; i >= 0; i-- {
			warn(p, "depth=%d %s\nverify return:1", i, nameText(l[i].RawSubject, false))
		}
	}
	if !quiet {
		_, _ = io.WriteString(p.Stdout, presented(s, n, all, code, why, p.Now())+said)
	}
	p.Thread(ctx, func() {
		_, _ = io.Copy(c, p.Stdin)
		if !quiet && ctx.Err() == nil {
			warn(p, "DONE")
		}
		if quiet { // it goes on reading
			p.Sleep(ctx, 500*time.Millisecond)
		}
		_ = c.Close()
	})
	_, _ = io.Copy(p.Stdout, c)
	return 0
}

// counted counts what a handshake takes.
type counted struct {
	net.Conn
	in, out int
}

func (c *counted) Read(b []byte) (int, error)  { n, err := c.Conn.Read(b); c.in += n; return n, err }
func (c *counted) Write(b []byte) (int, error) { n, err := c.Conn.Write(b); c.out += n; return n, err }

// certified is what OpenSSL finds wrong with a chain on a machine that knows none of our authorities.
func certified(l []*x509.Certificate, now time.Time) (int, string) {
	switch {
	case len(l) == 0:
		return 0, "ok"
	case bytes.Equal(l[0].RawIssuer, l[0].RawSubject):
		return 18, "self-signed certificate"
	case now.After(l[0].NotAfter):
		return 10, "certificate has expired"
	case bytes.Equal(l[len(l)-1].RawIssuer, l[len(l)-1].RawSubject):
		return 19, "self-signed certificate in certificate chain"
	case slices.ContainsFunc(roots, func(r string) bool { return strings.HasPrefix(l[len(l)-1].Issuer.CommonName, r) }) && len(l) > 1: // which every machine trusts
		return 0, "ok"
	}
	return 20, "unable to get local issuer certificate"
}

// roots are how the names of the authorities begin that the sites of the outside are under.
var roots = []string{"GTS Root ", "Amazon Root CA ", "ISRG Root ", "Root Y", "GlobalSign Root ", "Sectigo Public Server Authentication Root ", "DigiCert Global Root "}

// presented is the report on standard output.
func presented(s tls.ConnectionState, n *counted, all bool, code int, why string, now time.Time) string {
	var b strings.Builder
	key := func(c *x509.Certificate) (kind string, bits int) {
		switch k := c.PublicKey.(type) {
		case *rsa.PublicKey:
			return "rsaEncryption", k.N.BitLen()
		case *ecdsa.PublicKey:
			return "id-ecPublicKey", k.Params().BitSize
		}
		return "ED25519", 256
	}
	text := func(c *x509.Certificate) { _ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}) }
	const date = "Jan _2 15:04:05 2006 GMT"
	b.WriteString("---\n")
	if len(s.PeerCertificates) > 0 {
		b.WriteString("Certificate chain\n")
		for i, c := range s.PeerCertificates {
			kind, bits := key(c)
			sign := map[x509.SignatureAlgorithm]string{x509.ECDSAWithSHA256: "ecdsa-with-SHA256", x509.ECDSAWithSHA384: "ecdsa-with-SHA384", x509.SHA384WithRSA: "RSA-SHA384", x509.PureEd25519: "ED25519"}[c.SignatureAlgorithm]
			if sign == "" {
				sign = "RSA-SHA256"
			}
			fmt.Fprintf(&b, " %d s:%s\n   i:%s\n   a:PKEY: %s, %d (bit); sigalg: %s\n   v:NotBefore: %s; NotAfter: %s\n", i, nameText(c.RawSubject, false), nameText(c.RawIssuer, false), kind, bits, sign, c.NotBefore.UTC().Format(date), c.NotAfter.UTC().Format(date))
			if all {
				text(c)
			}
		}
		first := s.PeerCertificates[0]
		b.WriteString("---\nServer certificate\n")
		if !all {
			text(first)
		}
		fmt.Fprintf(&b, "subject=%s\nissuer=%s\n---\nNo client certificate CA names sent\n", nameText(first.RawSubject, false), nameText(first.RawIssuer, false))
		if kind, _ := key(first); kind != "ED25519" {
			b.WriteString("Peer signing digest: SHA256\n")
			fmt.Fprintf(&b, "Peer signature type: %s\n", map[bool]string{true: "RSA-PSS", false: "ECDSA"}[kind == "rsaEncryption"])
		} else {
			b.WriteString("Peer signature type: Ed25519\n")
		}
		b.WriteString("Server Temp Key: X25519, 253 bits\n")
	}
	verified := fmt.Sprintf("Verification error: %s", why)
	if code == 0 {
		verified = "Verification: OK"
	}
	version, bits, again := "TLSv1.3", 0, "NOT "
	cipher := tls.CipherSuiteName(s.CipherSuite)
	if s.Version == tls.VersionTLS12 {
		version, again = "TLSv1.2", ""
		cipher = strings.NewReplacer("TLS_", "", "_WITH_AES_", "-AES", "_WITH_", "-", "_CBC_", "-", "_SHA256", "-SHA256", "_", "-").Replace(cipher)
		if strings.Contains(cipher, "CHACHA20") {
			cipher = strings.TrimSuffix(cipher, "-SHA256")
		}
	}
	if len(s.PeerCertificates) > 0 {
		_, bits = key(s.PeerCertificates[0])
	}
	fmt.Fprintf(&b, "---\nSSL handshake has read %d bytes and written %d bytes\n%s\n---\nNew, %s, Cipher is %s\nServer public key is %d bit\nSecure Renegotiation IS %ssupported\nCompression: NONE\nExpansion: NONE\nNo ALPN negotiated\n", n.in, n.out, verified, version, cipher, bits, again)
	if s.Version == tls.VersionTLS13 {
		fmt.Fprintf(&b, "Early data was not sent\nVerify return code: %d (%s)\n---\n", code, why)
		return b.String()
	}
	var x [80]byte // Go does not say what they are
	_, _ = noise().Read(x[:])
	fmt.Fprintf(&b, "SSL-Session:\n    Protocol  : TLSv1.2\n    Cipher    : %s\n    Session-ID: %X\n    Session-ID-ctx: \n    Master-Key: %X\n    PSK identity: None\n    PSK identity hint: None\n    SRP username: None\n    Start Time: %d\n    Timeout   : 7200 (sec)\n    Verify return code: %d (%s)\n    Extended master secret: yes\n---\n",
		cipher, x[:32], x[32:], now.Unix(), code, why)
	return b.String()
}
