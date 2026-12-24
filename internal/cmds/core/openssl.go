package core

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // the format openssl passwd -1 has
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(openssl, "openssl") }

const opensslVersion = "OpenSSL 3.0.13 30 Jan 2024"

func openssl(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 {
		if p.IsTTY(0) {
			_, _ = io.WriteString(p.Stdout, "OpenSSL> ")
			_, _ = p.ReadLine()
			_, _ = io.WriteString(p.Stdout, "\n")
		}
		return 0
	}
	cmd, args := p.Args[0], p.Args[1:]
	switch cmd {
	case "version", "-v", "--version":
		s := opensslVersion + " (Library: " + opensslVersion + ")\n"
		if len(args) > 0 && args[0] == "-a" {
			s += "built on: Tue Aug 19 12:21:33 2025 UTC\nplatform: debian-amd64\noptions:  bn(64,64)\ncompiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack -Wall\nOPENSSLDIR: \"/usr/lib/ssl\"\nENGINESDIR: \"/usr/lib/x86_64-linux-gnu/engines-3\"\nMODULESDIR: \"/usr/lib/x86_64-linux-gnu/ossl-modules\"\nSeeding source: os-specific\nCPUINFO: OPENSSL_ia32cap=0x7ffef3ffffebffff:0x18c05fdef3bfa7eb\n"
		}
		_, _ = io.WriteString(p.Stdout, s)
		return 0
	case "help", "-help", "--help":
		warn(p, "help:\n\nStandard commands\nasn1parse         ca                ciphers           cmp               \ncms               crl               dgst              enc               \npasswd            rand              req               rsa               \ns_client          s_server          version           x509              \n")
		return 0
	case "rand":
		return opensslRand(p, args)
	case "passwd":
		return opensslPasswd(ctx, p, args)
	case "enc", "base64", "aes-256-cbc", "aes-128-cbc", "aes-256-ctr", "des3", "rc4":
		return opensslEnc(ctx, p, cmd, args)
	case "dgst", "md5", "sha1", "sha256", "sha512", "sha384", "sha224":
		return opensslDigest(ctx, p, cmd, args)
	case "s_client":
		host := ""
		for i, a := range args {
			if a == "-connect" && i+1 < len(args) {
				host = args[i+1]
			} else if !strings.HasPrefix(a, "-") && i == len(args)-1 && host == "" {
				host = a
			}
		}
		note(p, event.Event{Kind: event.Forward, User: p.User.Name, Data: map[string]any{"target": host, "via": "openssl"}})
		p.Sleep(ctx, 20*time.Second)
		warn(p, "40F7C2A1E87F0000:error:8000006E:system library:BIO_connect:Connection timed out:../crypto/bio/bio_sock2.c:114:calling connect()\n40F7C2A1E87F0000:error:10000067:BIO routines:BIO_connect:connect error:../crypto/bio/bio_sock2.c:116:\nconnect:errno=110")
		return 1
	case "genrsa", "genpkey", "req", "x509", "rsa", "pkey", "ecparam", "ec", "pkcs12", "pkcs8", "dhparam", "verify", "ca", "crl", "ciphers", "speed", "s_server", "asn1parse", "pkeyutl", "smime", "cms":
		// Making keys and certificates is not worth the work it would cost us.
		note(p, event.Event{Kind: event.Command, User: p.User.Name, Command: "openssl " + strings.Join(p.Args, " "), Data: map[string]any{"unsupported": true}})
		warn(p, "40F7C2A1E87F0000:error:07880109:common libcrypto routines:do_ossl_provider_load:interrupted or cancelled")
		return 1
	}
	warn(p, "Invalid command '%s'; type \"help\" for a list.", cmd)
	return 1
}

func opensslRand(p *shell.Proc, args []string) int {
	n, enc, file := int64(-1), "", ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-hex", "--hex":
			enc = "hex"
		case "-base64", "--base64":
			enc = "base64"
		case "-out", "-writerand", "-rand":
			if i++; i < len(args) && a == "-out" {
				file = args[i]
			}
		default:
			v, err := strconv.ParseInt(a, 10, 64)
			if err != nil || v < 0 {
				warn(p, "Can't parse \"%s\" as a number\nrand: Use -help for summary.", a)
				return 1
			}
			n = v
		}
	}
	if n < 0 {
		warn(p, "Extra (unknown) options: \"\"\nrand: Use -help for summary.")
		return 1
	}
	var b bytes.Buffer
	o := stdout(p)
	if file != "" {
		o = &out{b: newBounded(&b), ok: true}
	}
	r := noise()
	buf := make([]byte, 48)
	for ; n > 0 && o.ok; n -= int64(len(buf)) {
		buf = buf[:min(int64(len(buf)), n)]
		_, _ = r.Read(buf[:cap(buf)])
		switch enc {
		case "hex":
			o.s(hex.EncodeToString(buf))
		case "base64":
			o.s(base64.StdEncoding.EncodeToString(buf), "\n")
		default:
			o.w(buf)
		}
	}
	if enc == "hex" {
		o.s("\n")
	}
	if o.flush(); file != "" {
		if err := save(p, file, b.Bytes(), 0o600, false); err != nil {
			warn(p, "Can't open \"%s\" for writing, %s", file, errno(err))
			return 1
		}
	}
	return 0
}

func opensslPasswd(ctx context.Context, p *shell.Proc, args []string) int {
	alg, salt, stdin := "1", "", false
	var words []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-1", "-5", "-6", "-apr1", "-aixmd5", "-crypt":
			alg = a[1:]
		case "-salt", "-in":
			if i++; i < len(args) {
				if a == "-salt" {
					salt = args[i]
					continue
				}
				b, err := slurpFile(ctx, p, args[i])
				if err != nil {
					warn(p, "Can't open \"%s\" for reading, %s", args[i], errno(err))
					return 1
				}
				words = append(words, strings.Fields(string(b[:min(len(b), 64<<10)]))...)
			}
		case "-stdin":
			stdin = true
		case "-table", "-noverify", "-quiet", "-reverse":
		default:
			if strings.HasPrefix(a, "-") {
				warn(p, "passwd: Unknown option: %s\npasswd: Use -help for summary.", strings.TrimPrefix(a, "-"))
				return 1
			}
			words = append(words, a)
		}
	}
	if stdin || len(words) == 0 {
		if !stdin {
			w, err := ask(p, "Password: ")
			if err == nil {
				_, err = ask(p, "Verifying - Password: ")
			}
			if err != nil {
				return 1
			}
			words = []string{w}
		} else {
			l := newLines(ctx, p.Stdin, nil)
			for b, _, ok := l.next(); ok && len(words) < 1000; b, _, ok = l.next() {
				words = append(words, string(b))
			}
		}
	}
	for _, w := range words[:min(len(words), 1000)] {
		w = w[:min(len(w), 256)]
		s := salt
		n := map[string]int{"5": 16, "6": 16}[alg] | 8
		if n = min(n, 16); s == "" {
			if s = saltOf(16); alg != "5" && alg != "6" {
				s = s[:8]
			}
		} else if s = s[:min(len(s), 16)]; alg != "5" && alg != "6" {
			s = s[:min(len(s), n)]
		}
		h := ""
		switch alg {
		case "5", "6": // the right shape; the real thing takes 5000 rounds that nobody will check
			sum := sha512.Sum512([]byte(alg + "$" + s + "$" + w))
			more := sha512.Sum512(sum[:])
			l := append(sum[:], more[:]...)[:map[string]int{"5": 43, "6": 86}[alg]]
			for i := range l {
				l[i] = crypt64[l[i]&63]
			}
			h = "$" + alg + "$" + s + "$" + string(l)
		default:
			h = md5crypt(w, s, map[string]string{"apr1": "$apr1$"}[alg])
		}
		if _, err := io.WriteString(p.Stdout, h+"\n"); err != nil {
			return 1
		}
	}
	return 0
}

// md5crypt is the old BSD password hash.
func md5crypt(pw, salt, magic string) string {
	if magic == "" {
		magic = "$1$"
	}
	alt := md5.Sum([]byte(pw + salt + pw)) //nolint:gosec // see above
	b := []byte(pw + magic + salt)
	for i := len(pw); i > 0; i -= 16 {
		b = append(b, alt[:min(i, 16)]...)
	}
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 == 1 {
			b = append(b, 0)
		} else {
			b = append(b, pw[0])
		}
	}
	sum := md5.Sum(b) //nolint:gosec // see above
	for i := range 1000 {
		b = b[:0]
		if i&1 == 1 {
			b = append(b, pw...)
		} else {
			b = append(b, sum[:]...)
		}
		if i%3 != 0 {
			b = append(b, salt...)
		}
		if i%7 != 0 {
			b = append(b, pw...)
		}
		if i&1 == 1 {
			b = append(b, sum[:]...)
		} else {
			b = append(b, pw...)
		}
		sum = md5.Sum(b) //nolint:gosec // see above
	}
	h := []byte(magic + salt + "$")
	put := func(v uint32, n int) {
		for ; n > 0; n-- {
			h = append(h, crypt64[v&63])
			v >>= 6
		}
	}
	for _, t := range [][3]int{{0, 6, 12}, {1, 7, 13}, {2, 8, 14}, {3, 9, 15}, {4, 10, 5}} {
		put(uint32(sum[t[0]])<<16|uint32(sum[t[1]])<<8|uint32(sum[t[2]]), 4)
	}
	put(uint32(sum[11]), 2)
	return string(h)
}

func opensslEnc(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	b64, dec, one, cipher := cmd == "base64", false, false, cmd != "base64" && cmd != "enc"
	in, outName := "-", ""
	for i := 0; i < len(args); i++ {
		switch a := args[i]; a {
		case "-d":
			dec = true
		case "-e", "-p", "-nosalt", "-salt", "-pbkdf2", "-nopad", "-v":
		case "-a", "-base64":
			b64 = true
		case "-A":
			one = true
		case "-in", "-out", "-k", "-K", "-iv", "-pass", "-kfile", "-S", "-md", "-iter", "-bufsize":
			i++
			v := ""
			if i < len(args) {
				v = args[i]
			}
			switch a {
			case "-in":
				in = v
			case "-out":
				outName = v
			case "-k", "-pass", "-K":
				note(p, event.Event{Kind: ScriptRun, User: p.User.Name, Password: v, Command: "openssl " + strings.Join(p.Args, " "), Data: map[string]any{"interpreter": "openssl"}})
			}
		default:
			if !hasPrefixAny(a, "-aes", "-des", "-camellia", "-aria", "-chacha", "-rc", "-bf", "-cast", "-sm4", "-seed", "-id") {
				warn(p, "enc: Unknown option or cipher: %s\nenc: Use -help for summary.", strings.TrimPrefix(a, "-"))
				return 1
			}
			cipher = true
		}
	}
	b, err := slurpFile(ctx, p, in)
	if err != nil {
		warn(p, "Can't open \"%s\" for reading, %s", in, errno(err))
		return 1
	}
	if cipher {
		if dec {
			warn(p, "bad decrypt\n40F7C2A1E87F0000:error:1C800064:Provider routines:ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:")
			return 1
		}
		// Nothing here needs the text back, so it is replaced by noise of the right length.
		c := make([]byte, 16+len(b)&^15+16)
		_, _ = noise().Read(c)
		copy(c, "Salted__")
		b = c
	}
	switch {
	case !b64:
	case dec:
		s := bytes.Map(func(r rune) rune {
			if r == '\n' || r == '\r' || r == ' ' {
				return -1
			}
			return r
		}, b)
		if !one { // without -A a line longer than 80 characters gives nothing
			for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
				if len(l) > 80 {
					s = nil
				}
			}
		}
		d := make([]byte, base64.StdEncoding.DecodedLen(len(s)))
		n, err := base64.StdEncoding.Decode(d, s)
		if b = d[:n]; err != nil {
			b = nil
		}
	default:
		s := base64.StdEncoding.EncodeToString(b)
		if b = b[:0:0]; one {
			b = append(b, s...)
			break
		}
		for ; s != ""; s = s[min(64, len(s)):] {
			b = append(append(b, s[:min(64, len(s))]...), '\n')
		}
	}
	if outName == "" {
		_, _ = p.Stdout.Write(b)
		return 0
	}
	if err := drop(p, outName, b, 0o644); err != nil {
		warn(p, "Can't open \"%s\" for writing, %s", outName, errno(err))
		return 1
	}
	return 0
}

func opensslDigest(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	alg, brief := cmd, false
	if cmd == "dgst" {
		alg = "sha256"
	}
	var files []string
	for i := 0; i < len(args); i++ {
		switch a := args[i]; {
		case a == "-r" || a == "-binary" || a == "-c" || a == "-d":
			brief = brief || a == "-r"
		case a == "-hex":
		case a == "-hmac" || a == "-out" || a == "-sign" || a == "-verify" || a == "-signature" || a == "-mac":
			i++
		case strings.HasPrefix(a, "-") && digests[a[1:]] != nil:
			alg = a[1:]
		case strings.HasPrefix(a, "-"):
			warn(p, "dgst: Unknown option or message digest: %s\ndgst: Use -help for summary.", a[1:])
			return 1
		default:
			files = append(files, a)
		}
	}
	name := map[string]string{"md5": "MD5", "sha1": "SHA1", "sha224": "SHA2-224", "sha256": "SHA2-256", "sha384": "SHA2-384", "sha512": "SHA2-512"}[alg]
	status := 0
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, f := range files {
		r, err := open(ctx, p, f)
		if err != nil {
			warn(p, "%s: %s", f, errno(err))
			status = 1
			continue
		}
		if f == "-" {
			f = "stdin"
		}
		h := digests[alg]()
		_, _ = io.Copy(h, &quit{ctx, r})
		if s := hex.EncodeToString(h.Sum(nil)); brief {
			_, _ = io.WriteString(p.Stdout, s+" *"+f+"\n")
		} else {
			_, _ = io.WriteString(p.Stdout, name+"("+f+")= "+s+"\n")
		}
	}
	return status
}
