package core

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // openssl enc -des3
	"crypto/hmac"
	"crypto/rsa"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/crypto/chacha20"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(openssl, "openssl") }

const opensslVersion = "OpenSSL 3.0.13 30 Jan 2024"

var osslCommands = strings.Fields("asn1parse ca ciphers cmp cms crl crl2pkcs7 dgst dhparam dsa dsaparam ec ecparam enc engine errstr fipsinstall gendsa genpkey genrsa help info kdf list mac nseq ocsp passwd " +
	"pkcs12 pkcs7 pkcs8 pkey pkeyparam pkeyutl prime rand rehash req rsa rsautl s_client s_server s_time sess_id smime speed spkac srp storeutl ts verify version x509")

var osslCiphers = func() []string {
	var l []string
	for _, c := range []string{"aes", "aria"} {
		for _, n := range []string{"128", "192", "256"} {
			for _, m := range []string{"cbc", "cfb", "cfb1", "cfb8", "ctr", "ecb", "ofb"} {
				l = append(l, c+"-"+n+"-"+m)
			}
		}
		for _, n := range []string{"128", "192", "256"} {
			if l = append(l, c+n); c == "aes" {
				l = append(l, c+n+"-wrap")
			}
		}
	}
	return append(l, "bf", "bf-cbc", "bf-cfb", "bf-ecb", "bf-ofb", "blowfish", "chacha20", "des", "des-cbc", "des-ecb", "des-ede3", "des-ede3-cbc", "des3", "rc4", "sm4")
}()

func openssl(ctx context.Context, p *shell.Proc) int {
	if len(p.Args) == 0 {
		return opensslPrompt(ctx, p)
	}
	return opensslRun(ctx, p, p.Args[0], p.Args[1:])
}

// opensslPrompt reads commands, one a line, for "openssl" by itself.
func opensslPrompt(ctx context.Context, p *shell.Proc) int {
	for ctx.Err() == nil {
		_, _ = io.WriteString(p.Stdout, "OpenSSL> ")
		l, err := p.ReadLine()
		w := strings.Fields(l)
		if err != nil {
			_, _ = io.WriteString(p.Stdout, "\n")
			break
		}
		if len(w) == 0 {
			continue
		}
		if w[0] == "quit" || w[0] == "exit" || w[0] == "q" || w[0] == "bye" {
			break
		}
		if opensslRun(ctx, p, w[0], w[1:]) != 0 {
			warn(p, "error in %s", w[0])
		}
	}
	return 0
}

func opensslRun(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	switch cmd {
	case "version", "-v", "--version", "-version":
		return osslVersion(p, args)
	case "help", "-help", "--help", "list":
		var b strings.Builder
		if cmd != "list" {
			b.WriteString("help:\n\nStandard commands\n")
		}
		for i, c := range osslCommands {
			b.WriteString(fmt.Sprintf("%-18s", c) + map[bool]string{true: "\n"}[i%4 == 3])
		}
		b.WriteString("\n")
		if cmd != "list" {
			b.WriteString("\nMessage Digest commands (see the `dgst' command for more details)\nmd5               sha1              sha224            sha256            \nsha384            sha512            \n\n")
			_, _ = io.WriteString(p.Stderr, b.String())
			return 0
		}
		_, _ = io.WriteString(p.Stdout, b.String())
		return 0
	case "rand":
		return opensslRand(ctx, p, args)
	case "passwd":
		return opensslPasswd(ctx, p, args)
	case "dgst", "md5", "sha1", "sha256", "sha512", "sha384", "sha224":
		return opensslDigest(ctx, p, cmd, args)
	case "s_client":
		return sclient(ctx, p, args)
	case "genrsa", "genpkey", "req", "x509", "rsa", "pkey", "ecparam", "ec", "verify":
		return opensslKeys(ctx, p, cmd, args)
	case "pkeyutl", "rsautl":
		return pkeyutl(ctx, p, cmd, args)
	}
	if _, ok := osslCipherOf(cmd); ok || cmd == "enc" || cmd == "base64" {
		return opensslEnc(ctx, p, cmd, args)
	}
	if slices.Contains(osslCommands, cmd) {
		note(p, event.Event{Kind: event.Command, User: p.User.Name, Command: "openssl " + strings.Join(p.Args, " "), Data: map[string]any{"unsupported": true}})
		if len(args) == 0 {
			p.Terminal(true, true)()
			_, _ = p.ReadLine()
		}
		warn(p, "%s: Use -help for summary.", cmd)
		return 1
	}
	warn(p, "Invalid command '%s'; type \"help\" for a list.", cmd)
	return 1
}

func osslVersion(p *shell.Proc, args []string) int {
	first := opensslVersion + " (Library: " + opensslVersion + ")\n"
	rest := []struct{ flag, text string }{
		{"-b", "built on: Tue Aug 19 12:21:33 2025 UTC\n"}, {"-p", "platform: debian-amd64\n"}, {"-o", "options:  bn(64,64)\n"},
		{"-f", "compiler: gcc -fPIC -pthread -m64 -Wa,--noexecstack -Wall -fzero-call-used-regs=used-gpr -DOPENSSL_TLS_SECURITY_LEVEL=2 -Wa,--noexecstack -g -O2 -fno-omit-frame-pointer -mno-omit-leaf-frame-pointer -ffile-prefix-map=/build/openssl=. -flto=auto -ffat-lto-objects -fstack-protector-strong -fstack-clash-protection -Wformat -Werror=format-security -fcf-protection -fdebug-prefix-map=/build/openssl=/usr/src/openssl-3.0.13 -DOPENSSL_USE_NODELETE -DL_ENDIAN -DOPENSSL_PIC -DOPENSSL_BUILDING_OPENSSL -DNDEBUG -Wdate-time -D_FORTIFY_SOURCE=3\n"},
		{"-d", "OPENSSLDIR: \"/usr/lib/ssl\"\n"}, {"-e", "ENGINESDIR: \"/usr/lib/x86_64-linux-gnu/engines-3\"\n"}, {"-m", "MODULESDIR: \"/usr/lib/x86_64-linux-gnu/ossl-modules\"\n"},
		{"-r", "Seeding source: os-specific\n"}, {"-c", "CPUINFO: OPENSSL_ia32cap=0x7ffef3ffffebffff:0x18c05fdef3bfa7eb\n"},
	}
	s := ""
	if len(args) == 0 || slices.Contains(args, "-v") || slices.Contains(args, "-a") {
		s = first
	}
	for _, r := range rest {
		if slices.Contains(args, r.flag) || slices.Contains(args, "-a") {
			s += r.text
		}
	}
	_, _ = io.WriteString(p.Stdout, s)
	return 0
}

func opensslRand(ctx context.Context, p *shell.Proc, args []string) int {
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
		return 1
	}
	var b bytes.Buffer
	o := stdout(p)
	if file != "" {
		o = &out{b: newBounded(ctx, &b), ok: true}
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
		case "-1", "-5", "-6", "-apr1", "-aixmd5":
			alg = a[1:]
		case "-salt", "-in":
			if i++; i < len(args) {
				if a == "-salt" {
					salt = args[i]
					continue
				}
				b, err := slurpFile(ctx, p, args[i])
				if err != nil {
					warn(p, "%s", osslNoFile(args[i], err))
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
		} else if alg != "5" && alg != "6" {
			s = s[:min(len(s), n)]
		}
		h := ""
		switch alg {
		case "5", "6":
			h = shaCrypt(ctx, w, "$"+alg+"$", s)
		default:
			h = md5crypt(w, s, map[string]string{"apr1": "$apr1$"}[alg])
		}
		if _, err := io.WriteString(p.Stdout, h+"\n"); err != nil {
			return 1
		}
	}
	return 0
}

// osslCipher is one of the ciphers the default provider has. A key of 0 bytes means it is only known by name.
type osslCipher struct {
	name     string
	key, iv  int
	block    bool // it is padded to whole blocks
	newBlock func([]byte) (cipher.Block, error)
}

func osslCipherOf(name string) (c osslCipher, ok bool) {
	name = strings.ToLower(name)
	if to := map[string]string{"aes128": "aes-128-cbc", "aes192": "aes-192-cbc", "aes256": "aes-256-cbc", "des3": "des-ede3-cbc", "des-ede3": "des-ede3-ecb", "chacha": "chacha20",
		"bf": "bf-cbc", "blowfish": "bf-cbc", "des": "des-cbc", "rc2": "rc2-cbc", "cast": "cast5-cbc", "camellia128": "camellia-128-cbc", "camellia256": "camellia-256-cbc", "aria256": "aria-256-cbc"}[name]; to != "" {
		name = to
	}
	c = osslCipher{name: name, iv: 16}
	switch mode := name[strings.LastIndexByte(name, '-')+1:]; {
	case strings.HasPrefix(name, "aes-"):
		c.key = map[string]int{"aes-128-": 16, "aes-192-": 24, "aes-256-": 32}[strings.TrimSuffix(name, mode)]
		c.newBlock, c.block = aes.NewCipher, mode == "cbc" || mode == "ecb"
		if mode == "ecb" {
			c.iv = 0
		}
		return c, c.key > 0 && slices.Contains([]string{"cbc", "ecb", "ctr", "cfb", "ofb", "gcm", "ccm"}, mode)
	case name == "des-ede3-cbc" || name == "des-ede3-ecb":
		c.key, c.iv, c.block, c.newBlock = 24, 8, true, des.NewTripleDESCipher
		if mode == "ecb" {
			c.iv = 0
		}
		return c, true
	case name == "chacha20":
		c.key = 32
		return c, true
	case name == "rc4", hasPrefixAny(name, "bf-", "des-", "rc2-", "cast5-", "camellia-", "aria-", "seed", "sm4", "idea"):
		return c, true // in the legacy provider, which nobody has turned on, or as good as
	}
	return c, false
}

// legacyKey is EVP_BytesToKey: how openssl made keys from passwords, and still does unless told otherwise.
func legacyKey(newHash func() hash.Hash, password, salt []byte, n int) []byte {
	var out, last []byte
	for len(out) < n {
		h := newHash()
		for _, b := range [][]byte{last, password, salt} {
			_, _ = h.Write(b)
		}
		last = h.Sum(nil)
		out = append(out, last...)
	}
	return out[:n]
}

// crypt runs data through the cipher. It reports false when what it deciphered is not padded as it should be.
func (c osslCipher) crypt(b, key, iv []byte, decrypt, pad bool) ([]byte, bool) {
	if c.name == "chacha20" {
		s, err := chacha20.NewUnauthenticatedCipher(key, iv[4:])
		if err != nil {
			return nil, false
		}
		s.SetCounter(binary.LittleEndian.Uint32(iv))
		out := make([]byte, len(b))
		s.XORKeyStream(out, b)
		return out, true
	}
	e, err := c.newBlock(key)
	if err != nil {
		return nil, false
	}
	n := e.BlockSize()
	if c.block && !decrypt && pad {
		more := n - len(b)%n
		b = append(b[:len(b):len(b)], bytes.Repeat([]byte{byte(more)}, more)...)
	}
	if c.block && len(b)%n != 0 || c.block && decrypt && len(b) == 0 {
		return nil, false
	}
	out := make([]byte, len(b))
	switch mode := c.name[strings.LastIndexByte(c.name, '-')+1:]; {
	case mode == "cbc" && decrypt:
		cipher.NewCBCDecrypter(e, iv).CryptBlocks(out, b)
	case mode == "cbc":
		cipher.NewCBCEncrypter(e, iv).CryptBlocks(out, b)
	case mode == "ctr":
		cipher.NewCTR(e, iv).XORKeyStream(out, b)
	case mode == "ofb":
		cipher.NewOFB(e, iv).XORKeyStream(out, b) //nolint:staticcheck // what was asked for
	case mode == "cfb" && decrypt:
		cipher.NewCFBDecrypter(e, iv).XORKeyStream(out, b) //nolint:staticcheck // what was asked for
	case mode == "cfb":
		cipher.NewCFBEncrypter(e, iv).XORKeyStream(out, b) //nolint:staticcheck // what was asked for
	default:
		for i := 0; i < len(b); i += n {
			if decrypt {
				e.Decrypt(out[i:], b[i:])
			} else {
				e.Encrypt(out[i:], b[i:])
			}
		}
	}
	if !c.block || !decrypt || !pad {
		return out, true
	}
	last := out[len(out)-1]
	if last == 0 || int(last) > n || !bytes.Equal(out[len(out)-int(last):], bytes.Repeat([]byte{last}, int(last))) {
		return out[:len(out)-n], false
	}
	return out[:len(out)-int(last)], true
}

const deprecatedKey = "*** WARNING : deprecated key derivation used.\nUsing -iter or -pbkdf2 would be better."

// osslAsk asks for a password at the terminal or, if there is none, takes a line of standard input that has an end.
func osslAsk(p *shell.Proc, prompt string) (string, bool) {
	if p.IsTTY(0) {
		s, err := ask(p, prompt)
		return s, err == nil
	}
	if p.TTY != "" { // which is not ours to read here
		warn(p, "%s", prompt)
		return "", false
	}
	in := &endSeen{Reader: p.Stdin}
	p.Stdin = in
	s, err := ask(p, prompt)
	p.Stdin = in.Reader
	warn(p, "")
	return s, err == nil && !in.end
}

// endSeen knows whether whoever read from it came to the end.
type endSeen struct {
	io.Reader
	end bool
}

func (r *endSeen) Read(b []byte) (int, error) {
	if r.Reader == nil {
		return 0, io.EOF
	}
	n, err := r.Reader.Read(b)
	r.end = err != nil
	return n, err
}

func opensslEnc(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	b64, dec, one, pad, nosalt, pbkdf, show := cmd == "base64", false, false, true, false, false, byte(0)
	var c osslCipher
	use := false
	if cmd != "base64" && cmd != "enc" {
		c, use = osslCipherOf(cmd)
	}
	in, outName, md, iter := "-", "", "sha256", 10000
	given := map[string]string{}
	bad := func(format string, a ...any) int {
		warn(p, "%s: "+format, append([]any{cmd}, a...)...)
		return 1
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		o := strings.TrimPrefix(a, "-")
		switch o {
		case a:
			return bad("Extra arguments given.\n%s: Use -help for summary.", cmd)
		case "d":
			dec = true
		case "e", "v", "salt", "none", "z", "debug":
		case "nosalt":
			nosalt = true
		case "pbkdf2":
			pbkdf = true
		case "nopad":
			pad = false
		case "p", "P":
			show = o[0]
		case "a", "base64":
			b64 = true
		case "A":
			one = true
		case "list", "ciphers":
			_, _ = io.WriteString(p.Stdout, "Supported ciphers:\n")
			for i, n := range osslCiphers {
				_, _ = fmt.Fprintf(p.Stdout, "-%-25s%s", n, map[bool]string{true: "\n", false: " "}[i%3 == 2 || i == len(osslCiphers)-1])
			}
			return 0
		case "in", "out", "k", "K", "iv", "pass", "kfile", "S", "md", "iter", "bufsize", "engine", "provider", "provider-path":
			if i++; i >= len(args) {
				return bad("Option -%s needs a value\n%s: Use -help for summary.", o, cmd)
			}
			switch v := args[i]; o {
			case "in":
				in = v
			case "out":
				outName = v
			case "md":
				if md = v; digests[md] == nil {
					return bad("Unknown message digest: %s\n%s: Use -help for summary.", v, cmd)
				}
			case "iter":
				n, err := strconv.Atoi(v)
				if err != nil || n <= 0 {
					return bad("Non-positive number \"%s\" for option -iter\n%s: Use -help for summary.", v, cmd)
				}
				iter, pbkdf = n, true
			default:
				given[o] = v
			}
		default:
			if c, use = osslCipherOf(o); !use {
				return bad("Unknown cipher: %s\n%s: Use -help for summary.\n%s", o, cmd, osslUnknown(o))
			}
			if hasAny(c.name, "-gcm", "-ccm") {
				return bad("AEAD ciphers not supported\n%s: Use -help for summary.", cmd)
			}
		}
	}
	var password []byte
	asked := false
	if v, ok := given["k"]; ok {
		password, asked = []byte(v), true
	}
	if v, ok := given["pass"]; ok {
		kind, rest, _ := strings.Cut(v, ":")
		switch kind {
		case "pass":
		case "env":
			if rest = p.Getenv(rest); rest == "" {
				warn(p, "No environment variable %s\nError getting password", strings.TrimPrefix(v, "env:"))
				return 1
			}
		case "file", "stdin", "fd":
			from := rest
			if kind != "file" {
				from = "-"
			}
			b, err := slurpFile(ctx, p, from)
			if err != nil {
				warn(p, "Can't open file %s\n%s\nError getting password", rest, osslError(fmt.Sprintf("80000002:system library:BIO_new_file:%s:../crypto/bio/bss_file.c:67:calling fopen(%s, r)", errno(err), rest)))
				return 1
			}
			rest, _, _ = strings.Cut(string(b), "\n")
		default:
			warn(p, "Invalid password argument, missing ':' within the first 5 chars\nError getting password")
			return 1
		}
		password, asked = []byte(rest), true
	}
	if v, ok := given["kfile"]; ok {
		b, err := slurpFile(ctx, p, v)
		if err != nil {
			warn(p, "%s", osslNoFile(v, err))
			return 1
		}
		line, _, _ := bytes.Cut(b, []byte("\n"))
		if password, asked = line, true; len(line) == 0 {
			warn(p, "zero length password")
			return 1
		}
	}
	keyHex, haveKey := given["K"]
	if use && !asked && !haveKey {
		kind := map[bool]string{true: "decryption", false: "encryption"}[dec]
		prompt := fmt.Sprintf("enter %s %s password:", strings.ToUpper(c.name), kind)
		one, ok := osslAsk(p, prompt)
		if ok && !dec {
			two, read := osslAsk(p, "Verifying - "+prompt)
			if ok = read && two == one; read && !ok {
				warn(p, "Verify failure")
			}
		}
		if !ok {
			warn(p, "bad password read\n%s", osslError("1400006B:UI routines:UI_process:processing error:../crypto/ui/ui_lib.c:548:while reading strings"))
		}
		if password = []byte(one); !ok || one == "" {
			return 1
		}
		asked = true
	}
	if use && (asked || haveKey) {
		note(p, event.Event{Kind: ScriptRun, User: p.User.Name, Password: or(string(password), keyHex), Command: "openssl " + strings.Join(p.Args, " "), Data: map[string]any{"interpreter": "openssl"}})
	}
	var b []byte
	if show != 'P' {
		var err error
		if b, err = slurpFile(ctx, p, in); err != nil {
			warn(p, "%s", osslNoFile(in, err))
			return 1
		}
	}
	if b64 && dec {
		b = osslUnbase(b, one)
		if use && len(b) == 0 {
			warn(p, "error reading input file")
			return 1
		}
	}
	if use {
		var ok bool
		if b, ok = osslCrypt(ctx, p, c, b, password, given, md, iter, pbkdf, nosalt, dec, pad, show); !ok {
			if dec && len(b) > 0 && outName == "" {
				_, _ = p.Stdout.Write(b)
			}
			return 1
		}
		if show == 'P' {
			return 0
		}
	}
	if b64 && !dec {
		s := base64.StdEncoding.EncodeToString(b)
		if b = b[:0:0]; one {
			b = append(b, s...)
		} else {
			for ; s != ""; s = s[min(64, len(s)):] {
				b = append(append(b, s[:min(64, len(s))]...), '\n')
			}
		}
	}
	if outName == "" {
		_, _ = p.Stdout.Write(b)
		return 0
	}
	if err := drop(p, outName, b, umasked); err != nil {
		warn(p, "Can't open \"%s\" for writing, %s", outName, errno(err))
		return 1
	}
	return 0
}

// stretched is PBKDF2 for a visitor who may leave meanwhile, which that of the standard library does not notice. It is nil
// then.
func stretched(ctx context.Context, h func() hash.Hash, password, salt []byte, iter, n int) []byte {
	m := hmac.New(h, password)
	key := []byte{}
	for block := uint32(1); len(key) < n; block++ {
		m.Reset()
		_, _ = m.Write(salt)
		_, _ = m.Write(binary.BigEndian.AppendUint32(nil, block))
		u := m.Sum(nil)
		t := bytes.Clone(u)
		for i := 1; i < iter; i++ {
			if i&1023 == 0 && budget.Rest(ctx) != nil {
				return nil
			}
			m.Reset()
			_, _ = m.Write(u)
			u = m.Sum(u[:0])
			subtle.XORBytes(t, t, u)
		}
		key = append(key, t...)
	}
	return key[:n]
}

// osslCrypt finds the key, the vector and the salt, and does the work.
func osslCrypt(ctx context.Context, p *shell.Proc, c osslCipher, b, password []byte, given map[string]string, md string, iter int, pbkdf, nosalt, dec, pad bool, show byte) ([]byte, bool) {
	unhex := func(s string, n int) ([]byte, bool) {
		if len(s) > 2*n {
			warn(p, "hex string is too long, ignoring excess")
			s = s[:2*n]
		} else if len(s) < 2*n {
			warn(p, "hex string is too short, padding with zero bytes to length")
			s += strings.Repeat("0", 2*n-len(s))
		}
		v, err := hex.DecodeString(s)
		if err != nil {
			warn(p, "non-hex digit")
		}
		return v, err == nil
	}
	var salt, key, iv []byte
	head := false
	if _, haveKey := given["K"]; !haveKey {
		switch s, ok := given["S"]; {
		case nosalt:
		case ok:
			if salt, ok = unhex(s, 8); !ok {
				warn(p, "invalid hex salt value")
				return nil, false
			}
		case dec:
			if len(b) < 8 || len(b) < 16 && string(b[:8]) == "Salted__" {
				warn(p, "error reading input file")
				return nil, false
			}
			if string(b[:8]) != "Salted__" {
				warn(p, "bad magic number")
				return nil, false
			}
			salt, b = b[8:16], b[16:]
		default:
			salt, head = make([]byte, 8), true
			_, _ = noise().Read(salt)
		}
		n := c.key + c.iv
		if pbkdf {
			if key = stretched(ctx, digests[md], password, salt, min(iter, 1_000_000), n); key == nil { // nobody asks for more in earnest
				return nil, false
			}
		} else {
			warn(p, "%s", deprecatedKey)
			key = legacyKey(digests[md], password, salt, n)
		}
		key, iv = key[:c.key], key[c.key:]
	}
	if s, ok := given["iv"]; ok && c.iv > 0 {
		if iv, ok = unhex(s, c.iv); !ok {
			warn(p, "invalid hex iv value")
			return nil, false
		}
	}
	if s, ok := given["K"]; ok {
		if iv == nil && c.iv > 0 {
			warn(p, "iv undefined")
			return nil, false
		}
		if key, ok = unhex(s, c.key); !ok {
			warn(p, "invalid hex key value")
			return nil, false
		}
	}
	if c.key == 0 {
		warn(p, "Error setting cipher %s\n%s", strings.ToUpper(c.name), osslUnknown(strings.ToUpper(c.name)))
		return nil, false
	}
	if show != 0 {
		if len(salt) > 0 {
			_, _ = fmt.Fprintf(p.Stdout, "salt=%X\n", salt)
		}
		_, _ = fmt.Fprintf(p.Stdout, "key=%X\n", key)
		if c.iv > 0 {
			_, _ = fmt.Fprintf(p.Stdout, "iv =%X\n", iv)
		}
		if show == 'P' {
			return nil, true
		}
	}
	res, ok := c.crypt(b, key, iv, dec, pad)
	if !ok {
		why := "ossl_cipher_unpadblock:bad decrypt:../providers/implementations/ciphers/ciphercommon_block.c:124:"
		if len(b)%16 != 0 {
			why = "ossl_cipher_generic_block_final:wrong final block length:../providers/implementations/ciphers/ciphercommon.c:443:"
			warn(p, "bad decrypt\n%s", osslError("1C80006B:Provider routines:"+why))
			return res, false
		}
		warn(p, "bad decrypt\n%s", osslError("1C800064:Provider routines:"+why))
		return res, false
	}
	if head {
		res = append(append([]byte("Salted__"), salt...), res...)
	}
	return res, true
}

// osslUnbase decodes base64 in openssl's way. Without -A a line longer than 80 characters gives nothing.
func osslUnbase(b []byte, one bool) []byte {
	if !one {
		for _, l := range bytes.Split(bytes.TrimSpace(b), []byte("\n")) {
			if len(l) > 80 {
				return nil
			}
		}
	}
	s := bytes.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' {
			return -1
		}
		return r
	}, b)
	d := make([]byte, base64.StdEncoding.DecodedLen(len(s)))
	n, err := base64.StdEncoding.Decode(d, s)
	if err != nil {
		return nil
	}
	return d[:n]
}

// osslError is a line of openssl's error stack. It begins with the thread's address, which differs every time.
func osslError(s string) string {
	var b [4]byte
	_, _ = noise().Read(b[:])
	return fmt.Sprintf("40%02X%02X%02X%02X7F0000:error:%s", b[0]&0xf0|7, b[1], b[2], b[3], s)
}

func osslNoFile(name string, err error) string {
	return fmt.Sprintf("Can't open \"%s\" for reading, %s\n%s\n%s", name, errno(err),
		osslError(fmt.Sprintf("80000002:system library:BIO_new_file:%s:../crypto/bio/bss_file.c:67:calling fopen(%s, rb)", errno(err), name)),
		osslError("10000080:BIO routines:BIO_new_file:no such file:../crypto/bio/bss_file.c:75:"))
}

func osslUnknown(name string) string {
	return osslError("0308010C:digital envelope routines:inner_evp_generic_fetch:unsupported:../crypto/evp/evp_fetch.c:386:Global default library context, Algorithm (" + name + " : " + or(map[string]string{"RC4": "36", "BF-CBC": "10"}[name], "0") + "), Properties (<null>)")
}

func opensslDigest(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	alg, form, key, outName, keyed := cmd, "", "", "", false
	k := &osslKeys{ctx: ctx, p: p, cmd: cmd, val: map[string]string{}} // for -sign and -verify
	signs := ""
	if cmd == "dgst" {
		alg = "sha256"
	}
	var files []string
	for i := 0; i < len(args); i++ {
		a := strings.TrimPrefix(args[i], "-")
		switch {
		case a == args[i] || a == "":
			files = append(files, args[i])
		case a == "r" || a == "binary" || a == "c":
			form = a
		case a == "hex":
			form = a
		case a == "d":
		case hasWord("hmac out sign verify prverify signature mac passin keyform macopt sigopt engine provider rand", a):
			if i++; i >= len(args) {
				warn(p, "%s: Option -%s needs a value\n%[1]s: Use -help for summary.", cmd, a)
				return 1
			}
			if k.val[a] = args[i]; hasWord("sign verify prverify", a) {
				signs = a
			}
			switch a {
			case "hmac":
				key, keyed = args[i], true
			case "out":
				outName = args[i]
			}
		case digests[a] != nil:
			alg = a
		default:
			warn(p, "%s: Unknown option or message digest: %s\n%[1]s: Use -help for summary.\n%[3]s", cmd, a, osslUnknown(a))
			return 1
		}
	}
	name := map[string]string{"md5": "MD5", "sha1": "SHA1", "sha224": "SHA2-224", "sha256": "SHA2-256", "sha384": "SHA2-384", "sha512": "SHA2-512"}[alg]
	if keyed {
		name = "HMAC-" + name
	}
	status := 0
	var signer any
	switch {
	case signs == "":
	case keyed:
		warn(p, "MAC and signing key cannot both be specified")
		return 1
	case len(files) > 1:
		warn(p, "%s: Can only sign or verify one file.", cmd)
		return 1
	case signs != "sign" && k.val["signature"] == "":
		warn(p, "No signature to verify: use the -signature option")
		return 1
	default:
		var ok bool
		if signer, ok = k.key(signs, signs == "verify"); !ok {
			return 1
		}
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	var b strings.Builder
	for _, f := range files {
		r, err := open(ctx, p, f)
		if err != nil {
			warn(p, "%s: %s\n%s\n%s", f, errno(err), osslError(fmt.Sprintf("80000002:system library:file_ctrl:%s:../crypto/bio/bss_file.c:297:calling fopen(%s, r)", errno(err), f)),
				osslError("10080002:BIO routines:file_ctrl:system lib:../crypto/bio/bss_file.c:300:"))
			status = 1
			continue
		}
		if f == "-" {
			f = "stdin"
		}
		h := digests[alg]()
		if keyed {
			h = hmac.New(digests[alg], []byte(key))
		}
		_, _ = io.Copy(h, &quit{ctx, r})
		sum := h.Sum(nil)
		if signs == "verify" || signs == "prverify" {
			sig, ok := k.load("signature", "signature")
			if !ok {
				return 1
			}
			return osslVerdict(p.Stdout, verifySum(signer, alg, sum, sig), "Verified OK", "Verification failure")
		}
		if signs == "sign" {
			var ok bool
			if sum, ok = signSum(signer, alg, sum); !ok {
				warn(p, "Error signing data\n%s", osslError("02000070:rsa routines:rsa_sign:digest too big for rsa key:../crypto/rsa/rsa_sign.c:346:"))
				return 1
			}
			if form == "" {
				form = "binary"
			}
			name = "EC-" + strings.TrimPrefix(name, "RSA-")
			if _, ok := signer.(*rsa.PrivateKey); ok {
				name = "RSA-" + name[3:]
			}
		}
		switch form {
		case "binary":
			b.Write(sum)
		case "r":
			b.WriteString(hex.EncodeToString(sum) + " *" + f + "\n")
		case "c":
			b.WriteString(name + "(" + f + ")= " + colons(sum, false) + "\n")
		default:
			b.WriteString(name + "(" + f + ")= " + hex.EncodeToString(sum) + "\n")
		}
	}
	if outName != "" {
		if err := save(p, outName, []byte(b.String()), umasked, false); err != nil {
			warn(p, "%s", osslNoFile(outName, err))
			return 1
		}
		return status
	}
	_, _ = io.WriteString(p.Stdout, b.String())
	return status
}

// colons writes bytes as openssl does, ab:cd:ef.
func colons(b []byte, upper bool) string {
	format := "% x"
	if upper {
		format = "% X"
	}
	return strings.ReplaceAll(fmt.Sprintf(format, b), " ", ":")
}
