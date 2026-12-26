package sys

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5" //nolint:gosec // -E md5
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"slices"
	"strings"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

const keygenUsage = `usage: ssh-keygen [-q] [-a rounds] [-b bits] [-C comment] [-f output_keyfile]
                  [-m format] [-N new_passphrase] [-O option]
                  [-t dsa | ecdsa | ecdsa-sk | ed25519 | ed25519-sk | rsa]
                  [-w provider] [-Z cipher]`

func sshKeygen(ctx context.Context, p *shell.Proc) int {
	o, bad := getopt("t: b: f: N: P: C: q y l v p R: F: A a: m: e i E: H r: Y: h", p.Args)
	if bad != "" {
		warn(p, "unknown option -- %s\n%s", strings.TrimLeft(bad, "-"), keygenUsage)
		return 1
	}
	kind := pick(o.has("t"), strings.ToLower(o.get("t", "")), "ed25519")
	switch {
	case o.has("A"):
		return 0
	case o.has("R", "F", "H"):
		return keygenHosts(p, o)
	case !slices.Contains([]string{"rsa", "ecdsa", "ed25519"}, kind):
		warn(p, "unknown key type %s", clip(kind, 100))
		return 255
	}
	file := o.get("f", "")
	ask := func(q string) string {
		put(p, q)
		l, err := p.ReadLine()
		if err != nil {
			put(p, "\n")
		}
		return l
	}
	quiet := o.has("q")
	reads := o.has("l", "y")
	if !quiet && !reads {
		say(p, "Generating public/private %s key pair.\n", kind)
	}
	if file == "" {
		def := p.User.Home + "/.ssh/id_" + kind
		if file = ask(pick(reads, "Enter file in which the key is (", "Enter file in which to save the key (") + def + "): "); file == "" {
			file = def
		}
	}
	file = clip(file, 1024)
	switch {
	case o.has("y"):
		return keygenPublic(p, file)
	case o.has("l"):
		return keygenPrint(p, file, o)
	}
	at := p.Path(file)
	if exists(p, at) && ask(file+" already exists.\nOverwrite (y/n)? ") != "y" {
		return 1
	}
	if !o.has("N") {
		ask("Enter passphrase (empty for no passphrase): ")
		ask("Enter same passphrase again: ")
	}
	comment := clip(o.get("C", p.User.Name+"@"+hostName(p)), 512)
	priv, pub, ok := newKey(ctx, p, kind, o.num("b", 0, 0, 16384), at, comment)
	if !ok {
		return 255
	}
	_ = p.FS.MkdirAll(path.Dir(at), 0o700)
	if err := ownFS(p).WriteFile(at, []byte(priv), 0o600); err != nil {
		warn(p, "Saving key \"%s\" failed: %s", file, pick(errors.Is(err, fs.ErrNotExist), "No such file or directory", "Permission denied"))
		return 1
	}
	k, _, _, _, err := gossh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		return 1
	}
	_ = ownFS(p).WriteFile(at+".pub", []byte(strings.TrimSpace(pub)+"\n"), 0o644)
	p.Deps.Access.Made(sourceOf(p), gossh.FingerprintSHA256(k))
	if !quiet {
		say(p, "Your identification has been saved in %s\nYour public key has been saved in %s.pub\nThe key fingerprint is:\n%s %s\nThe key's randomart image is:\n%s", file, file, gossh.FingerprintSHA256(k), comment, randomart(k))
	}
	return 0
}

// makingKey is held for as long as the search for a key takes, which is the only thing here that costs anything.
var makingKey = make(chan struct{}, 1)

// newKey makes a pair of files.
func newKey(ctx context.Context, p *shell.Proc, kind string, bits int, file, comment string) (private, public string, ok bool) {
	var key crypto.Signer
	var err error
	switch kind {
	case "ed25519":
		private, public = world.SSHKey(p.Deps.Machine, fmt.Sprintf("keygen/%s/%d", file, p.Now().UnixNano()), comment)
		return private, public, true
	case "ecdsa":
		c := map[int]elliptic.Curve{0: elliptic.P256(), 256: elliptic.P256(), 384: elliptic.P384(), 521: elliptic.P521()}[bits]
		if c == nil {
			warn(p, "Invalid ECDSA key length: valid lengths are 256, 384 or 521 bits")
			return "", "", false
		}
		key, err = ecdsa.GenerateKey(c, rand.Reader)
	default:
		if bits == 0 {
			bits = 3072
		}
		if bits < 1024 {
			warn(p, "Invalid RSA key length: minimum is 1024 bits")
			return "", "", false
		}
		select {
		case makingKey <- struct{}{}:
		case <-ctx.Done():
			return "", "", false
		}
		key, err = rsa.GenerateKey(rand.Reader, min(bits, 4096))
		<-makingKey
	}
	if err != nil {
		return "", "", false
	}
	b, err := gossh.MarshalPrivateKey(key, comment)
	k, err2 := gossh.NewPublicKey(key.Public())
	if err != nil || err2 != nil {
		return "", "", false
	}
	return string(pem.EncodeToMemory(b)), strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k))) + " " + comment + "\n", true
}

// maxKeyText is how much of a file is looked at for keys.
const maxKeyText = 64 << 10

// readKeys reads a file that ssh-keygen was given.
func readKeys(p *shell.Proc, file string) ([]byte, bool) {
	var b []byte
	var err error
	if file == "-" {
		b, err = io.ReadAll(io.LimitReader(p.Stdin, maxKeyText))
	} else {
		b, err = p.FS.ReadFile(p.Path(file))
	}
	if err != nil {
		warn(p, "%s: %s", file, pick(errors.Is(err, fs.ErrNotExist), "No such file or directory", "Permission denied"))
	}
	return b[:min(len(b), maxKeyText)], err == nil
}

// keygenPublic is ssh-keygen -y: the public half of a private key.
func keygenPublic(p *shell.Proc, file string) int {
	b, ok := readKeys(p, file)
	if !ok {
		return 255
	}
	if i, err := p.FS.Stat(p.Path(file)); err == nil && !private(p, i, file) {
		return 255
	}
	k, comment, err := privateKey(b)
	switch missing := (*gossh.PassphraseMissingError)(nil); {
	case errors.As(err, &missing):
		put(p, "Enter passphrase for \""+file+"\": ")
		_, _ = p.ReadLine()
		put(p, "\n")
		warn(p, "Load key \"%s\": incorrect passphrase supplied to decrypt private key", file)
		return 255
	case err != nil:
		warn(p, "Load key \"%s\": error in libcrypto", file)
		return 255
	}
	put(p, strings.TrimSpace(strings.TrimSpace(string(gossh.MarshalAuthorizedKey(k)))+" "+comment)+"\n")
	return 0
}

// privateKey is the public half of a private key and the comment that it was made with.
func privateKey(b []byte) (gossh.PublicKey, string, error) {
	s, err := gossh.ParsePrivateKey(b)
	if err != nil {
		return nil, "", err
	}
	return s.PublicKey(), keyComment(b), nil
}

// keyComment is what an unencrypted key file of OpenSSH has after the numbers of its key.
func keyComment(file []byte) string {
	b, _ := pem.Decode(file)
	if b == nil || b.Type != "OPENSSH PRIVATE KEY" {
		return ""
	}
	in, _ := bytes.CutPrefix(b.Bytes, []byte("openssh-key-v1\x00"))
	next := func() (s []byte) {
		if len(in) < 4 {
			return nil
		}
		n := int(binary.BigEndian.Uint32(in))
		if in = in[4:]; n < 0 || n > len(in) {
			in = nil
			return nil
		}
		s, in = in[:n], in[n:]
		return s
	}
	for range 3 { // the cipher, and how its key is made
		next()
	}
	if len(in) < 4 {
		return ""
	}
	in = in[4:] // how many keys
	next()
	if in = next(); len(in) < 8 {
		return ""
	}
	in = in[8:]
	fields := 3 // of ECDSA: the curve, and the two halves
	switch string(next()) {
	case gossh.KeyAlgoED25519:
		fields = 2
	case gossh.KeyAlgoRSA:
		fields = 6
	}
	for range fields {
		next()
	}
	return string(next())
}

// keygenPrint is ssh-keygen -l: the fingerprint of every key in a file, or of what comes on standard input.
func keygenPrint(p *shell.Proc, file string, o *opts) int {
	b, ok := readKeys(p, file)
	if !ok {
		return 255
	}
	show := func(k gossh.PublicKey, comment string) {
		mark := gossh.FingerprintSHA256(k)
		if strings.EqualFold(o.get("E", ""), "md5") {
			sum := md5.Sum(k.Marshal()) //nolint:gosec // as above
			mark = "MD5:" + strings.ReplaceAll(fmt.Sprintf("% x", sum), " ", ":")
		}
		bits, name := keySize(k)
		say(p, "%d %s %s (%s)\n", bits, mark, cmp.Or(strings.TrimSpace(comment), "no comment"), name)
		if o.has("v") {
			put(p, randomart(k))
		}
	}
	if line, _, _ := bytes.Cut(b, []byte("\n")); file != "-" && bytes.Contains(line, []byte("PRIVATE KEY")) {
		k, comment, err := privateKey(b)
		if pub, e := p.FS.ReadFile(p.Path(file) + ".pub"); e == nil && (err != nil || comment == "") {
			if x, c, _, _, e := gossh.ParseAuthorizedKey(pub); e == nil {
				k, comment, err = x, c, nil
			}
		}
		if missing := (*gossh.PassphraseMissingError)(nil); errors.As(err, &missing) && missing.PublicKey != nil {
			k, err = missing.PublicKey, nil
		}
		if err != nil {
			warn(p, "%s is not a key file.", file)
			return 255
		}
		show(k, comment)
		return 0
	}
	found := false
	for l := range bytes.Lines(b) {
		l = bytes.TrimSpace(l)
		if len(l) == 0 || l[0] == '#' {
			continue
		}
		k, comment, options, _, err := gossh.ParseAuthorizedKey(l)
		if err != nil {
			continue
		}
		if len(options) > 0 && comment == "" { // a line of known_hosts has the names first
			comment = strings.Join(options, ",")
		}
		show(k, comment)
		found = true
	}
	if !found {
		warn(p, "%s is not a public key file.", pick(file == "-", "(stdin)", file))
		return 255
	}
	return 0
}

// keySize is what ssh-keygen says of a kind of key.
func keySize(k gossh.PublicKey) (bits int, name string) {
	if c, ok := k.(gossh.CryptoPublicKey); ok {
		switch x := c.CryptoPublicKey().(type) {
		case *rsa.PublicKey:
			return x.N.BitLen(), "RSA"
		case *ecdsa.PublicKey:
			return x.Curve.Params().BitSize, "ECDSA"
		}
	}
	return 256, "ED25519"
}

// keygenHosts is what ssh-keygen does with known_hosts: finding a host, taking it out, or hashing them all.
func keygenHosts(p *shell.Proc, o *opts) int {
	file := o.get("f", p.User.Home+"/.ssh/known_hosts")
	b, err := p.FS.ReadFile(p.Path(file))
	if err != nil {
		warn(p, "Cannot stat %s: %s", file, pick(errors.Is(err, fs.ErrNotExist), "No such file or directory", "Permission denied"))
		return 255
	}
	host := clip(pick(o.has("R"), o.get("R", ""), o.get("F", "")), 512)
	found, changed, n := false, false, 0
	var out strings.Builder
	for l := range strings.Lines(string(b[:min(len(b), 1<<20)])) {
		n++
		f := strings.Fields(l)
		names := 0
		if len(f) > 0 && strings.HasPrefix(f[0], "@") {
			names = 1
		}
		switch {
		case len(f) < names+3 || strings.HasPrefix(f[0], "#"):
		case o.has("H") && !strings.HasPrefix(f[0], "|"):
			for h := range strings.SplitSeq(f[0], ",") {
				out.WriteString(hashed(p, h) + " " + strings.Join(f[1:], " ") + "\n")
			}
			changed = true
			continue
		case host != "" && knownAs(f[names], host):
			found = true
			if !o.has("q") {
				say(p, "# Host %s found: line %d\n", host, n)
			}
			if o.has("R") {
				changed = true
				continue
			}
			put(p, strings.TrimSuffix(l, "\n")+"\n")
		}
		out.WriteString(l)
	}
	switch {
	case o.has("F"):
		return pick(found, 0, 1)
	case o.has("R") && !found:
		warn(p, "Host %s not found in %s", host, file)
	case changed:
		at := p.Path(file)
		_ = ownFS(p).WriteFile(at+".old", b, 0o600)
		if ownFS(p).WriteFile(at, []byte(out.String()), 0o600) == nil {
			say(p, "%s updated.\nOriginal contents retained as %s.old\n", file, file)
		}
		if o.has("H") {
			warn(p, "WARNING: %s.old contains unhashed entries\nDelete this file to ensure privacy of hostnames", file)
		}
	}
	return 0
}

// randomart is OpenSSH's drunken bishop: it walks the board two bits of the hash at a time.
func randomart(k gossh.PublicKey) string {
	var board [9][17]int
	x, y := 8, 4
	for _, c := range sha256.Sum256(k.Marshal()) {
		for range 4 {
			x = min(16, max(0, x+pick(c&1 != 0, 1, -1)))
			y = min(8, max(0, y+pick(c&2 != 0, 1, -1)))
			board[y][x]++
			c >>= 2
		}
	}
	const marks = " .o+=*BOX@%&#/^"
	var s strings.Builder
	edge := func(title string) {
		left := (17 - len(title)) / 2
		s.WriteString("+" + strings.Repeat("-", left) + title + strings.Repeat("-", 17-left-len(title)) + "+\n")
	}
	bits, name := keySize(k)
	edge(fmt.Sprintf("[%s %d]", name, bits))
	for j, row := range board {
		s.WriteByte('|')
		for i, n := range row {
			switch {
			case i == x && j == y:
				s.WriteByte('E')
			case i == 8 && j == 4:
				s.WriteByte('S')
			default:
				s.WriteByte(marks[min(n, len(marks)-1)])
			}
		}
		s.WriteString("|\n")
	}
	edge("[SHA256]")
	return s.String()
}

// fingerprint is the SHA-256 name of a public key given in base64.
func fingerprint(key string) string {
	b, _ := base64.StdEncoding.DecodeString(key)
	h := sha256.Sum256(b)
	return base64.RawStdEncoding.EncodeToString(h[:])
}
