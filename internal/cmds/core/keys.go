package core

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // key identifiers and fingerprints are made of it
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	mathrand "math/rand/v2"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// making lets one key at a time be made in the whole process: it is the dearest thing an attacker can ask for here.
var making = make(chan struct{}, 1)

var osslCurves = map[string]elliptic.Curve{"prime256v1": elliptic.P256(), "P-256": elliptic.P256(), "secp256r1": elliptic.P256(),
	"secp224r1": elliptic.P224(), "P-224": elliptic.P224(), "secp384r1": elliptic.P384(), "P-384": elliptic.P384(), "secp521r1": elliptic.P521(), "P-521": elliptic.P521()}

var curveNames = map[string][3]string{"P-224": {"secp224r1", "P-224", "BgUrgQQAIQ=="}, "P-256": {"prime256v1", "P-256", "BggqhkjOPQMBBw=="},
	"P-384": {"secp384r1", "P-384", "BgUrgQQAIg=="}, "P-521": {"secp521r1", "P-521", "BgUrgQQAIw=="}}

// osslKeys is one run of a command that deals in keys or certificates.
type osslKeys struct {
	ctx  context.Context
	p    *shell.Proc
	cmd  string
	val  map[string]string // of options that take one
	on   map[string]bool   // of those that do not
	exts []string
	args []string
	dots *mathrand.Rand
}

// osslTakes names the options with a value.
const osslTakes = " in out inform outform key keyout newkey subj days algorithm pkeyopt name config extensions reqexts section addext signkey CA CAkey CAserial set_serial passin passout pass checkend extfile ext nameopt certopt keyform engine provider rand writerand paramfile CAfile CApath untrusted primes "

func opensslKeys(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	k := &osslKeys{ctx: ctx, p: p, cmd: cmd, val: map[string]string{}, on: map[string]bool{}}
	k.dots = mathrand.New(mathrand.NewPCG(uint64(p.Now().UnixNano()), 1)) //nolint:gosec // decoration
	for i := 0; i < len(args); i++ {
		a := strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-")
		switch {
		case !strings.HasPrefix(args[i], "-"):
			k.args = append(k.args, args[i])
		case strings.Contains(osslTakes, " "+a+" "):
			if i++; i >= len(args) {
				warn(p, "%s: Option -%s needs a value\n%s: Use -help for summary.", cmd, a, cmd)
				return 1
			}
			if k.val[a] = args[i]; a == "addext" {
				k.exts = append(k.exts, args[i])
			}
		default:
			k.on[a] = true
		}
	}
	switch cmd {
	case "verify":
		return k.verify()
	case "genrsa":
		for o := range k.on {
			if _, ok := osslCipherOf(o); !ok && !strings.Contains(" 3 F4 f4 traditional verbose quiet ", " "+o+" ") {
				warn(p, "genrsa: Unknown cipher: %s\n%s", o, osslUnknown(o))
				return 1
			}
		}
		bits := 2048
		if len(k.args) > 0 {
			n, err := strconv.Atoi(k.args[0])
			if err != nil {
				warn(p, "genrsa: Can't parse \"%s\" as a number", k.args[0])
				return 1
			}
			bits = n
		}
		key, ok := k.rsa(bits, false)
		if !ok {
			return 1
		}
		return k.write("out", k.private(key), 0o600)
	case "genpkey":
		return k.genpkey()
	case "ecparam":
		return k.ecparam()
	case "rsa", "ec", "pkey":
		return k.show()
	case "req":
		return k.request()
	}
	return k.certificate()
}

// rsa makes a key. aloud draws the dots and pluses of the search on standard error.
func (k *osslKeys) rsa(bits int, aloud bool) (*rsa.PrivateKey, bool) {
	if bits < 512 {
		warn(k.p, "Error setting RSA length\n%s", osslError("1C8000AB:Provider routines:rsa_gen_set_params:key size too small:../providers/implementations/keymgmt/rsa_kmgmt.c:515:"))
		return nil, false
	}
	if bits > 4096 { // a real machine would take its time as well
		k.p.Sleep(k.ctx, time.Duration(min(bits/1024, 60))*time.Second)
	}
	select {
	case making <- struct{}{}:
	case <-k.ctx.Done():
		return nil, false
	}
	defer func() { <-making }()
	if k.ctx.Err() != nil {
		return nil, false
	}
	key, err := rsa.GenerateKey(rand.Reader, min(max(bits, 1024), 4096))
	if err == nil && aloud {
		_, _ = io.WriteString(k.p.Stderr, k.search(bits)+k.search(bits))
	}
	return key, err == nil
}

// search looks like the progress of the search for one prime.
func (k *osslKeys) search(bits int) string {
	var b strings.Builder
	noise := func(plus bool) {
		for n := k.dots.IntN(60) + 1; n > 0; n-- {
			b.WriteByte('.')
			if plus && k.dots.IntN(3) == 0 {
				b.WriteByte('+')
			}
		}
	}
	if bits < 2048 {
		noise(false)
		b.WriteString(strings.Repeat("+", 64))
		return b.String() + "\n"
	}
	for range 2 {
		noise(true)
		b.WriteString(strings.Repeat("+", 65) + "*")
	}
	noise(true)
	return b.String() + "+++++\n"
}

func (k *osslKeys) ec(name string) (*ecdsa.PrivateKey, bool) {
	c := osslCurves[name]
	if c == nil {
		return nil, false
	}
	key, err := ecdsa.GenerateKey(c, rand.Reader)
	return key, err == nil
}

// private is the PEM form of a key: PKCS#8, or the older kind where openssl still writes that.
func (k *osslKeys) private(key any) []byte {
	switch key := key.(type) {
	case *rsa.PrivateKey:
		if k.on["traditional"] {
			return pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
		}
	case *ecdsa.PrivateKey:
		if k.on["traditional"] || k.cmd == "ec" || k.cmd == "ecparam" {
			b, _ := x509.MarshalECPrivateKey(key)
			return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: b})
		}
	}
	b, _ := x509.MarshalPKCS8PrivateKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: b})
}

func publicPEM(key any) []byte {
	b, _ := x509.MarshalPKIXPublicKey(key)
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: b})
}

// write puts data in the file an option names, or on standard output.
func (k *osslKeys) write(option string, data []byte, mode fs.FileMode) int {
	if k.val["outform"] == "DER" && option == "out" {
		if b, _ := pem.Decode(data); b != nil {
			data = b.Bytes
		}
	}
	name := k.val[option]
	if name == "" || name == "-" {
		_, _ = k.p.Stdout.Write(data)
		return 0
	}
	if err := save(k.p, name, data, mode, false); err != nil {
		warn(k.p, "Can't open \"%s\" for writing, %s", name, errno(err))
		return 1
	}
	return 0
}

func (k *osslKeys) genpkey() int {
	opts := map[string]string{}
	if o, v, ok := strings.Cut(k.val["pkeyopt"], ":"); ok {
		opts[o] = v
	}
	var key any
	ok := true
	switch a := strings.ToLower(k.val["algorithm"]); a {
	case "rsa", "rsa-pss":
		bits, err := strconv.Atoi(or(opts["rsa_keygen_bits"], "2048"))
		if err != nil {
			bits = 0
		}
		key, ok = k.rsa(bits, true)
	case "ec":
		if key, ok = k.ec(or(opts["ec_paramgen_curve"], "?")); !ok {
			warn(k.p, "genpkey: Error setting %s parameter:\n%s", k.val["pkeyopt"], osslError("0800008D:elliptic curve routines:group_new_from_name:invalid curve:../crypto/ec/ec_lib.c:1493:"))
		}
	case "ed25519":
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	case "x25519":
		key, _ = ecdh.X25519().GenerateKey(rand.Reader)
	default:
		ok = false
		if a == "" {
			warn(k.p, "genpkey: Use -help for summary.")
		} else {
			warn(k.p, "genpkey: Error initializing %s context\n%s", k.val["algorithm"], osslUnknown(k.val["algorithm"]))
		}
	}
	if !ok {
		return 1
	}
	return k.write("out", k.private(key), 0o600)
}

func (k *osslKeys) ecparam() int {
	if k.on["list_curves"] {
		_, _ = io.WriteString(k.p.Stdout, "  secp224r1 : NIST/SECG curve over a 224 bit prime field\n  secp256k1 : SECG curve over a 256 bit prime field\n  secp384r1 : NIST/SECG curve over a 384 bit prime field\n"+
			"  secp521r1 : NIST/SECG curve over a 521 bit prime field\n  prime256v1: X9.62/SECG curve over a 256 bit prime field\n")
		return 0
	}
	key, ok := k.ec(k.val["name"])
	if !ok {
		warn(k.p, "unable to generate key\n%s", osslError("0800008D:elliptic curve routines:group_new_from_name:invalid curve:../crypto/ec/ec_lib.c:1493:"))
		return 1
	}
	var b []byte
	if !k.on["noout"] {
		b = []byte("-----BEGIN EC PARAMETERS-----\n" + curveNames[key.Curve.Params().Name][2] + "\n-----END EC PARAMETERS-----\n")
	}
	if k.on["genkey"] {
		b = append(b, k.private(key)...)
	}
	return k.write("out", b, 0o600)
}

// load reads the PEM or DER that an option names. what is how openssl calls it.
func (k *osslKeys) load(option, what string) ([]byte, bool) {
	name := k.val[option]
	b, err := slurpFile(k.ctx, k.p, or(name, "-"))
	if err != nil {
		warn(k.p, "Could not open file or uri for loading %s from %s\n%s\n%s", what, name, osslError("16000069:STORE routines:ossl_store_get0_loader_int:unregistered scheme:../crypto/store/store_register.c:237:scheme=file"),
			osslError(fmt.Sprintf("80000002:system library:file_open:%s:../providers/implementations/storemgmt/file_store.c:267:calling stat(%s)", errno(err), name)))
		return nil, false
	}
	return b[:min(len(b), 32<<10)], true // no honest key is longer, and the sums on a long one are slow
}

func (k *osslKeys) notRead(option, what string, some bool) {
	s := fmt.Sprintf("Could not read %s from %s", what, or(k.val[option], "<stdin>"))
	if some {
		s += "\n" + osslError("1608010C:STORE routines:ossl_store_handle_load_result:unsupported:../crypto/store/store_result.c:151:")
	}
	warn(k.p, "%s", s)
}

// key reads a private key, or with public set the public one.
func (k *osslKeys) key(option string, public bool) (any, bool) {
	what := map[bool]string{true: "public key", false: "private key"}[public]
	data, ok := k.load(option, what)
	if !ok {
		return nil, false
	}
	found := false
	for b, rest := pem.Decode(data); b != nil; b, rest = pem.Decode(rest) {
		found = true
		if key, err := keyOf(b, public); err == nil {
			return key, true
		}
	}
	if !found {
		if key, err := keyOf(&pem.Block{Type: map[bool]string{true: "PUBLIC KEY", false: "PRIVATE KEY"}[public], Bytes: data}, public); err == nil {
			return key, true
		}
	}
	k.notRead(option, what, found)
	return nil, false
}

func keyOf(b *pem.Block, public bool) (any, error) {
	switch {
	case public && b.Type == "PUBLIC KEY":
		return x509.ParsePKIXPublicKey(b.Bytes)
	case public:
		return nil, errors.New("not public")
	case b.Type == "RSA PRIVATE KEY":
		return x509.ParsePKCS1PrivateKey(b.Bytes)
	case b.Type == "EC PRIVATE KEY":
		return x509.ParseECPrivateKey(b.Bytes)
	case b.Type == "PRIVATE KEY":
		return x509.ParsePKCS8PrivateKey(b.Bytes)
	}
	return nil, errors.New("not a key")
}

func publicOf(key any) any {
	if s, ok := key.(interface{ Public() crypto.PublicKey }); ok {
		return s.Public()
	}
	return key
}

// show is rsa, ec and pkey: read a key, print or convert it.
func (k *osslKeys) show() int {
	key, ok := k.key("in", k.on["pubin"])
	if !ok {
		return 1
	}
	_, isRSA := publicOf(key).(*rsa.PublicKey)
	_, isEC := publicOf(key).(*ecdsa.PublicKey)
	if k.cmd == "rsa" && !isRSA {
		warn(k.p, "Not an RSA key")
		return 1
	}
	if k.cmd == "ec" {
		if !isEC {
			warn(k.p, "Not an EC key")
			return 1
		}
		warn(k.p, "read EC key")
	}
	var o strings.Builder
	if k.on["text"] {
		keyText(&o, key)
	}
	if r, ok := publicOf(key).(*rsa.PublicKey); ok && k.on["modulus"] {
		_, _ = fmt.Fprintf(&o, "Modulus=%X\n", r.N)
	}
	if k.on["check"] {
		if o.WriteString("Key is valid\n"); k.cmd == "rsa" {
			o.Reset()
			o.WriteString("RSA key ok\n")
		}
	}
	if k.on["noout"] {
		_, _ = io.WriteString(k.p.Stdout, o.String())
		return 0
	}
	if k.cmd != "pkey" {
		warn(k.p, "writing %s key", strings.ToUpper(k.cmd))
	}
	if k.on["pubout"] || k.on["pubin"] {
		o.Write(publicPEM(publicOf(key)))
		return k.write("out", []byte(o.String()), umasked)
	}
	o.Write(k.private(key))
	return k.write("out", []byte(o.String()), 0o600)
}

// hexLines writes a number the way openssl prints them, some bytes to a line.
func hexLines(o *strings.Builder, indent string, b []byte, number bool, wide int) {
	if number && len(b) > 0 && b[0]&0x80 != 0 {
		b = append([]byte{0}, b...)
	}
	for i := 0; i < len(b); i += wide {
		end := min(i+wide, len(b))
		o.WriteString(indent + colons(b[i:end], false))
		if end < len(b) {
			o.WriteByte(':')
		}
		o.WriteByte('\n')
	}
}

func keyText(o *strings.Builder, key any) {
	const in = "    "
	switch key := key.(type) {
	case *rsa.PrivateKey:
		_, _ = fmt.Fprintf(o, "Private-Key: (%d bit, 2 primes)\nmodulus:\n", key.N.BitLen())
		hexLines(o, in, key.N.Bytes(), true, 15)
		_, _ = fmt.Fprintf(o, "publicExponent: %d (%#x)\n", key.E, key.E)
		for _, part := range []struct {
			name string
			n    *big.Int
		}{{"privateExponent", key.D}, {"prime1", key.Primes[0]}, {"prime2", key.Primes[1]}, {"exponent1", key.Precomputed.Dp}, {"exponent2", key.Precomputed.Dq}, {"coefficient", key.Precomputed.Qinv}} {
			if o.WriteString(part.name + ":\n"); part.n != nil {
				hexLines(o, in, part.n.Bytes(), true, 15)
			}
		}
	case *ecdsa.PrivateKey:
		b, _ := key.Bytes()
		pub, _ := key.PublicKey.Bytes()
		n := curveNames[key.Curve.Params().Name]
		_, _ = fmt.Fprintf(o, "Private-Key: (%d bit)\npriv:\n", key.Curve.Params().BitSize)
		hexLines(o, in, b, false, 15)
		o.WriteString("pub:\n")
		hexLines(o, in, pub, false, 15)
		_, _ = fmt.Fprintf(o, "ASN1 OID: %s\nNIST CURVE: %s\n", n[0], n[1])
	case ed25519.PrivateKey:
		o.WriteString("ED25519 Private-Key:\npriv:\n")
		hexLines(o, in, key.Seed(), false, 15)
		o.WriteString("pub:\n")
		hexLines(o, in, key[32:], false, 15)
	default:
		publicText(o, "", key)
	}
}

func publicText(o *strings.Builder, in string, key any) {
	switch key := key.(type) {
	case *rsa.PublicKey:
		_, _ = fmt.Fprintf(o, "%sPublic-Key: (%d bit)\n%sModulus:\n", in, key.N.BitLen(), in)
		hexLines(o, in+"    ", key.N.Bytes(), true, 15)
		_, _ = fmt.Fprintf(o, "%sExponent: %d (%#x)\n", in, key.E, key.E)
	case *ecdsa.PublicKey:
		pub, _ := key.Bytes()
		n := curveNames[key.Curve.Params().Name]
		_, _ = fmt.Fprintf(o, "%sPublic-Key: (%d bit)\n%spub:\n", in, key.Curve.Params().BitSize, in)
		hexLines(o, in+"    ", pub, false, 15)
		_, _ = fmt.Fprintf(o, "%sASN1 OID: %s\n%sNIST CURVE: %s\n", in, n[0], in, n[1])
	case ed25519.PublicKey:
		_, _ = fmt.Fprintf(o, "%sED25519 Public-Key:\n%spub:\n", in, in)
		hexLines(o, in+"    ", key, false, 15)
	}
}

var nameParts = map[string]asn1.ObjectIdentifier{"C": {2, 5, 4, 6}, "ST": {2, 5, 4, 8}, "L": {2, 5, 4, 7}, "O": {2, 5, 4, 10}, "OU": {2, 5, 4, 11}, "CN": {2, 5, 4, 3},
	"emailAddress": {1, 2, 840, 113549, 1, 9, 1}, "serialNumber": {2, 5, 4, 5}, "GN": {2, 5, 4, 42}, "SN": {2, 5, 4, 4}, "DC": {0, 9, 2342, 19200300, 100, 1, 25}}

// subject turns /C=AU/CN=x into a name.
func (k *osslKeys) subject(s string) ([]byte, bool) {
	if !strings.HasPrefix(s, "/") {
		warn(k.p, "req: subject name is expected to be in the format /type0=value0/type1=value1/type2=... where characters may be escaped by \\. This name is not in that format: '%s'", s)
		return nil, false
	}
	var seq pkix.RDNSequence
	for _, part := range strings.Split(strings.ReplaceAll(s[1:], `\/`, "\x00"), "/") {
		name, v, ok := strings.Cut(part, "=")
		v = strings.NewReplacer("\x00", "/", `\`, "").Replace(v)
		if !ok {
			if part != "" {
				warn(k.p, "req: Hit end of string before finding the '='\nproblems making Certificate Request")
				return nil, false
			}
			continue
		}
		id := nameParts[name]
		switch {
		case id == nil:
			warn(k.p, "req warning: Skipping unknown subject name attribute \"%s\"", name)
			continue
		case v == "":
			warn(k.p, "req warning: No value provided for subject name attribute \"%s\", skipped", name)
			continue
		case name == "C" && len(v) != 2:
			warn(k.p, "problems making Certificate Request\n%s", osslError("06800097:asn1 encoding routines:ASN1_mbstring_ncopy:string too long:../crypto/asn1/a_mbstr.c:106:maxsize=2"))
			return nil, false
		}
		kind := asn1.TagUTF8String
		switch name {
		case "C", "serialNumber":
			kind = asn1.TagPrintableString
		case "emailAddress", "DC":
			kind = asn1.TagIA5String
		}
		seq = append(seq, pkix.RelativeDistinguishedNameSET{{Type: id, Value: asn1.RawValue{Tag: kind, Bytes: []byte(v)}}})
	}
	b, err := asn1.Marshal(seq)
	return b, err == nil
}

// nameText writes a name on one line as openssl 3.0 does.
func nameText(raw []byte, rfc bool) string {
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(raw, &seq); err != nil {
		return ""
	}
	var l []string
	for _, set := range seq {
		for _, a := range set {
			name := a.Type.String()
			for n, id := range nameParts {
				if id.Equal(a.Type) {
					name = n
				}
			}
			v := fmt.Sprint(a.Value)
			if rfc {
				l = append([]string{name + "=" + strings.NewReplacer(",", `\,`, "+", `\+`, `"`, `\"`).Replace(v)}, l...)
				continue
			}
			if strings.ContainsAny(v, `,+"\<>;`) || strings.HasPrefix(v, " ") || strings.HasPrefix(v, "#") {
				v = `"` + strings.NewReplacer(`"`, `\"`, `\`, `\\`).Replace(v) + `"`
			}
			l = append(l, name+" = "+v)
		}
	}
	return strings.Join(l, map[bool]string{true: ",", false: ", "}[rfc])
}

const askSubject = `You are about to be asked to enter information that will be incorporated
into your certificate request.
What you are about to enter is what is called a Distinguished Name or a DN.
There are quite a few fields but you can leave some blank
For some fields there will be a default value,
If you enter '.', the field will be left blank.
-----
`

// askName asks for the parts of a name, one after another.
func (k *osslKeys) askName() ([]byte, bool) {
	_, _ = io.WriteString(k.p.Stderr, askSubject)
	s := ""
	for _, q := range [][3]string{{"C", "Country Name (2 letter code)", "AU"}, {"ST", "State or Province Name (full name)", "Some-State"}, {"L", "Locality Name (eg, city)", ""},
		{"O", "Organization Name (eg, company)", "Internet Widgits Pty Ltd"}, {"OU", "Organizational Unit Name (eg, section)", ""}, {"CN", "Common Name (e.g. server FQDN or YOUR name)", ""}, {"emailAddress", "Email Address", ""}} {
		_, _ = fmt.Fprintf(k.p.Stderr, "%s [%s]:", q[1], q[2])
		l, err := k.p.ReadLine()
		if err != nil {
			warn(k.p, "Error making certificate request")
			return nil, false
		}
		if l = or(strings.TrimSpace(l), q[2]); l != "" && l != "." {
			s += "/" + q[0] + "=" + strings.ReplaceAll(l, "/", `\/`)
		}
	}
	if s == "" {
		s = "/"
	}
	return k.subject(s)
}

func (k *osslKeys) request() int {
	for o := range k.on {
		if digests[o] == nil && !strings.Contains(" new x509 nodes noenc noout text subject pubkey verify modulus batch utf8 newhdr verbose sha3-256 ", " "+o+" ") {
			warn(k.p, "req: Unknown option or message digest: %s\nreq: Use -help for summary.", o)
			return 1
		}
	}
	_, fresh := k.val["newkey"]
	if !k.on["new"] && !k.on["x509"] && !fresh {
		return k.showRequest()
	}
	var key any
	var ok bool
	if k.val["key"] != "" && !fresh {
		if key, ok = k.key("key", false); !ok {
			return 1
		}
	} else {
		kind, arg, _ := strings.Cut(or(k.val["newkey"], "rsa:2048"), ":")
		switch kind {
		case "rsa":
			bits, err := strconv.Atoi(or(arg, "2048"))
			if err != nil {
				bits = 0
			}
			key, ok = k.rsa(bits, true)
		case "ec":
			_, curve, _ := strings.Cut(k.val["pkeyopt"], ":")
			key, ok = k.ec(or(curve, "?"))
		case "ed25519":
			_, key, _ = ed25519.GenerateKey(rand.Reader)
			ok = true
		}
		if !ok {
			warn(k.p, "Error allocating keygen context")
			return 1
		}
		if !k.on["nodes"] && !k.on["noenc"] && k.val["passout"] == "" {
			one, err := ask(k.p, "Enter PEM pass phrase:")
			if err == nil && k.p.IsTTY(0) {
				_, err = ask(k.p, "Verifying - Enter PEM pass phrase:")
			}
			if err != nil || len(one) < 4 {
				warn(k.p, "\n%s\n%s", osslError("1400006B:UI routines:UI_process:processing error:../crypto/ui/ui_lib.c:548:while reading strings"),
					osslError("0480006D:PEM routines:PEM_def_callback:problems getting password:../crypto/pem/pem_lib.c:62:"))
				return 1
			}
		}
		file := "privkey.pem"
		if k.val["keyout"] == "" {
			k.val["keyout"] = file
		}
		if k.write("keyout", k.private(key), 0o600) != 0 {
			return 1
		}
		warn(k.p, "-----")
	}
	var name []byte
	if s, given := k.val["subj"]; given {
		name, ok = k.subject(s)
	} else if k.on["batch"] {
		name, ok = k.subject("/C=AU/ST=Some-State/O=Internet Widgits Pty Ltd")
	} else {
		name, ok = k.askName()
	}
	if !ok {
		return 1
	}
	if k.on["x509"] {
		b, ok := k.sign(name, publicOf(key), name, key, publicOf(key), true)
		if !ok {
			return 1
		}
		return k.write("out", b, umasked)
	}
	t := &x509.CertificateRequest{RawSubject: name}
	if e := k.names(); e != nil {
		t.ExtraExtensions = []pkix.Extension{*e}
	}
	b, err := x509.CreateCertificateRequest(rand.Reader, t, key)
	if err != nil {
		warn(k.p, "Error making certificate request")
		return 1
	}
	return k.write("out", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: b}), umasked)
}

// names is the extension with the alternative names that -addext asks for.
func (k *osslKeys) names() *pkix.Extension {
	var l []asn1.RawValue
	for _, e := range k.exts {
		v, _ := strings.CutPrefix(strings.ReplaceAll(e, " ", ""), "subjectAltName=")
		for _, n := range strings.Split(v, ",") {
			if d, ok := strings.CutPrefix(n, "DNS:"); ok && isLatin(d) {
				l = append(l, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 2, Bytes: []byte(d)})
			} else if i := net.ParseIP(strings.TrimPrefix(n, "IP:")); i != nil {
				b := []byte(i.To4())
				if b == nil {
					b = i
				}
				l = append(l, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 7, Bytes: b})
			}
		}
	}
	if len(l) == 0 {
		return nil
	}
	b, _ := asn1.Marshal(l)
	return &pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, 17}, Value: b}
}

// sign makes a certificate for a name and key.
func (k *osslKeys) sign(name []byte, pub any, issuer []byte, by, byPub any, authority bool) ([]byte, bool) {
	days := 30
	if v := k.val["days"]; v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			warn(k.p, "%s: Can't parse \"%s\" as a number\n%s: Use -help for summary.", k.cmd, v, k.cmd)
			return nil, false
		}
		days = min(max(n, -36500), 2_900_000)
	}
	serial := new(big.Int)
	if v := k.val["set_serial"]; v != "" {
		serial.SetString(v[:min(len(v), 40)], 0)
	} else {
		b := make([]byte, 20)
		_, _ = rand.Read(b)
		b[0] = b[0]&0x7f | 1
		serial.SetBytes(b)
	}
	if serial.Sign() <= 0 {
		serial.SetInt64(1)
	}
	now := k.p.Now().UTC().Truncate(time.Second)
	id := func(key any) []byte {
		var info struct {
			Algorithm pkix.AlgorithmIdentifier
			Key       asn1.BitString
		}
		b, _ := x509.MarshalPKIXPublicKey(key)
		_, _ = asn1.Unmarshal(b, &info)
		sum := sha1.Sum(info.Key.Bytes) //nolint:gosec // see above
		return sum[:]
	}
	t := &x509.Certificate{SerialNumber: serial, RawSubject: name, NotBefore: now, NotAfter: now.AddDate(0, 0, days)}
	if authority { // in the order openssl.cnf has them
		ski, _ := asn1.Marshal(id(pub))
		aki, _ := asn1.Marshal(struct {
			ID []byte `asn1:"tag:0"`
		}{id(byPub)})
		t.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{2, 5, 29, 14}, Value: ski}, {Id: asn1.ObjectIdentifier{2, 5, 29, 35}, Value: aki}, {Id: asn1.ObjectIdentifier{2, 5, 29, 19}, Critical: true, Value: []byte{0x30, 3, 1, 1, 0xff}}}
		if e := k.names(); e != nil {
			t.ExtraExtensions = append(t.ExtraExtensions, *e)
		}
	}
	parent := &x509.Certificate{RawSubject: issuer, PublicKey: byPub}
	b, err := x509.CreateCertificate(rand.Reader, t, parent, pub, by)
	if err != nil {
		warn(k.p, "Error signing certificate\n%s", osslError("05800074:x509 certificate routines:X509_check_private_key:key values mismatch:../crypto/x509/x509_cmp.c:405:"))
		return nil, false
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: b}), true
}

func (k *osslKeys) showRequest() int {
	data, ok := k.load("in", "request")
	if !ok {
		return 1
	}
	b, _ := pem.Decode(data)
	if b == nil || !strings.HasSuffix(b.Type, "CERTIFICATE REQUEST") {
		warn(k.p, "Unable to load X509 request\n%s", osslError("0480006C:PEM routines:get_name:no start line:../crypto/pem/pem_lib.c:763:Expecting: CERTIFICATE REQUEST"))
		return 1
	}
	r, err := x509.ParseCertificateRequest(b.Bytes)
	if err != nil {
		warn(k.p, "Unable to load X509 request")
		return 1
	}
	var o strings.Builder
	if k.on["text"] {
		_, _ = fmt.Fprintf(&o, "Certificate Request:\n    Data:\n        Version: 1 (0x0)\n        Subject: %s\n", nameText(r.RawSubject, false))
		keyInfo(&o, r.PublicKey)
		o.WriteString("        Attributes:\n")
		if len(r.Extensions) == 0 {
			o.WriteString("            (none)\n")
		}
		o.WriteString("            Requested Extensions:\n")
		extensionText(&o, "                ", r.Extensions, "")
		signatureText(&o, r.SignatureAlgorithm, r.Signature)
	}
	if k.on["subject"] {
		o.WriteString("subject=" + nameText(r.RawSubject, false) + "\n")
	}
	if k.on["pubkey"] {
		o.Write(publicPEM(r.PublicKey))
	}
	if k.on["verify"] {
		warn(k.p, "Certificate request self-signature verify OK")
	}
	if !k.on["noout"] {
		o.Write(pem.EncodeToMemory(b))
	}
	return k.write("out", []byte(o.String()), umasked)
}

func (k *osslKeys) certificate() int {
	if k.on["req"] {
		return k.signRequest()
	}
	data, ok := k.load("in", "certificate")
	if !ok {
		warn(k.p, "Unable to load certificate")
		return 1
	}
	var der []byte
	some := false
	for b, rest := pem.Decode(data); b != nil && der == nil; b, rest = pem.Decode(rest) {
		if some = true; b.Type == "CERTIFICATE" || b.Type == "TRUSTED CERTIFICATE" || b.Type == "X509 CERTIFICATE" {
			der = b.Bytes
		}
	}
	if !some {
		der = data
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		k.notRead("in", "certificate", some)
		warn(k.p, "Unable to load certificate")
		return 1
	}
	var o strings.Builder
	if k.on["text"] {
		certText(&o, c)
	}
	at := func(t time.Time) string { return t.UTC().Format("Jan _2 15:04:05 2006 GMT") }
	rfc := strings.EqualFold(k.val["nameopt"], "RFC2253")
	for _, w := range []struct{ on, text string }{
		{"subject", "subject=" + nameText(c.RawSubject, rfc)}, {"issuer", "issuer=" + nameText(c.RawIssuer, rfc)},
		{"serial", fmt.Sprintf("serial=%X", c.SerialNumber.Bytes())}, {"hash", fmt.Sprintf("%x", sha1Of(c.RawSubject)[:4])}, {"subject_hash", fmt.Sprintf("%x", sha1Of(c.RawSubject)[:4])},
		{"startdate", "notBefore=" + at(c.NotBefore)}, {"enddate", "notAfter=" + at(c.NotAfter)}, {"dates", "notBefore=" + at(c.NotBefore) + "\nnotAfter=" + at(c.NotAfter)},
		{"email", strings.Join(c.EmailAddresses, "\n")},
	} {
		if k.on[w.on] && w.text != "" {
			o.WriteString(w.text + "\n")
		}
	}
	if k.on["modulus"] {
		if r, ok := c.PublicKey.(*rsa.PublicKey); ok {
			_, _ = fmt.Fprintf(&o, "Modulus=%X\n", r.N)
		}
	}
	if k.on["pubkey"] {
		o.Write(publicPEM(c.PublicKey))
	}
	if k.on["fingerprint"] {
		alg, name := "sha1", "SHA1"
		for d := range digests {
			if k.on[d] {
				alg, name = d, d
			}
		}
		h := digests[alg]()
		_, _ = h.Write(c.Raw)
		o.WriteString(name + " Fingerprint=" + colons(h.Sum(nil), true) + "\n")
	}
	if w := k.val["ext"]; w != "" {
		extensionText(&o, "", c.Extensions, w)
	}
	status := 0
	if v := k.val["checkend"]; v != "" {
		n, _ := strconv.ParseInt(v, 10, 40)
		if k.p.Now().Add(time.Duration(n) * time.Second).After(c.NotAfter) {
			status = 1
			o.WriteString("Certificate will expire\n")
		} else {
			o.WriteString("Certificate will not expire\n")
		}
	}
	if !k.on["noout"] {
		o.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw}))
	}
	return max(status, k.write("out", []byte(o.String()), umasked))
}

func sha1Of(b []byte) []byte { s := sha1.Sum(b); return s[:] } //nolint:gosec // see above

// verify checks certificates against the one -CAfile gives; nothing else is trusted.
func (k *osslKeys) verify() int {
	parse := func(b []byte) *x509.Certificate {
		if p, _ := pem.Decode(b); p != nil {
			c, _ := x509.ParseCertificate(p.Bytes)
			return c
		}
		return nil
	}
	var ca *x509.Certificate
	if f := k.val["CAfile"]; f != "" {
		b, err := slurpFile(k.ctx, k.p, f)
		if ca = parse(b); err != nil || ca == nil {
			warn(k.p, "Error loading file %s\n%s", f, osslError("05880020:x509 certificate routines:X509_load_cert_crl_file_ex:BIO lib:../crypto/x509/by_file.c:229:"))
			return 1
		}
	}
	status := 0
	for _, f := range k.args {
		k.val["in"] = f
		b, ok := k.load("in", "certificate file")
		if !ok {
			status = 2
			continue
		}
		c := parse(b)
		if c == nil {
			k.notRead("in", "certificate file", false)
			warn(k.p, "Unable to load certificate file")
			status = 2
			continue
		}
		n, why := 0, ""
		switch {
		case ca != nil && (bytes.Equal(c.Raw, ca.Raw) || bytes.Equal(c.RawIssuer, ca.RawSubject) && ca.CheckSignature(c.SignatureAlgorithm, c.RawTBSCertificate, c.Signature) == nil):
			if k.p.Now().After(c.NotAfter) {
				n, why = 10, "certificate has expired"
			}
		case bytes.Equal(c.RawIssuer, c.RawSubject):
			n, why = 18, "self-signed certificate"
		default:
			n, why = 20, "unable to get local issuer certificate"
		}
		if n == 0 {
			_, _ = io.WriteString(k.p.Stdout, f+": OK\n")
			continue
		}
		warn(k.p, "%s\nerror %d at 0 depth lookup: %s\nerror %s: verification failed", nameText(c.RawSubject, false), n, why, f)
		status = 2
	}
	return status
}

func (k *osslKeys) signRequest() int {
	data, ok := k.load("in", "certificate request")
	if !ok {
		return 1
	}
	b, _ := pem.Decode(data)
	var r *x509.CertificateRequest
	if b != nil {
		r, _ = x509.ParseCertificateRequest(b.Bytes)
	}
	if r == nil {
		warn(k.p, "Unable to load X509 request\n%s", osslError("0480006C:PEM routines:get_name:no start line:../crypto/pem/pem_lib.c:763:Expecting: CERTIFICATE REQUEST"))
		return 1
	}
	warn(k.p, "Certificate request self-signature ok\nsubject=%s", nameText(r.RawSubject, false))
	with, issuer := or(k.val["signkey"], k.val["key"]), r.RawSubject
	if with != "" {
		k.val["signkey"] = with
	} else {
		if k.val["CA"] == "" {
			warn(k.p, "We need a private key to sign with, use -key or -CA or -CAkey with private key")
			return 1
		}
		ca, ok := k.load("CA", "CA certificate")
		if !ok {
			return 1
		}
		var c *x509.Certificate
		if b, _ := pem.Decode(ca); b != nil {
			c, _ = x509.ParseCertificate(b.Bytes)
		}
		if c == nil {
			k.notRead("CA", "CA certificate", false)
			return 1
		}
		issuer = c.RawSubject
		k.val["signkey"] = or(k.val["CAkey"], k.val["CA"])
	}
	key, ok := k.key("signkey", false)
	if !ok {
		return 1
	}
	out, ok := k.sign(r.RawSubject, r.PublicKey, issuer, key, publicOf(key), false)
	if !ok {
		return 1
	}
	return k.write("out", out, umasked)
}

func keyInfo(o *strings.Builder, key any) {
	kind := map[bool]string{true: "rsaEncryption", false: "id-ecPublicKey"}[fmt.Sprintf("%T", key) == "*rsa.PublicKey"]
	if _, ok := key.(ed25519.PublicKey); ok {
		kind = "ED25519"
	}
	o.WriteString("        Subject Public Key Info:\n            Public Key Algorithm: " + kind + "\n")
	publicText(o, "                ", key)
}

func signatureText(o *strings.Builder, alg x509.SignatureAlgorithm, sig []byte) {
	o.WriteString("    Signature Algorithm: " + signatureName(alg) + "\n    Signature Value:\n")
	hexLines(o, "        ", sig, false, 18)
}

func signatureName(a x509.SignatureAlgorithm) string {
	if n := map[x509.SignatureAlgorithm]string{x509.SHA1WithRSA: "sha1WithRSAEncryption", x509.SHA256WithRSA: "sha256WithRSAEncryption", x509.SHA384WithRSA: "sha384WithRSAEncryption", x509.SHA512WithRSA: "sha512WithRSAEncryption",
		x509.ECDSAWithSHA256: "ecdsa-with-SHA256", x509.ECDSAWithSHA384: "ecdsa-with-SHA384", x509.ECDSAWithSHA512: "ecdsa-with-SHA512", x509.PureEd25519: "ED25519"}[a]; n != "" {
		return n
	}
	return a.String()
}

func certText(o *strings.Builder, c *x509.Certificate) {
	_, _ = fmt.Fprintf(o, "Certificate:\n    Data:\n        Version: %d (0x%x)\n        Serial Number:", c.Version, c.Version-1)
	if c.SerialNumber.IsInt64() {
		_, _ = fmt.Fprintf(o, " %d (0x%x)\n", c.SerialNumber, c.SerialNumber)
	} else {
		o.WriteString("\n            " + colons(c.SerialNumber.Bytes(), false) + "\n")
	}
	const at = "Jan _2 15:04:05 2006 GMT"
	_, _ = fmt.Fprintf(o, "        Signature Algorithm: %s\n        Issuer: %s\n        Validity\n            Not Before: %s\n            Not After : %s\n        Subject: %s\n",
		signatureName(c.SignatureAlgorithm), nameText(c.RawIssuer, false), c.NotBefore.UTC().Format(at), c.NotAfter.UTC().Format(at), nameText(c.RawSubject, false))
	keyInfo(o, c.PublicKey)
	if len(c.Extensions) > 0 {
		o.WriteString("        X509v3 extensions:\n")
		extensionText(o, "            ", c.Extensions, "")
	}
	signatureText(o, c.SignatureAlgorithm, c.Signature)
}

// extensionText prints the extensions, or the ones named in only.
func extensionText(o *strings.Builder, in string, l []pkix.Extension, only string) {
	for _, e := range l {
		short, long, text := e.Id.String(), e.Id.String(), ""
		switch e.Id.String() {
		case "2.5.29.14":
			short, long = "subjectKeyIdentifier", "X509v3 Subject Key Identifier"
			var id []byte
			_, _ = asn1.Unmarshal(e.Value, &id)
			text = colons(id, true)
		case "2.5.29.35":
			short, long = "authorityKeyIdentifier", "X509v3 Authority Key Identifier"
			var id struct {
				ID []byte `asn1:"optional,tag:0"`
			}
			_, _ = asn1.Unmarshal(e.Value, &id)
			text = colons(id.ID, true)
		case "2.5.29.19":
			short, long, text = "basicConstraints", "X509v3 Basic Constraints", "CA:FALSE"
			if bytes.Contains(e.Value, []byte{1, 1, 0xff}) {
				text = "CA:TRUE"
			}
		case "2.5.29.17":
			short, long = "subjectAltName", "X509v3 Subject Alternative Name"
			var names []asn1.RawValue
			_, _ = asn1.Unmarshal(e.Value, &names)
			var s []string
			for _, n := range names {
				switch n.Tag {
				case 1:
					s = append(s, "email:"+string(n.Bytes))
				case 2:
					s = append(s, "DNS:"+string(n.Bytes))
				case 6:
					s = append(s, "URI:"+string(n.Bytes))
				case 7:
					s = append(s, "IP Address:"+net.IP(n.Bytes).String())
				}
			}
			text = strings.Join(s, ", ")
		case "2.5.29.15":
			short, long = "keyUsage", "X509v3 Key Usage"
			var bits asn1.BitString
			_, _ = asn1.Unmarshal(e.Value, &bits)
			var s []string
			for i, n := range []string{"Digital Signature", "Non Repudiation", "Key Encipherment", "Data Encipherment", "Key Agreement", "Certificate Sign", "CRL Sign", "Encipher Only", "Decipher Only"} {
				if bits.At(i) == 1 {
					s = append(s, n)
				}
			}
			text = strings.Join(s, ", ")
		case "2.5.29.37":
			short, long = "extendedKeyUsage", "X509v3 Extended Key Usage"
			var ids []asn1.ObjectIdentifier
			_, _ = asn1.Unmarshal(e.Value, &ids)
			var s []string
			for _, id := range ids {
				s = append(s, or(map[string]string{"1.3.6.1.5.5.7.3.1": "TLS Web Server Authentication", "1.3.6.1.5.5.7.3.2": "TLS Web Client Authentication"}[id.String()], id.String()))
			}
			text = strings.Join(s, ", ")
		default:
			text = hex.EncodeToString(e.Value)
		}
		if only != "" && !strings.Contains(","+only+",", ","+short+",") {
			continue
		}
		o.WriteString(in + long + ": " + map[bool]string{true: "critical"}[e.Critical] + "\n" + in + "    " + text + "\n")
	}
}
