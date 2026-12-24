package core

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"io"
	"math/big"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

// maxKeyBits is the size of the largest key anything is worked out with: the work grows with its cube.
const maxKeyBits = 8192

var cryptoHashes = map[string]crypto.Hash{"md5": crypto.MD5, "sha1": crypto.SHA1, "sha224": crypto.SHA224, "sha256": crypto.SHA256, "sha384": crypto.SHA384, "sha512": crypto.SHA512}

// signSum signs a digest. With no algorithm sum is signed as it is.
func signSum(key any, alg string, sum []byte) ([]byte, bool) {
	switch key := key.(type) {
	case *rsa.PrivateKey:
		if key.N.BitLen() > maxKeyBits {
			return nil, false
		}
		s, err := rsa.SignPKCS1v15(rand.Reader, key, cryptoHashes[alg], sum)
		return s, err == nil
	case *ecdsa.PrivateKey:
		s, err := ecdsa.SignASN1(rand.Reader, key, sum)
		return s, err == nil
	}
	return nil, false
}

func verifySum(key any, alg string, sum, sig []byte) bool {
	switch key := publicOf(key).(type) {
	case *rsa.PublicKey:
		return key.N.BitLen() <= maxKeyBits && rsa.VerifyPKCS1v15(key, cryptoHashes[alg], sum, sig) == nil
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, sum, sig)
	}
	return false
}

// osslVerdict says whether a signature is good, as dgst -verify and pkeyutl -verify do in different words.
func osslVerdict(o io.Writer, ok bool, good, bad string) int {
	if ok {
		_, _ = io.WriteString(o, good+"\n")
		return 0
	}
	_, _ = io.WriteString(o, bad+"\n")
	return 1
}

// pkeyutl is openssl's pkeyutl and rsautl: small pieces of data signed or enciphered with a key.
func pkeyutl(ctx context.Context, p *shell.Proc, cmd string, args []string) int {
	k := &osslKeys{ctx: ctx, p: p, cmd: cmd, val: map[string]string{}, on: map[string]bool{}}
	alg := ""
	for i := 0; i < len(args); i++ {
		a := strings.TrimPrefix(strings.TrimPrefix(args[i], "-"), "-")
		switch {
		case hasWord("in out inkey sigfile pkeyopt passin keyform peerkey kdf kdflen rev engine provider rand", a) && a != args[i]:
			if i++; i >= len(args) {
				warn(p, "%s: Option %s needs a value\n%[1]s: Use -help for summary.", cmd, args[i-1])
				return 1
			}
			if d, ok := strings.CutPrefix(args[i], "digest:"); ok && a == "pkeyopt" {
				alg = strings.ToLower(d)
			}
			k.val[a] = args[i]
		case hasWord("sign verify verifyrecover encrypt decrypt derive pubin certin hexdump asn1parse raw rawin pkcs oaep ssl x931", a) && a != args[i]:
			k.on[a] = true
		default:
			warn(p, "%s: Unknown option: %s\n%[1]s: Use -help for summary.", cmd, args[i])
			return 1
		}
	}
	if cmd == "rsautl" {
		warn(p, "The command rsautl was deprecated in version 3.0. Use 'pkeyutl' instead.")
	}
	if k.val["inkey"] == "" {
		warn(p, "%s: no private key given (-inkey parameter).\n%[1]s: Use -help for summary.", cmd)
		return 1
	}
	key, ok := k.key("inkey", k.on["pubin"])
	if !ok {
		return 1
	}
	in, ok := k.load("in", "input data")
	if !ok {
		return 1
	}
	fails := func(why string) int {
		warn(p, "Public Key operation error\n%s", osslError(why))
		return 1
	}
	private, _ := key.(*rsa.PrivateKey)
	public, _ := publicOf(key).(*rsa.PublicKey)
	if public != nil && public.N.BitLen() > maxKeyBits {
		return fails("02000078:rsa routines:rsa_ossl_public_encrypt:modulus too large:../crypto/rsa/rsa_ossl.c:89:")
	}
	var res []byte
	switch {
	case k.on["verify"] && cmd == "pkeyutl":
		if k.val["sigfile"] == "" {
			warn(p, "%s: No signature file specified for verify", cmd)
			return 1
		}
		sig, ok := k.load("sigfile", "signature")
		if !ok {
			return 1
		}
		return osslVerdict(p.Stdout, verifySum(key, alg, in, sig), "Signature Verified Successfully", "Signature Verification Failure")
	case k.on["verify"] || k.on["verifyrecover"]:
		if public != nil {
			m := new(big.Int).Exp(new(big.Int).SetBytes(in), big.NewInt(int64(public.E)), public.N).FillBytes(make([]byte, public.Size()))
			if i := slices.Index(m[min(2, len(m)):], 0); m[0] == 0 && m[1] == 1 && i >= 8 {
				res = m[i+3:]
				break
			}
		}
		return fails("0200006A:rsa routines:RSA_padding_check_PKCS1_type_1:block type is not 01:../crypto/rsa/rsa_pk1.c:80:")
	case k.on["encrypt"]:
		if public == nil {
			return fails("03000096:digital envelope routines:EVP_PKEY_encrypt_init_ex:operation not supported for this keytype:../crypto/evp/asymcipher.c:189:")
		}
		var err error
		if res, err = rsa.EncryptPKCS1v15(rand.Reader, public, in); err != nil { //nolint:staticcheck // the padding openssl takes unless told otherwise
			return fails("0200006E:rsa routines:ossl_rsa_padding_add_PKCS1_type_2_ex:data too large for key size:../crypto/rsa/rsa_pk1.c:133:")
		}
	case k.on["decrypt"]:
		if private == nil {
			return fails("03000096:digital envelope routines:EVP_PKEY_decrypt_init_ex:operation not supported for this keytype:../crypto/evp/asymcipher.c:189:")
		}
		if len(in) > private.Size() {
			return fails("0200006C:rsa routines:rsa_ossl_private_decrypt:data greater than mod len:../crypto/rsa/rsa_ossl.c:399:")
		}
		in = append(make([]byte, private.Size()-len(in)), in...)
		var err error
		if res, err = rsa.DecryptPKCS1v15(nil, private, in); err != nil { //nolint:staticcheck // see above
			res = make([]byte, in[len(in)-1]&0x3f) // it does not tell: what comes out is noise
			_, _ = noise().Read(res)
		}
	default:
		if res, ok = signSum(key, alg, in); !ok {
			return fails("0200006E:rsa routines:RSA_padding_add_PKCS1_type_1:data too large for key size:../crypto/rsa/rsa_pk1.c:39:")
		}
	}
	if k.on["hexdump"] {
		o := stdout(p)
		defer o.flush()
		for i := 0; i < len(res); i += 16 {
			l := res[i:min(i+16, len(res))]
			o.f("%04x - ", i)
			for j := range 16 {
				switch {
				case j >= len(l):
					o.s("   ")
				case j == 7:
					o.f("%02x-", l[j])
				default:
					o.f("%02x ", l[j])
				}
			}
			o.s("  ", dotted(l), "\n")
		}
		return 0
	}
	return k.write("out", res, umasked)
}

func dotted(b []byte) string {
	return strings.Map(func(r rune) rune {
		if r < ' ' || r > '~' {
			return '.'
		}
		return r
	}, string(b))
}
