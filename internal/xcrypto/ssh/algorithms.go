// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"fmt"
	"slices"

	gossh "golang.org/x/crypto/ssh"
)

const (
	serviceUserAuth = "ssh-userauth"
	serviceSSH      = "ssh-connection"

	kexStrictClient = "kex-strict-c-v00@openssh.com"
	kexStrictServer = "kex-strict-s-v00@openssh.com"
	extInfoClient   = "ext-info-c"
	extInfoServer   = "ext-info-s"

	compressionNone    = "none"
	compressionDelayed = "zlib@openssh.com"

	cipherChaCha = "chacha20-poly1305@openssh.com"
)

// What OpenSSH 9.6p1 offers with Ubuntu 24.04's defaults, in its order. Together these make its hasshServer.
var (
	kexAlgos = []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256", "curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256", "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512", "diffie-hellman-group14-sha256"}
	cipherAlgos = []string{cipherChaCha, "aes128-ctr", "aes192-ctr", "aes256-ctr", "aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com"}
	macAlgos = []string{"umac-64-etm@openssh.com", "umac-128-etm@openssh.com", "hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com", "hmac-sha1-etm@openssh.com", "umac-64@openssh.com", "umac-128@openssh.com",
		"hmac-sha2-256", "hmac-sha2-512", "hmac-sha1"}
	compressionAlgos = []string{compressionNone, compressionDelayed}

	// sigAlgs is the server-sig-algs extension.
	sigAlgs = []string{"ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
		"sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", "rsa-sha2-512", "rsa-sha2-256"}
)

// hostKeyAlgos lists the signature algorithms for the host keys, in the keys' order. OpenSSH puts SHA-512 first.
func hostKeyAlgos(keys []gossh.Signer) []string {
	var out []string
	for _, k := range keys {
		if t := k.PublicKey().Type(); t == gossh.KeyAlgoRSA {
			out = append(out, gossh.KeyAlgoRSASHA512, gossh.KeyAlgoRSASHA256)
		} else {
			out = append(out, t)
		}
	}
	return out
}

// hostKeyFor finds the key that signs with algo.
func hostKeyFor(keys []gossh.Signer, algo string) gossh.Signer {
	format := algo
	if algo == gossh.KeyAlgoRSASHA256 || algo == gossh.KeyAlgoRSASHA512 {
		format = gossh.KeyAlgoRSA
	}
	for _, k := range keys {
		if k.PublicKey().Type() == format {
			return k
		}
	}
	return nil
}

// sign signs with a particular algorithm of the key's format.
func sign(k gossh.Signer, rand interface{ Read([]byte) (int, error) }, data []byte, algo string) ([]byte, error) {
	var sig *gossh.Signature
	var err error
	if as, ok := k.(gossh.AlgorithmSigner); ok && algo != k.PublicKey().Type() {
		sig, err = as.SignWithAlgorithm(rand, data, algo)
	} else {
		sig, err = k.Sign(rand, data)
	}
	if err != nil {
		return nil, err
	}
	return gossh.Marshal(sig), nil
}

// directionAlgorithms are the algorithms negotiated for reading or for writing.
type directionAlgorithms struct{ cipher, mac, compression string }

// rekeyBytes is how much may be sent under one key: RFC 4344 for AES, RFC 4253 for the rest.
func (a directionAlgorithms) rekeyBytes() int64 {
	if a.cipher == cipherChaCha {
		return 1 << 30
	}
	return 16 * (1 << 32)
}

type algorithms struct {
	kex, hostKey string
	read, write  directionAlgorithms
}

func common(what string, client, server []string) (string, error) {
	for _, c := range client {
		if i := slices.Index(server, c); i >= 0 {
			return server[i], nil // the server's copy, which does not keep the client's packet in memory
		}
	}
	return "", fmt.Errorf("ssh: no common algorithm for %s", what)
}

func agree(client, server *kexInitMsg) (*algorithms, error) {
	a := &algorithms{}
	var err error
	pick := func(dst *string, what string, c, s []string) {
		if err == nil {
			*dst, err = common(what, c, s)
		}
	}
	pick(&a.kex, "key exchange", client.KexAlgos, server.KexAlgos)
	pick(&a.hostKey, "host key", client.ServerHostKeyAlgos, server.ServerHostKeyAlgos)
	pick(&a.read.cipher, "client to server cipher", client.CiphersClientServer, server.CiphersClientServer)
	pick(&a.write.cipher, "server to client cipher", client.CiphersServerClient, server.CiphersServerClient)
	if !isAEAD(a.read.cipher) {
		pick(&a.read.mac, "client to server MAC", client.MACsClientServer, server.MACsClientServer)
	}
	if !isAEAD(a.write.cipher) {
		pick(&a.write.mac, "server to client MAC", client.MACsServerClient, server.MACsServerClient)
	}
	pick(&a.read.compression, "client to server compression", client.CompressionClientServer, server.CompressionClientServer)
	pick(&a.write.compression, "server to client compression", client.CompressionServerClient, server.CompressionServerClient)
	if err != nil {
		return nil, err
	}
	return a, nil
}
