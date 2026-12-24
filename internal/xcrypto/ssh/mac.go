// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // OpenSSH offers hmac-sha1, so this must too
	"crypto/sha256"
	"crypto/sha512"
	"hash"
)

type macMode struct {
	keySize int
	etm     bool // the MAC covers the encrypted packet
	new     func(key []byte) hash.Hash
}

func hmacOf(h func() hash.Hash) func([]byte) hash.Hash {
	return func(key []byte) hash.Hash { return hmac.New(h, key) }
}

func umacOf(size int) func([]byte) hash.Hash {
	return func(key []byte) hash.Hash { return newUMAC(key, size) }
}

var macModes = map[string]*macMode{
	"umac-64-etm@openssh.com":       {16, true, umacOf(8)},
	"umac-128-etm@openssh.com":      {16, true, umacOf(16)},
	"hmac-sha2-256-etm@openssh.com": {32, true, hmacOf(sha256.New)},
	"hmac-sha2-512-etm@openssh.com": {64, true, hmacOf(sha512.New)},
	"hmac-sha1-etm@openssh.com":     {20, true, hmacOf(sha1.New)},
	"umac-64@openssh.com":           {16, false, umacOf(8)},
	"umac-128@openssh.com":          {16, false, umacOf(16)},
	"hmac-sha2-256":                 {32, false, hmacOf(sha256.New)},
	"hmac-sha2-512":                 {64, false, hmacOf(sha512.New)},
	"hmac-sha1":                     {20, false, hmacOf(sha1.New)},
}
