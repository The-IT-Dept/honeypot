// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

// Package ssh is the server half of golang.org/x/crypto/ssh v0.62.0, changed until OpenSSH's own server is what it
// looks like from outside. Keys, signatures and message marshalling still come from the original package. The licence is
// in ../LICENSE.
//
// Removed: everything a client needs (dialling included), GSSAPI, multi-step authentication, and the algorithms
// OpenSSH 9.6 does not offer.
//
// Changed or added:
//   - the KEXINIT lists, their order and the padding are those of OpenSSH 9.6p1 on Ubuntu 24.04, and everything offered
//     is implemented: sntrup761x25519, group18, UMAC-64 and UMAC-128, hmac-sha1-etm and zlib@openssh.com;
//   - group exchange hands out the groups of that system's /etc/ssh/moduli, a random one of the size asked for;
//   - a bad identification line, messages out of place, unknown ones, any number of service requests, EXT_INFO and the
//     order of authentication methods are answered as OpenSSH does, and publickey-hostbound works;
//   - until login the server reads one packet, answers it and only then reads the next, so answers keep their order;
//   - goroutines are started by a function the caller gives, and a panic on a connection closes only that connection;
//   - more limits: channels, key exchanges, small writes that pile up unread, and inflated bytes.
package ssh
