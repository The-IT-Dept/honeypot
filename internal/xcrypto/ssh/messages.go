// Copyright 2011 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"encoding/binary"
	"fmt"
	"io"
	"math/big"

	gossh "golang.org/x/crypto/ssh"
)

// Message numbers.
const (
	msgDisconnect           = 1
	msgIgnore               = 2
	msgUnimplemented        = 3
	msgDebug                = 4
	msgServiceRequest       = 5
	msgExtInfo              = 7
	msgKexInit              = 20
	msgNewKeys              = 21
	msgKexInitial           = 30 // the client's first in most methods
	msgKexDHGexInit         = 32
	msgKexDHGexRequest      = 34
	msgUserAuthRequest      = 50
	msgUserAuthSuccess      = 52
	msgUserAuthBanner       = 53
	msgUserAuthInfoResponse = 61
	msgGSSAPIComplete       = 63
	msgGlobalRequest        = 80
	msgRequestSuccess       = 81
	msgRequestFailure       = 82
	msgChannelOpen          = 90
	msgChannelOpenConfirm   = 91
	msgChannelOpenFailure   = 92
	msgChannelWindowAdjust  = 93
	msgChannelData          = 94
	msgChannelExtendedData  = 95
	msgChannelEOF           = 96
	msgChannelClose         = 97
	msgChannelRequest       = 98
	msgChannelSuccess       = 99
	msgChannelFailure       = 100
	msgPing                 = 192
	msgPong                 = 193
)

// These structures mirror the wire format; gossh.Marshal and Unmarshal read their tags.

type userAuthBannerMsg struct {
	Message  string `sshtype:"53"`
	Language string
}

type disconnectMsg struct {
	Reason   uint32 `sshtype:"1"`
	Message  string
	Language string
}

func (d *disconnectMsg) Error() string {
	return fmt.Sprintf("ssh: disconnect, reason %d: %q", d.Reason, d.Message)
}

type debugMsg struct {
	Display  bool `sshtype:"4"`
	Message  string
	Language string
}

type unimplementedMsg struct {
	Seq uint32 `sshtype:"3"`
}

type kexInitMsg struct {
	Cookie                  [16]byte `sshtype:"20"`
	KexAlgos                []string
	ServerHostKeyAlgos      []string
	CiphersClientServer     []string
	CiphersServerClient     []string
	MACsClientServer        []string
	MACsServerClient        []string
	CompressionClientServer []string
	CompressionServerClient []string
	LanguagesClientServer   []string
	LanguagesServerClient   []string
	FirstKexFollows         bool
	Reserved                uint32
}

type kexDHInitMsg struct {
	X *big.Int `sshtype:"30"`
}

type kexDHReplyMsg struct {
	HostKey   []byte `sshtype:"31"`
	Y         *big.Int
	Signature []byte
}

type kexECDHInitMsg struct {
	ClientPubKey []byte `sshtype:"30"`
}

type kexECDHReplyMsg struct {
	HostKey         []byte `sshtype:"31"`
	EphemeralPubKey []byte
	Signature       []byte
}

type kexDHGexRequestMsg struct {
	MinBits       uint32 `sshtype:"34"`
	PreferredBits uint32
	MaxBits       uint32
}

type kexDHGexGroupMsg struct {
	P *big.Int `sshtype:"31"`
	G *big.Int
}

type kexDHGexInitMsg struct {
	X *big.Int `sshtype:"32"`
}

type kexDHGexReplyMsg struct {
	HostKey   []byte `sshtype:"33"`
	Y         *big.Int
	Signature []byte
}

type serviceRequestMsg struct {
	Service string `sshtype:"5"`
}

type serviceAcceptMsg struct {
	Service string `sshtype:"6"`
}

type extInfoMsg struct {
	NumExtensions uint32 `sshtype:"7"`
	Payload       []byte `ssh:"rest"`
}

type userAuthRequestMsg struct {
	User    string `sshtype:"50"`
	Service string
	Method  string
	Payload []byte `ssh:"rest"`
}

type userAuthFailureMsg struct {
	Methods        []string `sshtype:"51"`
	PartialSuccess bool
}

type userAuthInfoRequestMsg struct {
	Name        string `sshtype:"60"`
	Instruction string
	Language    string
	NumPrompts  uint32
	Prompts     []byte `ssh:"rest"`
}

type userAuthPubKeyOkMsg struct {
	Algo   string `sshtype:"60"`
	PubKey []byte
}

type globalRequestMsg struct {
	Type      string `sshtype:"80"`
	WantReply bool
	Data      []byte `ssh:"rest"`
}

type globalRequestSuccessMsg struct {
	Data []byte `ssh:"rest" sshtype:"81"`
}

type globalRequestFailureMsg struct {
	Data []byte `ssh:"rest" sshtype:"82"`
}

type channelOpenMsg struct {
	ChanType         string `sshtype:"90"`
	PeersID          uint32
	PeersWindow      uint32
	MaxPacketSize    uint32
	TypeSpecificData []byte `ssh:"rest"`
}

type channelOpenConfirmMsg struct {
	PeersID       uint32 `sshtype:"91"`
	MyID          uint32
	MyWindow      uint32
	MaxPacketSize uint32
}

type channelOpenFailureMsg struct {
	PeersID  uint32 `sshtype:"92"`
	Reason   RejectionReason
	Message  string
	Language string
}

type windowAdjustMsg struct {
	PeersID         uint32 `sshtype:"93"`
	AdditionalBytes uint32
}

type channelEOFMsg struct {
	PeersID uint32 `sshtype:"96"`
}

type channelCloseMsg struct {
	PeersID uint32 `sshtype:"97"`
}

type channelRequestMsg struct {
	PeersID             uint32 `sshtype:"98"`
	Request             string
	WantReply           bool
	RequestSpecificData []byte `ssh:"rest"`
}

type channelRequestSuccessMsg struct {
	PeersID uint32 `sshtype:"99"`
}

type channelRequestFailureMsg struct {
	PeersID uint32 `sshtype:"100"`
}

type pingMsg struct {
	Data string `sshtype:"192"`
}

type pongMsg struct {
	Data string `sshtype:"193"`
}

func parseError(tag byte) error { return fmt.Errorf("ssh: parse error in message type %d", tag) }

func unexpected(want, got byte) error {
	return fmt.Errorf("ssh: unexpected message type %d (expected %d)", got, want)
}

func parseString(in []byte) (out, rest []byte, ok bool) {
	if len(in) < 4 {
		return nil, nil, false
	}
	n := binary.BigEndian.Uint32(in)
	in = in[4:]
	if uint64(len(in)) < uint64(n) {
		return nil, nil, false
	}
	return in[:n], in[n:], true
}

func parseUint32(in []byte) (n uint32, rest []byte, ok bool) {
	if len(in) < 4 {
		return 0, nil, false
	}
	return binary.BigEndian.Uint32(in), in[4:], true
}

func appendString(buf []byte, s string) []byte {
	return append(binary.BigEndian.AppendUint32(buf, uint32(len(s))), s...)
}

// writeString and writeInt add a string or an mpint to a hash.
func writeString(w io.Writer, s []byte) {
	_, _ = w.Write(binary.BigEndian.AppendUint32(nil, uint32(len(s))))
	_, _ = w.Write(s)
}

func mpint(n *big.Int) []byte { return gossh.Marshal(struct{ N *big.Int }{n}) }

func writeInt(w io.Writer, n *big.Int) { _, _ = w.Write(mpint(n)) }
