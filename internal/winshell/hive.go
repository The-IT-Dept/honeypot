package winshell

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/des" //nolint:gosec // it is what Windows wraps its hashes in
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// A saved hive is opened on somebody else's computer, by tools that want the account hashes in it. So it is a real one,
// and the hashes are those of the passwords that lie about on this machine, encrypted as Windows does: whoever cracks
// or passes one comes back with it.

// hiveKey is a key on its way to a hive file.
type hiveKey struct {
	name, class string
	values      []hiveValue
	subs        []*hiveKey
}

type hiveValue struct {
	name string
	kind uint32
	data []byte
}

// at returns the key below k with a path, making it.
func (k *hiveKey) at(path string) *hiveKey {
	for _, n := range strings.Split(path, `\`) {
		i := slices.IndexFunc(k.subs, func(s *hiveKey) bool { return strings.EqualFold(s.name, n) })
		if i < 0 {
			i = len(k.subs)
			k.subs = append(k.subs, &hiveKey{name: n})
		}
		k = k.subs[i]
	}
	return k
}

func (k *hiveKey) set(name string, kind uint32, data []byte) {
	k.values = append(k.values, hiveValue{name, kind, data})
}

// kinds are the types of values by number.
var kinds = []string{"REG_NONE", "REG_SZ", "REG_EXPAND_SZ", "REG_BINARY", "REG_DWORD", "REG_DWORD_BIG_ENDIAN", "REG_LINK", "REG_MULTI_SZ", "REG_RESOURCE_LIST", "REG_FULL_RESOURCE_DESCRIPTOR", "REG_RESOURCE_REQUIREMENTS_LIST", "REG_QWORD"}

// bytes is a value as the registry holds it.
func (v regValue) bytes() (kind uint32, b []byte) {
	kind = uint32(max(0, slices.Index(kinds, v.kind))) //nolint:gosec // below 12
	switch kind {
	case 4:
		n, _ := strconv.ParseUint(v.data, 0, 32)
		return kind, binary.LittleEndian.AppendUint32(nil, uint32(n)) //nolint:gosec // 32 bits
	case 11:
		n, _ := strconv.ParseUint(v.data, 0, 64)
		return kind, binary.LittleEndian.AppendUint64(nil, n)
	case 1, 2, 6:
		return kind, append(utf16bytes(v.data), 0, 0)
	case 7:
		return kind, append(utf16bytes(strings.ReplaceAll(v.data, `\0`, "\x00")), 0, 0, 0, 0)
	}
	b, _ = hex.DecodeString(v.data)
	return kind, b
}

// valueOf is the reverse of bytes.
func valueOf(name string, kind uint32, b []byte) regValue {
	v := regValue{name: name, kind: "REG_NONE"}
	if int(kind) < len(kinds) {
		v.kind = kinds[kind]
	}
	switch kind {
	case 4:
		v.data = fmt.Sprintf("0x%x", binary.LittleEndian.Uint32(append(bytes.Clone(b), 0, 0, 0, 0)))
	case 11:
		v.data = fmt.Sprintf("0x%x", binary.LittleEndian.Uint64(append(bytes.Clone(b), make([]byte, 8)...)))
	case 1, 2, 6:
		v.data = strings.TrimRight(utf16le(b), "\x00")
	case 7:
		v.data = strings.ReplaceAll(strings.TrimRight(utf16le(b), "\x00"), "\x00", `\0`)
	default:
		v.data = hex.EncodeToString(b)
	}
	return v
}

func utf16bytes(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

// hiveFile lays the cells of a hive out in blocks of 4 KiB, which none of them crosses.
type hiveFile struct {
	b    []byte
	end  int // of the block that is being filled
	sk   uint32
	when uint64
}

const none = 0xffffffff

func (h *hiveFile) block(n int) {
	h.fill()
	at := len(h.b)
	n = (n + 32 + 4095) &^ 4095
	h.b = append(h.b, make([]byte, 32)...)
	copy(h.b[at:], "hbin")
	binary.LittleEndian.PutUint32(h.b[at+4:], uint32(at)) //nolint:gosec // a hive of ours is small
	binary.LittleEndian.PutUint32(h.b[at+8:], uint32(n))  //nolint:gosec // as above
	if at == 0 {
		binary.LittleEndian.PutUint64(h.b[at+20:], h.when)
	}
	h.end = at + n
}

// fill makes what is left of a block a free cell.
func (h *hiveFile) fill() {
	if left := h.end - len(h.b); left > 0 {
		c := make([]byte, left)
		binary.LittleEndian.PutUint32(c, uint32(left)) //nolint:gosec // as above
		h.b = append(h.b, c...)
	}
}

// cell stores data and returns its place.
func (h *hiveFile) cell(data []byte) uint32 {
	n := (len(data) + 4 + 7) &^ 7
	if len(h.b)+n > h.end {
		h.block(n)
	}
	at := len(h.b)
	h.b = binary.LittleEndian.AppendUint32(h.b, uint32(-n)) //nolint:gosec // negative: it is in use
	h.b = append(append(h.b, data...), make([]byte, n-4-len(data))...)
	return uint32(at) //nolint:gosec // as above
}

func (h *hiveFile) key(k *hiveKey, parent uint32) uint32 {
	le := binary.LittleEndian
	nk := make([]byte, 76, 76+len(k.name))
	copy(nk, "nk")
	nk[2] = 0x20 // the name is not UTF-16
	if parent == none {
		nk[2] = 0x2c
	}
	le.PutUint64(nk[4:], h.when)
	le.PutUint16(nk[72:], uint16(len(k.name))) //nolint:gosec // short
	at := h.cell(append(nk, k.name...))
	put := func(off int, v uint32) { le.PutUint32(h.b[int(at)+4+off:], v) }
	for _, off := range []int{28, 32, 40, 48} {
		put(off, none)
	}
	if parent != none {
		put(16, parent)
	}
	if h.sk == 0 {
		d := []byte{1, 0, 4, 0x80, 0x48, 0, 0, 0, 0x58, 0, 0, 0, 0, 0, 0, 0, 0x14, 0, 0, 0, 2, 0, 0x34, 0, 2, 0, 0, 0, 0, 2, 0x14, 0, 0x3f, 0, 0x0f, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0,
			0, 2, 0x18, 0, 0x3f, 0, 0x0f, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0, 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0, 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
		sk := make([]byte, 20)
		copy(sk, "sk")
		le.PutUint32(sk[12:], 1)
		le.PutUint32(sk[16:], uint32(len(d))) //nolint:gosec // as above
		h.sk = h.cell(append(sk, d...))
		le.PutUint32(h.b[h.sk+8:], h.sk)
		le.PutUint32(h.b[h.sk+12:], h.sk)
	}
	put(44, h.sk)
	if k.class != "" {
		put(48, h.cell(utf16bytes(k.class)))
		le.PutUint16(h.b[int(at)+4+74:], uint16(2*len(k.class))) //nolint:gosec // as above
	}
	if len(k.values) > 0 {
		var list []byte
		longName, longData := 0, 0
		for _, v := range k.values {
			vk := make([]byte, 20, 20+len(v.name))
			copy(vk, "vk")
			le.PutUint16(vk[2:], uint16(len(v.name))) //nolint:gosec // as above
			le.PutUint32(vk[4:], uint32(len(v.data))) //nolint:gosec // as above
			le.PutUint32(vk[12:], v.kind)
			if v.name != "" {
				vk[16] = 1
			}
			if len(v.data) <= 4 {
				le.PutUint32(vk[4:], uint32(len(v.data))|1<<31) //nolint:gosec // as above
				copy(vk[8:12], v.data)
			} else {
				le.PutUint32(vk[8:], h.cell(v.data[:min(len(v.data), 16344)]))
			}
			list = le.AppendUint32(list, h.cell(append(vk, v.name...)))
			longName, longData = max(longName, 2*len(v.name)), max(longData, len(v.data))
		}
		put(36, uint32(len(k.values))) //nolint:gosec // as above
		put(40, h.cell(list))
		put(60, uint32(longName)) //nolint:gosec // as above
		put(64, uint32(longData)) //nolint:gosec // as above
	}
	if len(k.subs) > 0 {
		sort.Slice(k.subs, func(i, j int) bool { return strings.ToUpper(k.subs[i].name) < strings.ToUpper(k.subs[j].name) })
		list := le.AppendUint16([]byte("lh"), uint16(len(k.subs))) //nolint:gosec // as above
		long := 0
		for _, s := range k.subs {
			var hash uint32
			for _, c := range []byte(strings.ToUpper(s.name)) {
				hash = hash*37 + uint32(c)
			}
			list = le.AppendUint32(le.AppendUint32(list, h.key(s, at)), hash)
			long = max(long, 2*len(s.name))
		}
		put(20, uint32(len(k.subs))) //nolint:gosec // as above
		put(28, h.cell(list))
		put(52, uint32(long)) //nolint:gosec // as above
	}
	return at
}

// file is the hive with its header.
func (k *hiveKey) file(name string, at time.Time) []byte {
	h := &hiveFile{when: ntlm.FileTime(at)}
	root := h.key(k, none)
	h.fill()
	le := binary.LittleEndian
	b := make([]byte, 4096, 4096+len(h.b))
	copy(b, "regf")
	b[4], b[8] = 1, 1
	le.PutUint64(b[12:], h.when)
	b[20], b[24], b[32] = 1, 5, 1
	le.PutUint32(b[36:], root)
	le.PutUint32(b[40:], uint32(len(h.b))) //nolint:gosec // as above
	b[44] = 1
	copy(b[48:112], utf16bytes(name))
	var sum uint32
	for i := 0; i < 508; i += 4 {
		sum ^= le.Uint32(b[i:])
	}
	le.PutUint32(b[508:], sum)
	return append(b, h.b...)
}

// saveKey is a key and all below it as a hive, or as the text of a .reg file. ok is false when there is none.
func (f *frame) saveKey(key string, asText bool) (b []byte, ok bool) {
	f.mark(key)
	low := strings.ToLower(key)
	var root *hiveKey
	for name, make := range map[string]func() *hiveKey{`sam`: f.samHive, `security`: f.securityHive} {
		if whole := strings.ToLower(hklm) + name; low == whole || strings.HasPrefix(low, whole+`\`) {
			f.sess.Tag("credential-theft")
			root = make()
			for _, n := range strings.FieldsFunc(low[len(whole):], func(r rune) bool { return r == '\\' }) {
				i := slices.IndexFunc(root.subs, func(s *hiveKey) bool { return strings.EqualFold(s.name, n) })
				if i < 0 {
					return nil, false
				}
				root = root.subs[i]
			}
		}
	}
	if root == nil {
		if low == strings.ToLower(hklm)+"system" {
			f.sess.Tag("credential-theft")
		}
		f.h.mu.Lock()
		root, ok = f.h.regTree(key, 0)
		f.h.mu.Unlock()
		if !ok {
			return nil, false
		}
	}
	if asText {
		return append([]byte{0xff, 0xfe}, utf16bytes(crlf("Windows Registry Editor Version 5.00\n\n"+root.text(key)))...), true
	}
	return root.file("", f.now()), true
}

// saveHive puts a saved hive on the disk. The two large ones are only as large as they should be.
func (f *frame) saveHive(key, file string, b []byte) bool {
	size := int64(len(b))
	if l := strings.ToLower(key); b[0] == 'r' && (l == strings.ToLower(hklm)+"system" || l == strings.ToLower(hklm)+"software") {
		size = int64(2600+f.m.Seed.Int("win/hive/"+l, 900)) * 4096
	}
	p, err := f.disk.writeSized(file, b, size)
	if err != nil {
		return false
	}
	f.log(event.Event{Kind: "registry.save", File: WinPath(p), Command: key, Size: size})
	return true
}

// regTree copies a key and all below it. The host's lock is held.
func (h *host) regTree(key string, depth int) (*hiveKey, bool) {
	n, ok := h.regFind(key)
	if !ok {
		return nil, false
	}
	k := &hiveKey{name: key[strings.LastIndexByte(key, '\\')+1:]}
	if b := h.reg[strings.ToLower(key)]; b != nil {
		k.class = b.class
	}
	for _, v := range n.values {
		kind, data := v.bytes()
		k.set(v.name, kind, data)
	}
	if depth >= 64 { // the way down to the end of each of a thousand long keys takes minutes
		return k, true
	}
	for _, s := range n.subs {
		if sub, ok := h.regTree(key+`\`+h.regName(key, s), depth+1); ok {
			if depth == 0 && strings.EqualFold(sub.name, "CurrentControlSet") { // only a link, which is not saved
				sub.name = "ControlSet001"
			}
			k.subs = append(k.subs, sub)
		}
	}
	return k, true
}

// text is a key in a .reg file.
func (k *hiveKey) text(path string) string {
	var b strings.Builder
	b.WriteString("[" + path + "]\n")
	for _, v := range k.values {
		n := strconv.Quote(v.name)
		if v.name == "" {
			n = "@"
		}
		switch v.kind {
		case 1:
			b.WriteString(n + `="` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(strings.TrimRight(utf16le(v.data), "\x00")) + "\"\n")
		case 4:
			fmt.Fprintf(&b, "%s=dword:%08x\n", n, binary.LittleEndian.Uint32(v.data))
		default:
			h := make([]string, len(v.data))
			for i, c := range v.data {
				h[i] = fmt.Sprintf("%02x", c)
			}
			kind := "hex"
			if v.kind != 3 {
				kind = fmt.Sprintf("hex(%x)", v.kind)
			}
			b.WriteString(n + "=" + kind + ":" + strings.Join(h, ",") + "\n")
		}
	}
	b.WriteString("\n")
	for _, s := range k.subs {
		if b.Len() < maxText {
			b.WriteString(s.text(path + `\` + s.name))
		}
	}
	return b.String()
}

// The rest are the two hives with secrets in them.

// bytesOf are n bytes that depend only on the seed.
func bytesOf(m *identity.Machine, label string, n int) []byte {
	var b []byte
	for i := 0; len(b) < n; i++ {
		x, _ := hex.DecodeString(m.Seed.Hex(fmt.Sprintf("win/hive/%s/%d", label, i), 64))
		b = append(b, x...)
	}
	return b[:n]
}

func cbc(key, iv, b []byte) []byte {
	c, err := aes.NewCipher(key)
	if err != nil {
		return nil
	}
	out := append(bytes.Clone(b), make([]byte, (16-len(b)%16)%16)...)
	cipher.NewCBCEncrypter(c, iv).CryptBlocks(out, out)
	return out
}

// samKey is the key of the hashes in the SAM, which is itself encrypted with the machine's.
func samKey(m *identity.Machine) []byte { return bytesOf(m, "sam", 16) }

// wrapHash encrypts an account's hash the way the SAM has it since Windows 10.
func wrapHash(m *identity.Machine, rid int, hash []byte) []byte {
	r := binary.LittleEndian.AppendUint32(nil, uint32(rid)) //nolint:gosec // small
	keys := [2][]byte{{r[0], r[1], r[2], r[3], r[0], r[1], r[2]}, {r[3], r[0], r[1], r[2], r[3], r[0], r[1]}}
	b := make([]byte, 16)
	for i, k := range keys {
		if c, err := des.NewCipher(ntlm.SpreadKey(k)); err == nil { //nolint:gosec // as above
			c.Encrypt(b[8*i:], hash[8*i:])
		}
	}
	salt := bytesOf(m, fmt.Sprint("salt/", rid), 16)
	out := append([]byte{1, 0, 2, 0, 16, 0, 0, 0}, salt...)
	return append(out, cbc(samKey(m), salt, append(b, bytes.Repeat([]byte{16}, 16)...))...)
}

// passwordOf is the password of an account as this source knows it: the one it got in with, one it set, or the one that
// lies about.
func (s *Shell) passwordOf(a *account) string {
	if p, ok := s.d.Access.Current(s.sess.Src.Addr(), strings.ToLower(a.name)); ok {
		return p
	}
	if a.password != "" {
		return a.password
	}
	return baitFor(s.m, a.name)
}

// baitFor is the password that lies about for an account, or "".
func baitFor(m *identity.Machine, user string) string {
	switch strings.ToLower(user) {
	case "administrator":
		return baitPassword(m, "admin")
	case renderUser(m):
		return baitPassword(m, "render")
	}
	return ""
}

// packSID is an identifier that begins with S-1-5 as bytes.
func packSID(s string) []byte {
	f := strings.Split(s, "-")[3:]
	b := []byte{1, byte(len(f)), 0, 0, 0, 0, 0, 5}
	for _, x := range f {
		n, _ := strconv.ParseUint(x, 10, 32)
		b = binary.LittleEndian.AppendUint32(b, uint32(n)) //nolint:gosec // 32 bits
	}
	return b
}

func (f *frame) samHive() *hiveKey {
	m, le := f.m, binary.LittleEndian
	root := &hiveKey{name: "SAM"}
	dom := root.at(`SAM\Domains\Account`)

	key, _ := bootKey(m)
	salt := bytesOf(m, "sam/salt", 16)
	fv := make([]byte, 104)
	fv[0] = 3
	made := ntlm.FileTime(installed(m))
	le.PutUint64(fv[8:], made)
	le.PutUint64(fv[16:], 1)
	forever := func(b []byte) { le.PutUint64(b, 1<<63) }
	forever(fv[24:])
	forever(fv[40:])
	const minutes = 60 * 10_000_000
	lock := int64(-10 * minutes)
	le.PutUint64(fv[48:], uint64(lock)) //nolint:gosec // negative: from now
	le.PutUint64(fv[56:], uint64(lock)) //nolint:gosec // as above
	le.PutUint32(fv[72:], 1002)
	fv[80] = 0
	fv[84] = 10 // tries before an account is locked
	fv[88] = 1
	fv[92] = 3
	secret := cbc(key, salt, append(samKey(m), bytes.Repeat([]byte{16}, 16)...))
	k0 := []byte{2, 0, 0, 0, 0x70, 0, 0, 0, 0x30, 0, 0, 0, 0x20, 0, 0, 0}
	k0 = append(append(k0, salt...), secret...)
	k0 = append(k0, make([]byte, 0x70-len(k0))...)
	dom.set("F", 3, append(fv, k0...))
	id := packSID(sid(m, "machine"))
	dom.set("V", 3, append(append(make([]byte, 0x178), id...)[:0x178+len(id):0x178+len(id)], []byte{}...))

	users := dom.at("Users")
	f.h.mu.Lock()
	var accounts []account
	for _, a := range f.h.accounts {
		if !a.domain {
			accounts = append(accounts, *a)
		}
	}
	f.h.mu.Unlock()
	slices.SortFunc(accounts, func(a, b account) int { return a.rid - b.rid })
	for i := range accounts {
		a := &accounts[i]
		u := users.at(fmt.Sprintf("%08X", a.rid))
		fv := make([]byte, 80)
		fv[0], fv[2] = 3, 1
		stamp := func(at int, t time.Time) {
			if !t.IsZero() {
				le.PutUint64(fv[at:], ntlm.FileTime(t))
			}
		}
		stamp(8, a.last)
		stamp(24, a.set)
		le.PutUint64(fv[32:], 1<<63-1)
		le.PutUint32(fv[48:], uint32(a.rid)) //nolint:gosec // small
		le.PutUint32(fv[52:], 513)
		fv[56] = 0x10
		if a.disabled {
			fv[56] = 0x15
		} else if a.rid == 500 {
			fv[56], fv[57] = 0x10, 2
		}
		le.PutUint16(fv[66:], uint16(a.logons(m))) //nolint:gosec // small
		u.set("F", 3, fv)

		// The strings and hashes come after a table that says where each is.
		table, data := make([]byte, 204), []byte{}
		add := func(entry int, b []byte) {
			le.PutUint32(table[12*entry:], uint32(len(data))) //nolint:gosec // short
			le.PutUint32(table[12*entry+4:], uint32(len(b)))  //nolint:gosec // short
			data = append(append(data, b...), make([]byte, -len(b)&3)...)
		}
		add(0, make([]byte, 0xbc))
		add(1, utf16bytes(a.name))
		add(2, utf16bytes(a.full))
		add(3, utf16bytes(a.comment))
		for e := 4; e < 13; e++ {
			add(e, nil)
		}
		empty := append([]byte{1, 0, 2, 0, 0, 0, 0, 0}, bytesOf(m, fmt.Sprint("lm/", a.rid), 16)...)
		add(13, empty)
		if p := f.passwordOf(a); p != "" || a.password != "" {
			add(14, wrapHash(m, a.rid, ntlm.NTHash(p)))
		} else {
			add(14, empty)
		}
		add(15, empty)
		add(16, empty)
		u.set("V", 3, append(table, data...))
		n := users.at(`Names\` + a.name)
		n.set("", uint32(a.rid), nil) //nolint:gosec // small: the number is the type of an empty value
	}

	aliases := root.at(`SAM\Domains\Builtin\Aliases`)
	for _, g := range groupNames {
		rid := g[1][strings.LastIndexByte(g[1], '-')+1:]
		n, _ := strconv.Atoi(rid)
		var members []byte
		count := uint32(0)
		for _, who := range f.members(g[0]) {
			if s := f.sidOf(who); s != "" {
				members = append(members, packSID(s)...)
				count++
			}
		}
		name := utf16bytes(g[0])
		c := make([]byte, 52)
		c[0], c[4] = byte(n), byte(n>>8)           //nolint:gosec // the two halves
		le.PutUint32(c, uint32(n))                 //nolint:gosec // small
		le.PutUint32(c[20:], uint32(len(name)))    //nolint:gosec // short
		le.PutUint32(c[28:], uint32(len(name)))    //nolint:gosec // short
		le.PutUint32(c[40:], uint32(len(name)))    //nolint:gosec // short
		le.PutUint32(c[44:], uint32(len(members))) //nolint:gosec // short
		le.PutUint32(c[48:], count)
		aliases.at(fmt.Sprintf("%08X", n)).set("C", 3, append(append(c, name...), members...))
	}
	return root
}

// sidOf is the identifier of an account or group by its name, or "".
func (f *frame) sidOf(who string) string {
	dom, name, ok := strings.Cut(who, `\`)
	if !ok {
		dom, name = "", who
	}
	switch {
	case strings.EqualFold(dom, "NT AUTHORITY"):
		for id, n := range named {
			if strings.EqualFold(n, name) {
				return id
			}
		}
		return ""
	case strings.EqualFold(dom, f.m.WinDomain):
		if rid := domainGroups[strings.ToLower(name)]; rid != 0 {
			return fmt.Sprintf("%s-%d", sid(f.m, "domain"), rid)
		}
	}
	domain := strings.EqualFold(dom, f.m.WinDomain)
	f.h.mu.Lock()
	defer f.h.mu.Unlock()
	for _, a := range f.h.accounts {
		if strings.EqualFold(a.name, name) && a.domain == domain {
			return fmt.Sprintf("%s-%d", sid(f.m, map[bool]string{true: "domain", false: "machine"}[domain]), a.rid)
		}
	}
	for _, g := range groupNames {
		if strings.EqualFold(g[0], name) {
			return g[1]
		}
	}
	return ""
}

// lsaSecret encrypts a secret of the security authority.
func lsaSecret(m *identity.Machine, label string, key, secret []byte) []byte {
	blob := binary.LittleEndian.AppendUint32(nil, uint32(len(secret))) //nolint:gosec // short
	blob = append(append(blob, make([]byte, 12)...), secret...)
	blob = append(blob, make([]byte, (16-len(blob)%16)%16)...)
	salt := bytesOf(m, "lsa/salt/"+label, 32)
	h := sha256.New()
	_, _ = h.Write(key)
	for range 1000 {
		_, _ = h.Write(salt)
	}
	c, err := aes.NewCipher(h.Sum(nil))
	if err != nil {
		return nil
	}
	for i := 0; i < len(blob); i += 16 { // no chaining
		c.Encrypt(blob[i:], blob[i:])
	}
	out := append([]byte{0, 0, 0, 1}, bytesOf(m, "lsa/id", 16)...)
	out = append(out, 3, 0, 0, 0, 0, 0, 0, 0)
	return append(append(out, salt...), blob...)
}

func (f *frame) securityHive() *hiveKey {
	m := f.m
	root := &hiveKey{name: "SECURITY"}
	pol := root.at("Policy")
	name := func(key, s string) {
		b := utf16bytes(s)
		v := binary.LittleEndian.AppendUint16(nil, uint16(len(b)))                                  //nolint:gosec // short
		v = append(append(binary.LittleEndian.AppendUint16(v, uint16(len(b)+2)), 8, 0, 0, 0), b...) //nolint:gosec // short
		pol.at(key).set("", 0, append(v, 0, 0))
	}
	pol.at("PolRevision").set("", 0, []byte{1, 0, 10, 0})
	name("PolAcDmN", m.WinHostname)
	pol.at("PolAcDmS").set("", 0, packSID(sid(m, "machine")))
	name("PolPrDmN", m.WinDomain)
	pol.at("PolPrDmS").set("", 0, packSID(sid(m, "domain")))
	name("PolDnDDN", Domain(m))

	boot, _ := bootKey(m)
	key := bytesOf(m, "lsa/key", 32)
	list := append(append(bytesOf(m, "lsa/list", 52), key...), bytesOf(m, "lsa/list2", 16)...)
	pol.at("PolEKList").set("", 0, lsaSecret(m, "list", boot, list))

	secrets := pol.at("Secrets")
	for _, s := range []struct {
		name string
		v    []byte
	}{
		{"$MACHINE.ACC", bytesOf(m, "machine.acc", 240)},
		{"DefaultPassword", utf16bytes(baitPassword(m, "render"))},
		{"DPAPI_SYSTEM", append([]byte{1, 0, 0, 0}, bytesOf(m, "dpapi", 40)...)},
		{"NL$KM", bytesOf(m, "nlkm", 64)},
	} {
		k := secrets.at(s.name)
		k.at("CurrVal").set("", 0, lsaSecret(m, s.name, key, s.v))
		k.at("CupdTime").set("", 0, binary.LittleEndian.AppendUint64(nil, ntlm.FileTime(installed(m).Add(2*time.Hour))))
	}
	cache := root.at("Cache")
	cache.set("NL$Control", 3, []byte{4, 0, 1, 0, 10, 0, 0, 0})
	for i := 1; i <= 10; i++ {
		cache.set(fmt.Sprintf("NL$%d", i), 3, make([]byte, 168))
	}
	return root
}
