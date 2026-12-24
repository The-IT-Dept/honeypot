// Package capture keeps what attackers leave behind: files they upload, and files they build with commands. The remote
// login services share it.
package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io/fs"
	"path"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Watch finds the files a source has written since the login.
type Watch struct {
	d    svc.Deps
	sess *svc.Session
	over *vfs.Overlay
	base *vfs.FS // the machine as nobody has touched it
	src  string

	mu    sync.Mutex
	known map[string]*vfs.Node
}

// Start remembers the files as they are now. Call it after the login has made the account (shell.Account).
func Start(d svc.Deps, sess *svc.Session) *Watch {
	src := shell.HomeKey(sess.Src.Addr())
	w := &Watch{d: d, sess: sess, over: d.Homes.For(src), base: d.Homes.For("base").As(0, 0), src: src,
		known: map[string]*vfs.Node{}}
	for _, i := range w.over.Own() {
		w.known[i.Path] = i.Node
	}
	return w
}

// maxFiles is how many files one look records. The rest are found by the next.
const maxFiles = 256

// Sweep records and keeps files that are new or changed. Look after each command: many loaders delete a program as soon
// as they have started it.
func (w *Watch) Sweep() {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, i := range w.over.Own() {
		if w.known[i.Path] == i.Node { // nodes are replaced, never changed
			continue
		}
		if n == maxFiles {
			return
		}
		w.known[i.Path] = i.Node
		if !i.Mode.IsRegular() || len(i.Data) == 0 || path.Base(i.Path) == ".bash_history" || w.ours(i) {
			continue
		}
		sum := sha256.Sum256(i.Data)
		if !seen.add(w.src + "\x00" + i.Path + "\x00" + string(sum[:])) {
			continue
		}
		n++
		w.log(i.Path, i.Data, int64(len(i.Data)), "", "command")
	}
}

// ours reports whether a file has the machine's own content: it was only given a mode, or it is a copy of a program,
// which loaders make to see whether they can write.
func (w *Watch) ours(i vfs.Info) bool {
	same := func(b vfs.Info) bool { return len(b.Data) == len(i.Data) && bytes.Equal(b.Data, i.Data) }
	if b, err := w.base.Lstat(i.Path); err == nil && same(b) {
		return true
	}
	if !bytes.HasPrefix(i.Data, []byte("\x7fELF")) {
		return false
	}
	for _, d := range []string{"/bin", "/usr/bin", "/usr/sbin", "/system/bin", "/system/xbin"} {
		l, _ := w.base.ReadDir(d)
		if slices.ContainsFunc(l, same) {
			return true
		}
	}
	return false
}

func (w *Watch) log(name string, data []byte, size int64, sum, via string) {
	stored, saved := w.d.Quarantine.Put(data)
	if sum == "" {
		sum = stored
	}
	w.sess.Log(event.Event{Kind: event.FileUpload, File: name, SHA256: sum, Size: size,
		Data: map[string]any{"via": via, "saved": saved && stored == sum}})
}

// Uploaded puts a finished upload in the file system and records it once.
func (w *Watch) Uploaded(f *vfs.FS, name string, b *Buffer, mode fs.FileMode, via string) error {
	sum, size := b.Sum()
	data := b.Bytes()
	err := f.WriteFile(name, data, mode)
	if r, rerr := f.Resolve(name); rerr == nil {
		name = r
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if i, serr := f.Stat(name); serr == nil {
		w.known[i.Path] = i.Node
	}
	h := sha256.Sum256(data)
	seen.add(w.src + "\x00" + name + "\x00" + string(h[:]))
	w.log(name, data, size, sum, via)
	return err
}

// recent remembers what has been recorded, for all sessions together: one source often holds many at once, and each of
// them sees the others' files.
type recent struct {
	mu sync.Mutex
	m  map[[32]byte]struct{}
}

var seen = recent{m: map[[32]byte]struct{}{}}

func (r *recent) add(key string) bool {
	k := sha256.Sum256([]byte(key))
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, had := r.m[k]; had {
		return false
	}
	if len(r.m) >= 20_000 {
		clear(r.m)
	}
	r.m[k] = struct{}{}
	return true
}

// All uploads in progress together may hold maxHeld bytes. Past that they are only hashed.
const maxHeld = 256 << 20

var held atomic.Int64

// Buffer receives a file. It keeps what fits a source's file system, and hashes the rest as it goes by. Pieces may come
// slightly out of order, and from several goroutines.
type Buffer struct {
	mu      sync.Mutex
	data    []byte
	full    bool
	hash    hash.Hash
	next    int64            // everything before this is in the hash
	late    map[int64][]byte // pieces that came early
	size    int64
	written int64
	patched bool // written out of order in a way the running hash cannot follow
}

// NewBuffer returns an empty buffer. Close it when done.
func NewBuffer() *Buffer { return &Buffer{hash: sha256.New(), late: map[int64][]byte{}} }

const (
	maxGap  = 1 << 20 // the most that is filled with zeros to reach a piece
	maxLate = 16      // pieces held back; each is at most a packet
)

// Load starts the buffer with what a file already holds.
func (b *Buffer) Load(p []byte) { _, _ = b.WriteAt(p, 0) }

// Write appends.
func (b *Buffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	at := b.size
	b.mu.Unlock()
	return b.WriteAt(p, at)
}

// WriteAt never fails: a full disk would only tell the attacker to stop sending.
func (b *Buffer) WriteAt(p []byte, off int64) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if off < 0 || off > 1<<50 || len(p) == 0 {
		return len(p), nil
	}
	b.written += int64(len(p))
	b.keep(p, off)
	b.size = max(b.size, off+int64(len(p)))
	switch {
	case off == b.next:
		b.hash.Write(p)
		b.next += int64(len(p))
		for l := b.late[b.next]; l != nil; l = b.late[b.next] {
			delete(b.late, b.next)
			b.hash.Write(l)
			b.next += int64(len(l))
		}
	case off > b.next && len(b.late) < maxLate && len(p) <= 256<<10:
		b.late[off] = bytes.Clone(p)
	default:
		b.patched = true
	}
	return len(p), nil
}

func (b *Buffer) keep(p []byte, off int64) {
	end := off + int64(len(p))
	have := int64(len(b.data))
	if b.full && end > have {
		return
	}
	if grow := end - have; grow > 0 {
		if end > vfs.DefaultLimits.Bytes || off-have > maxGap {
			b.full = true
			return
		}
		if held.Add(grow) > maxHeld {
			held.Add(-grow)
			b.full = true
			return
		}
		b.data = append(b.data, make([]byte, grow)...)
	}
	copy(b.data[off:], p)
}

// Truncate cuts or, within reason, extends what is kept.
func (b *Buffer) Truncate(n int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if n < 0 || n == b.size {
		return
	}
	if n < int64(len(b.data)) {
		held.Add(n - int64(len(b.data)))
		b.data = b.data[:n]
	} else {
		b.keep([]byte{0}, n-1)
	}
	b.size, b.patched = n, true
}

// Bytes is what was kept, which the caller must not change.
func (b *Buffer) Bytes() []byte { b.mu.Lock(); defer b.mu.Unlock(); return b.data }

// Sum returns the SHA-256 of everything that was sent, and its size. If the pieces came in an order that rules that out,
// it is the hash of what was kept.
func (b *Buffer) Sum() (sum string, size int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.patched || b.next != b.size {
		h := sha256.Sum256(b.data)
		return hex.EncodeToString(h[:]), b.size
	}
	return hex.EncodeToString(b.hash.Sum(nil)), b.size
}

// ReadAt reads back what was kept.
func (b *Buffer) ReadAt(p []byte, off int64) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.NewReader(b.data).ReadAt(p, off)
}

// Close gives the memory back.
func (b *Buffer) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	held.Add(-int64(len(b.data)))
	b.data, b.late, b.full = nil, map[int64][]byte{}, true
}

// IPCheck answers an HTTP request to one of the services attackers ask for their own address, which is how they test
// that a proxy works. ok is false for any other request.
func IPCheck(host, target, ip string) (body string, ok bool) {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	p, _, _ := strings.Cut(target, "?")
	json := strings.Contains(target, "json")
	switch host {
	case "api.ipify.org", "api4.ipify.org", "ipify.org", "ident.me", "v4.ident.me", "ip.sb", "api.ip.sb", "ipecho.net", "wtfismyip.com":
	case "ifconfig.me", "ifconfig.co", "ifconfig.io", "icanhazip.com", "ipv4.icanhazip.com", "checkip.amazonaws.com",
		"myexternalip.com", "whatismyip.akamai.com":
		ip += "\n"
	case "ipinfo.io", "www.ipinfo.io", "httpbin.org", "ip-api.com":
		json = p != "/ip" || host == "httpbin.org"
	default:
		return "", false
	}
	ip2 := strings.TrimSpace(ip)
	switch {
	case !json:
		return ip, true
	case host == "httpbin.org":
		return "{\n  \"origin\": \"" + ip2 + "\"\n}\n", true
	case host == "ip-api.com":
		return `{"status":"success","query":"` + ip2 + `"}`, true
	}
	return `{"ip":"` + ip2 + `"}`, true
}
