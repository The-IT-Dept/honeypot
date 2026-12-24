// Package capture keeps what attackers leave behind: files they upload, and files they build with commands. The remote
// login services share it.
package capture

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"io/fs"
	"strings"
	"sync"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// Watch records the files a session uploads. Those that commands make are recorded by the shell.
type Watch struct {
	d    svc.Deps
	sess *svc.Session
}

// Start makes one.
func Start(d svc.Deps, sess *svc.Session) *Watch { return &Watch{d, sess} }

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
	w.log(name, data, size, sum, via)
	return err
}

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
	hold    *budget.Hold
}

// NewBuffer returns an empty buffer, whose memory is charged to the holding of ctx: past that, what comes is only
// hashed. Close it when done.
func NewBuffer(ctx context.Context) *Buffer {
	return &Buffer{hash: sha256.New(), late: map[int64][]byte{}, hold: budget.From(ctx)}
}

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
		if b.hold.Charge(grow) != nil {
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
		b.hold.Release(int64(len(b.data)) - n)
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
	b.hold.Release(int64(len(b.data)))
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
