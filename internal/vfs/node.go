package vfs

import (
	"bytes"
	"hash/fnv"
	"io"
	"io/fs"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Node is one file, directory or symlink. Nodes are immutable once in a tree: change one by replacing it.
type Node struct {
	Mode   fs.FileMode // permission bits, setuid/setgid/sticky, and fs.ModeDir, ModeSymlink, ModeDevice, …
	UID    int
	GID    int
	MTime  time.Time
	Data   []byte
	Target string                        // of a symlink; of a device, its "major, minor"
	Gen    func(now time.Time) []byte    // content made when read: /proc/uptime and the like
	Wrote  func(now time.Time) time.Time // when a Measured file was last added to, instead of MTime
	// Slow reports whether Gen has something to make first that takes long, once, and is then there for everybody, as a
	// key is. Whoever reads the file meanwhile only waits: see FS.Idle.
	Slow func() bool
	// Again makes the content instead of Gen once the machine has been started again, at boot, after it went down.
	Again func(down, boot, now time.Time) []byte
	// Size is a pretend size for a file too big to hold (model weights), which Data only begins and Tail ends. 0 means
	// that Data is all of it. Measured is for a Gen file outside /proc, a log, that is as long as what Gen makes.
	Size int64
	// Weight is what Gen keeps in memory for a file that Grow adds to, about: it counts as content.
	Weight int64
	Rest   Rest   // what a file with a Size holds between Data and Tail
	Tail   []byte // what was added to the end of a file with a Size
	Body   *Body  // makes what is between Data and Tail, instead of Rest; it is as long as the file without its Tail, or longer
	Attr   Attr
	Ino    uint64 // given by Freeze, or by the overlay that makes the file
	// Access, change and creation times. Zero means the same as MTime.
	ATime, CTime, BTime time.Time
	derived             bool          // see Overlay.Derive
	length              func() int64  // of a Measured file, made when somebody asks: names alone cost nothing
	used                *atomic.Int64 // of the array under Data, when there may be room after it; see grow
}

// Measured is the Size of a Gen file that reports the length of its content.
const Measured = -1

// Rest says what the part of a file that is not held looks like.
type Rest uint8

// The kinds of Rest.
const (
	Made  Rest = iota // bytes that look like a program or packed data, the same ones at every read and in every copy
	Zeros             // zeros that take up room on the disk: fallocate, dd if=/dev/zero
	Hole              // zeros that do not: truncate, dd seek=
)

// Attr is a file's ext4 attributes, numbered as in the letters "suSDiad…" of lsattr. The file system obeys the two
// below and only remembers the others.
type Attr uint32

// The attributes that forbid something, even to root.
const (
	Immutable  Attr = 1 << 4
	AppendOnly Attr = 1 << 5
)

// Len is the size the file reports, wherever it is. Info.Len knows better, because sizes in /proc and /dev/shm are odd.
func (n *Node) Len() int64 {
	switch {
	case n.Mode.IsDir():
		return 4096
	case n.Mode&fs.ModeSymlink != 0:
		return int64(len(n.Target))
	case n.Size > 0:
		return n.Size
	case n.Size == Measured && n.length != nil:
		return n.length()
	}
	return int64(len(n.Data))
}

// Device returns a device's major and minor numbers. ok is false when nobody has said what they are.
func (n *Node) Device() (major, minor int, ok bool) {
	a, b, _ := strings.Cut(n.Target, ",")
	major, e1 := strconv.Atoi(strings.TrimSpace(a))
	minor, e2 := strconv.Atoi(strings.TrimSpace(b))
	return major, minor, n.Mode&fs.ModeDevice != 0 && e1 == nil && e2 == nil
}

func device(major, minor int) string { return strconv.Itoa(major) + ", " + strconv.Itoa(minor) }

func or(t, d time.Time) time.Time {
	if t.IsZero() {
		return d
	}
	return t
}

// Accessed, Changed and Born are the times stat shows besides MTime.
func (n *Node) Accessed() time.Time { return or(n.ATime, n.MTime) }

// Changed is the ctime, which touch cannot set.
func (n *Node) Changed() time.Time { return or(n.CTime, n.MTime) }

// Born is when the file was created.
func (n *Node) Born() time.Time { return or(n.BTime, n.MTime) }

// Info is a Node with its name.
type Info struct {
	Name string
	Path string
	*Node
	size int64 // of a directory
}

// Len is the size ls shows.
func (i Info) Len() int64 {
	switch in := Mount(i.Path); {
	case i.Mode&fs.ModeSymlink != 0 && in != "/proc":
	case in == "/proc", i.Mode&(fs.ModeDevice|fs.ModeSocket|fs.ModeNamedPipe) != 0:
		return 0
	case in == "/sys":
		if i.Mode.IsDir() || strings.HasPrefix(i.Path, "/sys/fs/cgroup/") {
			return 0
		}
		return 4096
	case i.Mode.IsDir() && i.size > 0:
		return i.size
	}
	return i.Node.Len()
}

// Blocks is the room the file takes, in units of 512 bytes, as stat counts it.
func (i Info) Blocks() int64 {
	in := Mount(i.Path)
	switch {
	case in == "/proc" || in == "/sys" || !i.Mode.IsRegular() && !i.Mode.IsDir() || i.Mode.IsDir() && memory(in):
		return 0 // a short symlink is kept in its inode
	case i.Rest == Hole && i.Size > 0:
		return (int64(len(i.Data)+len(i.Tail)) + 4095) / 4096 * 8
	}
	return (i.Len() + 4095) / 4096 * 8
}

// mounts are the file systems of the pretend machine that matter here, inner ones first.
var mounts = []string{"/proc", "/sys", "/dev/shm", "/dev/pts", "/dev", "/run/lock", "/run", "/boot/efi", "/raid"}

// Mount returns where the file system that holds a clean path is mounted.
func Mount(p string) string {
	for _, m := range mounts {
		if p == m || strings.HasPrefix(p, m) && p[len(m)] == '/' {
			return m
		}
	}
	return "/"
}

// memory reports whether a mount is a tmpfs or something like it.
func memory(mount string) bool {
	return strings.HasPrefix(mount, "/dev") || strings.HasPrefix(mount, "/run")
}

// File reads a file's content without holding all of it. It needs no closing.
type File struct {
	Info
	head []byte
	key  uint64 // picks the Made bytes
	mark uint64 // of whoever reads
	own  bool   // see Own
	size int64
	pos  int64
}

var _ interface {
	io.ReadSeeker
	io.ReaderAt
} = (*File)(nil)

// Reader reads a regular file that is in no tree.
func (n *Node) Reader() *File { return newFile(Info{Node: n}, time.Time{}) }

func newFile(i Info, now time.Time) *File {
	if i.Gen != nil {
		return fileOf(i, i.Gen(now))
	}
	return fileOf(i, i.Data)
}

// fileOf is a file that begins with head.
func fileOf(i Info, head []byte) *File {
	f := &File{Info: i, head: head}
	f.size = int64(len(f.head))
	if i.Size > 0 {
		f.size = i.Size
		f.head = f.head[:min(int64(len(f.head)), i.Size)]
		h := fnv.New64a() // of what a copy keeps, so that a copy reads the same
		_, _ = h.Write(f.head[:min(len(f.head), 4096)])
		f.key = mix(h.Sum64() ^ uint64(i.Size-int64(len(i.Tail))))
	}
	f.head = slices.Clip(f.head) // what a reader appends must not land in the room that grow keeps
	return f
}

// Mark is what tells the reader's copy from those of others, 0 if nothing does.
func (f *File) Mark() uint64 {
	if f.Body == nil || !f.Body.marked() {
		return 0
	}
	return f.mark
}

// Own reports whether there was no file here before the visitor came.
func (f *File) Own() bool { return f.own }

// Sized is a file that WriteSized would make, to be read without being written.
func Sized(head []byte, size int64) *File {
	return newFile(Info{Node: &Node{Data: head, Size: size, Rest: Made}}, time.Time{})
}

// Size is how much there is to read, which for a file in /proc is more than its Len.
func (f *File) Size() int64 { return f.size }

// Read implements io.Reader.
func (f *File) Read(b []byte) (int, error) {
	n, err := f.ReadAt(b, f.pos)
	f.pos += int64(n)
	if n > 0 {
		err = nil
	}
	return n, err
}

// Seek implements io.Seeker.
func (f *File) Seek(off int64, from int) (int64, error) {
	switch from {
	case io.SeekCurrent:
		off += f.pos
	case io.SeekEnd:
		off += f.size
	}
	if off < 0 {
		return 0, syscall.EINVAL
	}
	f.pos = off
	return off, nil
}

// ReadAt implements io.ReaderAt.
func (f *File) ReadAt(b []byte, off int64) (int, error) {
	if off < 0 {
		return 0, syscall.EINVAL
	}
	done := 0
	tail := f.size - int64(len(f.Tail))
	for done < len(b) && off < f.size {
		n := 0
		switch {
		case off < int64(len(f.head)):
			n = copy(b[done:], f.head[off:])
		case off >= tail && f.Node.Size > 0:
			n = copy(b[done:], f.Tail[off-tail:])
		default:
			n = int(min(int64(len(b)-done), tail-off))
			f.rest(b[done:done+n], off)
		}
		done += n
		off += int64(n)
	}
	if done < len(b) {
		return done, io.EOF
	}
	return done, nil
}

func (f *File) rest(b []byte, off int64) {
	switch {
	case f.Body != nil:
		f.Body.fill(b, off, f.mark)
	case f.Rest != Made:
		clear(b)
	default:
		made(f.key).Fill(b, off, 0)
	}
}

// mix is the output step of SplitMix64: it turns neighbouring numbers into unrelated ones.
func mix(x uint64) uint64 {
	x += 0x9e3779b97f4a7c15
	x = (x ^ x>>30) * 0xbf58476d1ce4e5b9
	x = (x ^ x>>27) * 0x94d049bb133111eb
	return x ^ x>>31
}

// Same reports whether two regular files hold the same bytes, as a copy of a program does however it was made. Files
// made when read are the same only as themselves.
func Same(a, b *Node) bool {
	switch {
	case a == b:
		return true
	case a.Gen != nil || b.Gen != nil || !a.Mode.IsRegular() || !b.Mode.IsRegular() || a.Len() != b.Len():
		return false
	case a.Size == 0 && b.Size == 0:
		return bytes.Equal(a.Data, b.Data)
	case a.Body != nil || b.Body != nil:
		return a.Body.same(b.Body) && bytes.Equal(a.Data, b.Data) && bytes.Equal(a.Tail, b.Tail)
	case a.Size == b.Size && a.Rest == b.Rest:
		return bytes.Equal(a.Data, b.Data) && bytes.Equal(a.Tail, b.Tail)
	case a.Len() > maxWhole:
		return false
	}
	return bytes.Equal(whole(a, 0), whole(b, 0))
}

// maxWhole is the largest file with a pretend size that is ever put together in memory.
const maxWhole = 8 << 20

// whole is the content of a node without Gen, for one no longer than maxWhole, as whoever has this mark reads it.
func whole(n *Node, mark uint64) []byte {
	if n.Size == 0 {
		return n.Data
	}
	b := make([]byte, min(n.Size, maxWhole))
	f := newFile(Info{Node: n}, time.Time{})
	f.mark = mark
	k, _ := f.ReadAt(b, 0)
	return b[:k]
}
