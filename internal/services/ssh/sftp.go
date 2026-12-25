package ssh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ssh/capture"
	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/world"
)

// This is OpenSSH's sftp-server: version 3 of the protocol (draft-ietf-secsh-filexfer-02), its extensions, and its
// words. It handles one request at a time, as that does.

const (
	fxInit          = 1
	fxVersion       = 2
	fxOpen          = 3
	fxClose         = 4
	fxRead          = 5
	fxWrite         = 6
	fxLstat         = 7
	fxFstat         = 8
	fxSetstat       = 9
	fxFsetstat      = 10
	fxOpendir       = 11
	fxReaddir       = 12
	fxRemove        = 13
	fxMkdir         = 14
	fxRmdir         = 15
	fxRealpath      = 16
	fxStat          = 17
	fxRename        = 18
	fxReadlink      = 19
	fxSymlink       = 20
	fxStatus        = 101
	fxHandle        = 102
	fxData          = 103
	fxName          = 104
	fxAttrs         = 105
	fxExtended      = 200
	fxExtendedReply = 201

	stOK          = 0
	stEOF         = 1
	stNoFile      = 2
	stDenied      = 3
	stFailure     = 4
	stBadMessage  = 5
	stUnsupported = 8

	openRead   = 1
	openWrite  = 2
	openAppend = 4
	openCreate = 8
	openTrunc  = 16
	openExcl   = 32

	attrSize = 1
	attrIDs  = 2
	attrMode = 4
	attrTime = 8

	maxFrame   = 256 << 10
	maxRead    = maxFrame - 1024
	maxHandles = 1019 // as the limits reply says
	maxLists   = 64   // open directories, whose lists are held
)

var statusText = map[uint32]string{stOK: "Success", stEOF: "End of file", stNoFile: "No such file", stDenied: "Permission denied",
	stFailure: "Failure", stBadMessage: "Bad message", stUnsupported: "Operation unsupported"}

var extensions = []string{"posix-rename@openssh.com", "1", "statvfs@openssh.com", "2", "fstatvfs@openssh.com", "2",
	"hardlink@openssh.com", "1", "fsync@openssh.com", "1", "lsetstat@openssh.com", "1", "limits@openssh.com", "1",
	"expand-path@openssh.com", "1", "copy-data", "1", "home-directory", "1", "users-groups-by-id@openssh.com", "1"}

type sftpServer struct {
	*files
	ctx     context.Context
	rw      io.ReadWriter
	version uint32
	handles map[uint32]*handle
	lists   int
	out     []byte                    // room for a reply with part of a file
	names   map[string]map[int]string // of users and groups, by file
}

// handle is an open file or directory.
type handle struct {
	path   string
	dir    []vfs.Info // left to list
	isDir  bool
	info   vfs.Info
	file   *vfs.File       // open for reading only
	buf    *capture.Buffer // of a file open for writing
	append bool
	mode   fs.FileMode
	mtime  time.Time // to set once it is closed
}

func (s *session) sftp(ctx context.Context) int {
	v := &sftpServer{files: s.l.files(), ctx: ctx, rw: s.ch, handles: map[uint32]*handle{}}
	defer v.end()
	for ctx.Err() == nil {
		b, err := readFrame(s.ch)
		if errors.Is(err, errFrame) {
			return 11 // cleanup_exit(11)
		}
		if err != nil {
			return 0
		}
		if !v.handle(b) {
			return 11
		}
	}
	return 0
}

var errFrame = errors.New("sftp: frame too long")

func readFrame(r io.Reader) ([]byte, error) {
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || n > maxFrame {
		return nil, errFrame
	}
	b := make([]byte, n)
	_, err := io.ReadFull(r, b)
	return b, err
}

// end finishes uploads whose client went away.
func (v *sftpServer) end() {
	for id := range v.handles {
		_ = v.close(id)
	}
}

// in reads the fields of a request.
type in struct {
	b   []byte
	bad bool
}

func (i *in) str() string {
	s, rest, ok := takeString(i.b)
	i.b, i.bad = rest, i.bad || !ok
	return string(s)
}

func (i *in) u32() uint32 {
	if len(i.b) < 4 {
		i.b, i.bad = nil, true
		return 0
	}
	n := binary.BigEndian.Uint32(i.b)
	i.b = i.b[4:]
	return n
}

func (i *in) u64() uint64 { hi := i.u32(); return uint64(hi)<<32 | uint64(i.u32()) }

// attrs is a file's attributes as the client sends them.
type attrs struct {
	flags        uint32
	size         uint64
	uid, gid     uint32
	mode         uint32
	atime, mtime uint32
}

func (i *in) attrs() (a attrs) {
	a.flags = i.u32()
	if a.flags&attrSize != 0 {
		a.size = i.u64()
	}
	if a.flags&attrIDs != 0 {
		a.uid, a.gid = i.u32(), i.u32()
	}
	if a.flags&attrMode != 0 {
		a.mode = i.u32()
	}
	if a.flags&attrTime != 0 {
		a.atime, a.mtime = i.u32(), i.u32()
	}
	return a
}

func (v *sftpServer) send(kind byte, id uint32, body []byte) bool {
	b := make([]byte, 0, len(body)+9)
	b = binary.BigEndian.AppendUint32(b, uint32(len(body)+5)) //nolint:gosec // bounded by maxFrame
	b = append(b, kind)
	b = binary.BigEndian.AppendUint32(b, id)
	_, err := v.rw.Write(append(b, body...))
	return err == nil
}

func (v *sftpServer) status(id, code uint32) bool {
	b := binary.BigEndian.AppendUint32(nil, code)
	if v.version >= 3 {
		b = appendString(appendString(b, statusText[code]), "")
	}
	return v.send(fxStatus, id, b)
}

// errno_to_portable in sftp-server.c.
func code(err error) uint32 {
	var e syscall.Errno
	switch {
	case err == nil:
		return stOK
	case !errors.As(err, &e):
		return stFailure
	}
	switch e {
	case syscall.ENOENT, syscall.ENOTDIR, syscall.EBADF, syscall.ELOOP:
		return stNoFile
	case syscall.EPERM, syscall.EACCES, syscall.EFAULT:
		return stDenied
	case syscall.ENAMETOOLONG, syscall.EINVAL:
		return stBadMessage
	case syscall.ENOSYS:
		return stUnsupported
	}
	return stFailure
}

// change reports and records an operation that changes something.
func (v *sftpServer) change(id uint32, err error, what string, args ...string) bool {
	c := code(err)
	v.log("sftp", "sftp "+what+" "+strings.Join(args, " "), int(c))
	return v.status(id, c)
}

// handle answers one request. It reports false when the conversation cannot go on.
func (v *sftpServer) handle(b []byte) bool {
	r := &in{b: b[1:]}
	if b[0] == fxInit {
		v.version = r.u32()
		out := []byte{fxVersion, 0, 0, 0, 3}
		for _, e := range extensions {
			out = appendString(out, e)
		}
		_, err := v.rw.Write(append(binary.BigEndian.AppendUint32(nil, uint32(len(out))), out...)) //nolint:gosec // a constant size
		return err == nil && !r.bad
	}
	id := r.u32()
	if r.bad || v.version == 0 {
		return false
	}
	ok := v.request(b[0], id, r)
	return ok && !r.bad
}

func (v *sftpServer) request(kind byte, id uint32, r *in) bool {
	switch kind {
	case fxOpen:
		name, flags, a := v.abs(r.str()), r.u32(), r.attrs()
		if r.bad {
			return false
		}
		return v.open(id, name, flags, a)
	case fxClose:
		h := r.str()
		return v.status(id, code(v.close(handleID(h))))
	case fxRead:
		h, off, n := v.file(r.str()), r.u64(), r.u32()
		return !r.bad && v.read(id, h, off, n)
	case fxWrite:
		h, off := v.file(r.str()), r.u64()
		data, _, ok := takeString(r.b)
		if r.bad || !ok {
			return false
		}
		if h == nil || h.buf == nil {
			return v.status(id, stFailure)
		}
		if h.append {
			_, _ = h.buf.Write(data)
		} else if off <= 1<<50 {
			_, _ = h.buf.WriteAt(data, int64(off)) //nolint:gosec // just checked
		}
		return v.status(id, stOK)
	case fxLstat, fxStat:
		name := v.abs(r.str())
		i, err := v.stat(name, kind == fxStat)
		return !r.bad && v.attrs(id, i, err)
	case fxFstat:
		h := v.handles[handleID(r.str())]
		if h == nil {
			return v.status(id, stFailure)
		}
		return v.attrs(id, h.stat(v), nil)
	case fxSetstat, fxFsetstat:
		return v.setstat(id, kind == fxFsetstat, r)
	case fxOpendir:
		return v.opendir(id, v.abs(r.str()))
	case fxReaddir:
		return v.readdir(id, handleID(r.str()))
	case fxRemove:
		name := v.abs(r.str())
		i, err := v.fs.Lstat(name)
		if err == nil && i.Mode.IsDir() {
			err = syscall.EISDIR
		} else if err == nil {
			err = v.fs.Remove(name)
		}
		return !r.bad && v.change(id, err, "rm", name)
	case fxMkdir:
		name, a := v.abs(r.str()), r.attrs()
		mode := fs.FileMode(0o777)
		if a.flags&attrMode != 0 {
			mode = fs.FileMode(a.mode & 0o777)
		}
		if r.bad {
			return false
		}
		return v.change(id, v.fs.Mkdir(name, mode&^0o022), "mkdir", name)
	case fxRmdir:
		name := v.abs(r.str())
		i, err := v.fs.Lstat(name)
		if err == nil && !i.Mode.IsDir() {
			err = syscall.ENOTDIR
		} else if err == nil {
			err = v.fs.Remove(name)
		}
		return !r.bad && v.change(id, err, "rmdir", name)
	case fxRealpath:
		return v.realpath(id, r.str())
	case fxRename:
		from, to := v.abs(r.str()), v.abs(r.str())
		_, err := v.fs.Lstat(from)
		if _, have := v.fs.Lstat(to); err == nil && have == nil {
			err = syscall.EEXIST
		}
		if r.bad {
			return false
		}
		if err == nil {
			err = v.rename(from, to)
		}
		return v.change(id, err, "rename", from, to)
	case fxReadlink:
		i, err := v.fs.Lstat(v.abs(r.str()))
		if err == nil && i.Mode&fs.ModeSymlink == 0 {
			err = syscall.EINVAL
		}
		if err != nil {
			return v.status(id, code(err))
		}
		return v.name(id, i.Target)
	case fxSymlink:
		target, name := r.str(), v.abs(r.str()) // OpenSSH has them the wrong way round, and everybody follows it
		if r.bad {
			return false
		}
		return v.change(id, v.fs.Symlink(target, name), "symlink", target, name)
	case fxExtended:
		return v.extended(id, r)
	}
	return v.status(id, stUnsupported)
}

func (v *sftpServer) rename(from, to string) error {
	err := v.fs.Rename(from, to)
	if err == nil {
		v.wrote(to)
	}
	return err
}

func (v *sftpServer) stat(name string, follow bool) (vfs.Info, error) {
	if follow {
		return v.fs.Stat(name)
	}
	return v.fs.Lstat(name)
}

// newHandle returns the lowest free number, as sftp-server does.
func (v *sftpServer) newHandle(id uint32, h *handle) bool {
	for n := range uint32(maxHandles) {
		if v.handles[n] == nil {
			v.handles[n] = h
			return v.send(fxHandle, id, appendString(nil, binary.BigEndian.AppendUint32(nil, n)))
		}
	}
	return v.status(id, stFailure)
}

func handleID(s string) uint32 {
	if len(s) != 4 {
		return maxHandles
	}
	return binary.BigEndian.Uint32([]byte(s))
}

func (v *sftpServer) file(s string) *handle {
	if h := v.handles[handleID(s)]; h != nil && !h.isDir {
		return h
	}
	return nil
}

func (v *sftpServer) open(id uint32, name string, flags uint32, a attrs) bool {
	h := &handle{path: name, append: flags&openAppend != 0, mode: 0o644}
	if a.flags&attrMode != 0 {
		h.mode = fs.FileMode(a.mode&0o777) &^ 0o022
	}
	what := "read"
	if flags&openWrite != 0 {
		what = "write"
	}
	fail := func(err error) bool { return v.change(id, err, "open", what, name) }
	if len(v.handles) >= maxHandles {
		return fail(syscall.EMFILE)
	}
	i, err := v.fs.Stat(name)
	switch {
	case err == nil && flags&(openCreate|openExcl) == openCreate|openExcl:
		return fail(syscall.EEXIST)
	case err != nil && (code(err) != stNoFile || flags&openCreate == 0):
		return fail(err)
	case err == nil && i.Mode.IsDir():
		return fail(syscall.EISDIR)
	}
	if flags&openWrite == 0 {
		if h.file, err = v.fs.Open(name); err != nil {
			return fail(err)
		}
		h.info = i
		v.log("sftp", "sftp open read "+name, 0)
		return v.newHandle(id, h)
	}
	// Writing nothing checks permissions and makes the file. The content follows when it is complete.
	write := v.fs.AppendFile
	if flags&openTrunc != 0 {
		write = v.fs.WriteFile
	}
	if err := write(name, nil, h.mode); err != nil {
		return fail(err)
	}
	h.buf = capture.NewBuffer(v.ctx)
	if flags&openTrunc == 0 && i.Node != nil {
		h.buf.Load(i.Data)
	}
	v.log("sftp", "sftp open write "+name, 0)
	return v.newHandle(id, h)
}

func (v *sftpServer) close(n uint32) error {
	h := v.handles[n]
	if h == nil {
		return syscall.EIO
	}
	delete(v.handles, n)
	if h.isDir {
		v.lists--
	}
	if h.buf == nil {
		return nil
	}
	defer h.buf.Close()
	if err := v.l.watch.Uploaded(v.fs, h.path, h.buf, h.mode, "sftp"); err != nil {
		return err
	}
	if !h.mtime.IsZero() {
		_ = v.fs.Chtimes(h.path, h.mtime)
	}
	v.wrote(h.path)
	return nil
}

func (h *handle) stat(v *sftpServer) vfs.Info {
	i := h.info
	if h.buf == nil && i.Node != nil {
		return i
	}
	if n, err := v.fs.Stat(h.path); err == nil {
		i = n
	}
	c := vfs.Node{Mode: h.mode, MTime: time.Now()}
	if i.Node != nil {
		c = *i.Node
	}
	if h.buf != nil {
		_, c.Size = h.buf.Sum()
	}
	i.Node = &c
	return i
}

func (v *sftpServer) read(id uint32, h *handle, off uint64, n uint32) bool {
	if h == nil {
		return v.status(id, stFailure)
	}
	const head = 13
	if n = head + min(n, maxRead); int(n) > cap(v.out) {
		v.out = make([]byte, n)
	}
	b, k := v.out[:n], 0
	switch {
	case off > 1<<62:
	case h.buf != nil:
		k, _ = h.buf.ReadAt(b[head:], int64(off)) //nolint:gosec // just checked
	default:
		k, _ = h.file.ReadAt(b[head:], int64(off)) //nolint:gosec // just checked
	}
	if k <= 0 {
		return v.status(id, stEOF)
	}
	binary.BigEndian.PutUint32(b, uint32(head-4+k)) //nolint:gosec // at most maxRead
	b[4] = fxData
	binary.BigEndian.PutUint32(b[5:], id)
	binary.BigEndian.PutUint32(b[9:], uint32(k)) //nolint:gosec // as above
	if _, err := v.rw.Write(b[:head+k]); err != nil {
		return false
	}
	if h.file != nil {
		v.l.sess.Sends(h.file, int64(off), int64(k), "sftp") //nolint:gosec // as above
	}
	return true
}

func (v *sftpServer) setstat(id uint32, open bool, r *in) bool {
	who, a := r.str(), r.attrs()
	if r.bad {
		return false
	}
	name, word := v.abs(who), "setstat"
	var h *handle
	if open {
		if h = v.handles[handleID(who)]; h == nil {
			return v.status(id, stFailure)
		}
		name, word = h.path, "fsetstat"
	}
	var err error
	note := func(e error) {
		if err == nil {
			err = e
		}
	}
	if a.flags&attrSize != 0 {
		note(v.truncate(name, h, a.size))
		word += " size=" + strconv.FormatUint(a.size, 10)
	}
	if a.flags&attrMode != 0 {
		note(v.fs.Chmod(name, fileMode(a.mode)))
		word += fmt.Sprintf(" mode=%04o", a.mode&0o7777)
	}
	if a.flags&attrTime != 0 {
		t := time.Unix(int64(a.mtime), 0)
		if h != nil {
			h.mtime = t
		}
		note(v.fs.Chtimes(name, t))
	}
	if a.flags&attrIDs != 0 {
		note(v.fs.Chown(name, int(a.uid), int(a.gid)))
		word += fmt.Sprintf(" owner=%d:%d", a.uid, a.gid)
	}
	return v.change(id, err, word, name)
}

func (v *sftpServer) truncate(name string, h *handle, size uint64) error {
	n := int64(min(size, 1<<50)) //nolint:gosec // just bounded
	if h != nil && h.buf != nil {
		h.buf.Truncate(n)
		return nil
	}
	b, err := v.fs.ReadFile(name)
	if err != nil {
		return err
	}
	if n > vfs.DefaultLimits.Bytes {
		return syscall.EFBIG
	}
	if n <= int64(len(b)) {
		return v.fs.WriteFile(name, b[:n], 0o644)
	}
	return v.fs.WriteFile(name, append(b[:len(b):len(b)], make([]byte, n-int64(len(b)))...), 0o644)
}

func fileMode(m uint32) fs.FileMode {
	f := fs.FileMode(m & 0o777)
	for bit, g := range map[uint32]fs.FileMode{0o4000: fs.ModeSetuid, 0o2000: fs.ModeSetgid, 0o1000: fs.ModeSticky} {
		if m&bit != 0 {
			f |= g
		}
	}
	return f
}

// unixMode is st_mode.
func unixMode(m fs.FileMode) uint32 {
	u := uint32(m.Perm())
	for bit, g := range map[uint32]fs.FileMode{0o4000: fs.ModeSetuid, 0o2000: fs.ModeSetgid, 0o1000: fs.ModeSticky} {
		if m&g != 0 {
			u |= bit
		}
	}
	switch {
	case m.IsDir():
		u |= 0o040000
	case m&fs.ModeSymlink != 0:
		u |= 0o120000
	case m&fs.ModeNamedPipe != 0:
		u |= 0o010000
	case m&fs.ModeSocket != 0:
		u |= 0o140000
	case m&fs.ModeCharDevice != 0:
		u |= 0o020000
	case m&fs.ModeDevice != 0:
		u |= 0o060000
	default:
		u |= 0o100000
	}
	return u
}

func appendAttrs(b []byte, i vfs.Info) []byte {
	b = binary.BigEndian.AppendUint32(b, attrSize|attrIDs|attrMode|attrTime)
	b = binary.BigEndian.AppendUint64(b, uint64(length(i)))                            //nolint:gosec // never negative
	t := uint32(i.MTime.Unix())                                                        //nolint:gosec // the protocol's own limit
	for _, n := range []uint32{uint32(i.UID), uint32(i.GID), unixMode(i.Mode), t, t} { //nolint:gosec // ids came from as many bits
		b = binary.BigEndian.AppendUint32(b, n)
	}
	return b
}

func length(i vfs.Info) int64 {
	if i.Mode.IsDir() && i.Size == 0 {
		return 4096
	}
	return i.Len()
}

func (v *sftpServer) attrs(id uint32, i vfs.Info, err error) bool {
	if err != nil {
		return v.status(id, code(err))
	}
	return v.send(fxAttrs, id, appendAttrs(nil, i))
}

func (v *sftpServer) opendir(id uint32, name string) bool {
	if v.lists >= maxLists {
		return v.status(id, stFailure)
	}
	l, err := v.fs.ReadDir(name)
	if err != nil {
		return v.status(id, code(err))
	}
	v.log("sftp", "sftp ls "+name, 0)
	h := &handle{path: name, isDir: true}
	h.info, _ = v.fs.Stat(name)
	for _, n := range []string{".", ".."} {
		if i, err := v.fs.Stat(path.Join(name, n)); err == nil {
			i.Name = n
			h.dir = append(h.dir, i)
		}
	}
	h.dir = append(h.dir, l...)
	v.lists++
	return v.newHandle(id, h)
}

func (v *sftpServer) readdir(id, n uint32) bool {
	h := v.handles[n]
	if h == nil || !h.isDir {
		return v.status(id, stFailure)
	}
	if len(h.dir) == 0 {
		return v.status(id, stEOF)
	}
	k := min(len(h.dir), 100)
	b := binary.BigEndian.AppendUint32(nil, uint32(k)) //nolint:gosec // at most 100
	for _, i := range h.dir[:k] {
		b = appendAttrs(appendString(appendString(b, i.Name), v.long(i)), i)
	}
	h.dir = h.dir[k:]
	return v.send(fxName, id, b)
}

// long is a line of ls -l.
func (v *sftpServer) long(i vfs.Info) string {
	m := unixMode(i.Mode)
	s := []byte("?rwxrwxrwx")
	s[0] = map[uint32]byte{0o04: 'd', 0o12: 'l', 0o01: 'p', 0o14: 's', 0o02: 'c', 0o06: 'b', 0o10: '-'}[m>>12]
	for b := range 9 {
		if m&(1<<(8-b)) == 0 {
			s[1+b] = '-'
		}
	}
	for b, at := range map[uint32]int{0o4000: 3, 0o2000: 6, 0o1000: 9} {
		if m&b != 0 {
			c := byte('s')
			if at == 9 {
				c = 't'
			}
			if s[at] == '-' {
				c -= 'a' - 'A'
			}
			s[at] = c
		}
	}
	links := 1
	if i.Mode.IsDir() {
		links = 2
	}
	when := i.MTime.Format("Jan _2 15:04")
	if d := time.Since(i.MTime); d > 365*12*time.Hour || d < -time.Hour {
		when = i.MTime.Format("Jan _2  2006")
	}
	return fmt.Sprintf("%s  %3d %-8s %-8s %8d %s %s", s, links, v.owner("/etc/passwd", i.UID), v.owner("/etc/group", i.GID), length(i), when, i.Name)
}

// owner is the name of a user or group, or its number.
func (v *sftpServer) owner(file string, id int) string {
	if n := v.ownerNames(file)[id]; n != "" {
		return n
	}
	return strconv.Itoa(id)
}

func (v *sftpServer) ownerNames(file string) map[int]string {
	if v.names == nil {
		v.names = map[string]map[int]string{}
	}
	if v.names[file] == nil {
		m := map[int]string{}
		b, _ := v.fs.ReadFile(file)
		for l := range strings.SplitSeq(string(b[:min(len(b), 1<<20)]), "\n") {
			if f := strings.SplitN(l, ":", 4); len(f) == 4 && len(f[0]) <= 32 {
				if n, err := strconv.Atoi(f[2]); err == nil && m[n] == "" {
					m[n] = f[0]
				}
			}
		}
		v.names[file] = m
	}
	return v.names[file]
}

// name replies with one path.
func (v *sftpServer) name(id uint32, p string) bool {
	b := appendString(appendString([]byte{0, 0, 0, 1}, p), p)
	return v.send(fxName, id, append(b, 0, 0, 0, 0))
}

// realpath lets only the last part be missing.
func (v *sftpServer) realpath(id uint32, p string) bool {
	p = v.abs(p)
	r, err := v.fs.Resolve(p)
	if err != nil && errors.Is(err, syscall.ENOENT) {
		if r, err = v.fs.Resolve(path.Dir(p)); err == nil {
			r = path.Join(r, path.Base(p))
		}
	}
	if err != nil {
		return v.status(id, code(err))
	}
	return v.name(id, r)
}

func (v *sftpServer) extended(id uint32, r *in) bool {
	kind := r.str()
	switch kind {
	case "posix-rename@openssh.com":
		from, to := v.abs(r.str()), v.abs(r.str())
		return !r.bad && v.change(id, v.rename(from, to), "rename", from, to)
	case "hardlink@openssh.com":
		from, to := v.abs(r.str()), v.abs(r.str())
		if r.bad {
			return false
		}
		b, err := v.fs.ReadFile(from)
		if _, have := v.fs.Lstat(to); err == nil && have == nil {
			err = syscall.EEXIST
		}
		if err == nil {
			err = v.fs.WriteFile(to, b, 0o644)
		}
		return v.change(id, err, "ln", from, to)
	case "statvfs@openssh.com", "fstatvfs@openssh.com":
		who := r.str()
		if kind[0] == 'f' {
			if v.handles[handleID(who)] == nil {
				return v.status(id, stFailure)
			}
			who = v.handles[handleID(who)].path
		} else if _, err := v.fs.Stat(v.abs(who)); err != nil {
			return v.status(id, code(err))
		}
		return !r.bad && v.send(fxExtendedReply, id, v.statvfs(v.abs(who)))
	case "fsync@openssh.com":
		if v.file(r.str()) == nil {
			return v.status(id, stNoFile)
		}
		return v.status(id, stOK)
	case "lsetstat@openssh.com":
		return v.setstat(id, false, r)
	case "limits@openssh.com":
		var b []byte
		for _, n := range []uint64{maxFrame, maxRead, maxRead, maxHandles} {
			b = binary.BigEndian.AppendUint64(b, n)
		}
		return v.send(fxExtendedReply, id, b)
	case "expand-path@openssh.com":
		return v.realpath(id, r.str())
	case "home-directory":
		return v.name(id, v.home)
	case "copy-data":
		return v.copyData(id, r)
	case "users-groups-by-id@openssh.com":
		users, groups := r.str(), r.str()
		if r.bad || len(users)%4 != 0 || len(groups)%4 != 0 || len(users)+len(groups) > 32<<10 {
			return false
		}
		list := func(ids, file string) (b []byte) {
			for ; len(ids) > 0; ids = ids[4:] {
				b = appendString(b, v.ownerNames(file)[int(binary.BigEndian.Uint32([]byte(ids)))])
			}
			return b
		}
		return v.send(fxExtendedReply, id, appendString(appendString(nil, list(users, "/etc/passwd")), list(groups, "/etc/group")))
	}
	return v.status(id, stUnsupported)
}

func (v *sftpServer) copyData(id uint32, r *in) bool {
	from, off, n, to, at := v.file(r.str()), r.u64(), r.u64(), v.file(r.str()), r.u64()
	if r.bad {
		return false
	}
	if from == nil || to == nil || from == to || to.buf == nil {
		return v.status(id, stFailure)
	}
	b := make([]byte, 32<<10)
	left := vfs.DefaultLimits.Bytes // no more would be kept
	if n > 0 && n < uint64(left) {  //nolint:gosec // a constant
		left = int64(n) //nolint:gosec // just checked
	}
	if off > 1<<50 || at > 1<<50 {
		return v.status(id, stFailure)
	}
	for src, dst := int64(off), int64(at); left > 0; { //nolint:gosec // just checked
		k := 0
		p := b[:min(int64(len(b)), left)]
		if from.buf != nil {
			k, _ = from.buf.ReadAt(p, src)
		} else {
			k, _ = from.file.ReadAt(p, src)
		}
		if k == 0 {
			break
		}
		_, _ = to.buf.WriteAt(p[:k], dst)
		src, dst, left = src+int64(k), dst+int64(k), left-int64(k)
	}
	return v.status(id, stOK)
}

// statvfs is the numbers df shows for the file system that holds name.
func (v *sftpServer) statvfs(name string) []byte {
	var m world.Mount
	for _, x := range world.Mounts(v.l.s.d.Machine) {
		if x.Size > 0 && len(x.Target) >= len(m.Target) && (name == x.Target || strings.HasPrefix(name, strings.TrimSuffix(x.Target, "/")+"/")) {
			m = x
		}
	}
	const block = 4 // KiB
	files := m.Inodes - m.IUsed
	var b []byte
	for _, n := range []int64{4096, 4096, m.Size / block, (m.Size - m.Used) / block, m.Avail / block, m.Inodes, files, files,
		int64(v.l.s.d.Machine.Seed.Int("fsid"+m.Target, 1<<31-1)), 0, 255} {
		b = binary.BigEndian.AppendUint64(b, uint64(n)) //nolint:gosec // never negative
	}
	return b
}
