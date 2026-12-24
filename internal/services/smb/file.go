package smb

import (
	"errors"
	"io/fs"
	"path"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
	"github.com/the-it-dept/honeypot/internal/winshell"
	"github.com/the-it-dept/honeypot/internal/winshell/ntlm"
)

// file is an open file, directory or pipe.
type file struct {
	tree *tree
	path string // `C:\Users\x`
	dir  bool
	pipe *pipe

	data    []byte // what has been written, over what was there; nil until something is
	changed bool
	remove  bool // on closing
	list    []vfs.Info
	at      int
	listed  bool
}

// statusOf turns an error of the disk's into SMB's.
func statusOf(err error) uint32 {
	switch {
	case errors.Is(err, winshell.ErrInUse):
		return inUse
	case errors.Is(err, winshell.ErrName):
		return nameInvalid
	case errors.Is(err, winshell.ErrNoPath):
		return pathNotFound
	case errors.Is(err, syscall.ENOENT):
		return nameNotFound
	case errors.Is(err, syscall.ENOTEMPTY):
		return notEmpty
	case errors.Is(err, fs.ErrExist):
		return nameTaken
	case errors.Is(err, fs.ErrPermission):
		return denied
	}
	return diskFull
}

func join(root, name string) string {
	if name == "" {
		return root
	}
	return strings.TrimSuffix(root, `\`) + `\` + name
}

// open finds the file a request names, either by itself or by the request before it.
func (x *conn) open(m *message, at int) (uint64, *file) {
	id := num64(m.body, at)
	if id == 1<<64-1 {
		id = m.file
	}
	m.file = id
	return id, x.files[id]
}

func (x *conn) create(m *message, t *tree) (uint32, []byte) {
	raw, has := cut(m.body, int(num16(m.body, 44))-headLen, int(num16(m.body, 46)))
	if !has && num16(m.body, 46) != 0 {
		return invalidParam, nil
	}
	if len(x.files) >= maxHandles {
		return noResources, nil
	}
	name := strings.Trim(strings.ReplaceAll(text(raw), "/", `\`), `\`)
	if strings.HasPrefix(name, `..\`) || name == ".." || strings.Contains(name, `\..`) || strings.HasSuffix(name, `\.`) {
		return nameInvalid, nil
	}
	f := &file{tree: t}
	action := uint32(1) // opened
	var i vfs.Info
	if t.root == "" {
		p := openPipe(x, name)
		if p == nil {
			return nameNotFound, nil
		}
		f.pipe = p
		x.log(`open \pipe\`+name, nil)
	} else {
		name, _, _ = strings.Cut(name, ":") // a named stream is taken for the file
		f.path = join(t.root, name)
		disposition, options := num32(m.body, 36), num32(m.body, 40)
		_, found, err := x.view.Find(f.path)
		i = found
		wantDir, wantFile := options&1 != 0, options&0x40 != 0
		switch {
		case err == nil && disposition == 2:
			return nameTaken, nil
		case err == nil && wantDir && !i.Mode.IsDir():
			return notDirectory, nil
		case err == nil && wantFile && i.Mode.IsDir():
			return isDirectory, nil
		case err == nil && !i.Mode.IsDir() && (disposition == 0 || disposition == 4 || disposition == 5):
			if _, err := x.view.Write(f.path, nil, false); err != nil {
				return statusOf(err), nil
			}
			f.data, f.changed, action = []byte{}, true, 3
		case err == nil:
		case !errors.Is(err, syscall.ENOENT) || disposition == 1 || disposition == 4:
			return statusOf(err), nil
		case wantDir:
			if err := x.view.Mkdir(f.path); err != nil {
				return statusOf(err), nil
			}
			x.log("mkdir "+f.path, nil)
			action = 2
		default:
			if _, err := x.view.Write(f.path, nil, false); err != nil {
				return statusOf(err), nil
			}
			action = 2
		}
		if _, i, err = x.view.Find(f.path); err != nil {
			return statusOf(err), nil
		}
		f.dir = i.Mode.IsDir()
		f.remove = options&0x1000 != 0
		if !f.dir && action == 1 && num32(m.body, 24)&(1|1<<31|1<<28) != 0 {
			x.log("open "+f.path, nil)
		}
	}
	x.lastID++
	id := x.lastID<<32 | x.lastID*0x9d&0xffff | 1
	x.files[id] = f
	m.file = id
	b := le.AppendUint32([]byte{89, 0, 0, 0}, action)
	b = append(b, stamps(i, f)...)
	b = append(b, 0, 0, 0, 0)
	b = le.AppendUint64(le.AppendUint64(b, id), id)
	return ok, append(b, make([]byte, 9)...)
}

func attributes(i vfs.Info) uint32 {
	if i.Node == nil {
		return 0x80
	}
	a := uint32(i.GID & 7) //nolint:gosec // three bits
	if i.Mode.IsDir() {
		return a | 0x10
	}
	return a | 0x20
}

func times(i vfs.Info) []byte {
	var t uint64
	if i.Node != nil {
		t = ntlm.FileTime(i.MTime)
	}
	var b []byte
	for range 4 {
		b = le.AppendUint64(b, t)
	}
	return b
}

func sizes(i vfs.Info, f *file) (size, allocated uint64) {
	switch {
	case f != nil && f.changed:
		size = uint64(len(f.data))
	case i.Node != nil && !i.Mode.IsDir():
		size = uint64(max(i.Len(), 0)) //nolint:gosec // not negative
	}
	return size, (size + 4095) &^ 4095
}

// stamps are a file's times, sizes and attributes as several replies have them.
func stamps(i vfs.Info, f *file) []byte {
	size, all := sizes(i, f)
	return le.AppendUint32(le.AppendUint64(le.AppendUint64(times(i), all), size), attributes(i))
}

func (x *conn) close(m *message, _ *tree) (uint32, []byte) {
	id, f := x.open(m, 8)
	if f == nil {
		return fileClosed, nil
	}
	b := append([]byte{60, 0}, num(m.body, 2, 2)...)
	b = append(b, 0, 0, 0, 0)
	x.done(id)
	var i vfs.Info
	if f.pipe == nil {
		_, i, _ = x.view.Find(f.path)
	}
	return ok, append(b, stamps(i, nil)...)
}

// done closes a file: what was written goes to the disk, and to quarantine.
func (x *conn) done(id uint64) {
	f := x.files[id]
	delete(x.files, id)
	if f == nil || f.pipe != nil {
		return
	}
	if f.changed {
		x.pending -= len(f.data)
		p, err := x.view.Write(f.path, f.data, false)
		if err != nil { // too big for its disk, say
			p, _, _ = x.view.Find(f.path)
		}
		winshell.Uploaded(x.d, x.c.Sess, p, f.data, "smb")
	}
	if f.remove {
		x.log("delete "+f.path, nil)
		_ = x.view.Remove(f.path, false)
	}
}

func (x *conn) closeAll() {
	for id := range x.files {
		x.done(id)
	}
}

func (x *conn) read(m *message, _ *tree) (uint32, []byte) {
	_, f := x.open(m, 16)
	if f == nil {
		return fileClosed, nil
	}
	n, at := int(min(num32(m.body, 4), maxIO)), num64(m.body, 8)
	var data []byte
	status := uint32(ok)
	switch {
	case f.pipe != nil:
		data = f.pipe.take(n)
		if len(f.pipe.out) > 0 {
			status = bufferOverflow
		}
		if len(data) == 0 {
			return endOfFile, nil
		}
	case f.dir:
		return invalidRequest, nil
	default:
		all, size := f.data, uint64(len(f.data))
		if !f.changed {
			b, err := x.view.Read(f.path)
			if err != nil {
				return statusOf(err), nil
			}
			_, i, _ := x.view.Find(f.path)
			all = b
			size, _ = sizes(i, f)
		}
		if at >= size {
			return endOfFile, nil
		}
		n = int(min(uint64(n), size-at)) //nolint:gosec // at most maxIO
		data = make([]byte, n)
		if at < uint64(len(all)) {
			copy(data, all[at:]) // the rest of a file too big to be there is zeros
		}
	}
	b := append([]byte{17, 0, headLen + 16, 0}, make([]byte, 12)...)
	le.PutUint32(b[4:], uint32(len(data))) //nolint:gosec // at most maxIO
	return status, append(b, data...)
}

func (x *conn) write(m *message, _ *tree) (uint32, []byte) {
	_, f := x.open(m, 16)
	if f == nil {
		return fileClosed, nil
	}
	data, has := cut(m.body, int(num16(m.body, 2))-headLen, int(num32(m.body, 4)))
	at := num64(m.body, 8)
	if !has || len(data) > maxIO {
		return invalidParam, nil
	}
	switch {
	case f.pipe != nil:
		f.pipe.write(data)
	case f.dir:
		return invalidRequest, nil
	default:
		if s := x.load(f); s != ok {
			return s, nil
		}
		if at == 1<<64-1 {
			at = uint64(len(f.data))
		}
		if at > maxPending || !x.grow(f, int(at)+len(data)) { //nolint:gosec // just checked
			return diskFull, nil
		}
		copy(f.data[at:], data)
	}
	b := le.AppendUint32([]byte{17, 0, 0, 0}, uint32(len(data))) //nolint:gosec // at most maxIO
	return ok, append(b, make([]byte, 9)...)
}

// load brings in what a file holds, before the first change to it.
func (x *conn) load(f *file) uint32 {
	if f.changed {
		return ok
	}
	b, err := x.view.Read(f.path)
	if err != nil {
		return statusOf(err)
	}
	_, i, _ := x.view.Find(f.path)
	if i.Node != nil && i.GID&1 != 0 {
		return denied
	}
	if x.pending+len(b) > maxPending {
		return diskFull
	}
	x.pending += len(b)
	f.data, f.changed = append([]byte{}, b...), true
	return ok
}

// grow makes a changed file at least n bytes long.
func (x *conn) grow(f *file, n int) bool {
	add := n - len(f.data)
	if add <= 0 {
		return true
	}
	if x.pending+add > maxPending {
		return false
	}
	x.pending += add
	f.data = append(f.data, make([]byte, add)...)
	return true
}

// list is QUERY_DIRECTORY.
func (x *conn) list(m *message, _ *tree) (uint32, []byte) {
	_, f := x.open(m, 8)
	if f == nil {
		return fileClosed, nil
	}
	if !f.dir {
		return invalidParam, nil
	}
	raw, _ := cut(m.body, int(num16(m.body, 24))-headLen, int(num16(m.body, 26)))
	class, flags, room := num(m.body, 2, 1)[0], num(m.body, 3, 1)[0], int(min(num32(m.body, 28), 256<<10))
	if !f.listed || flags&0x11 != 0 {
		f.list, f.at, f.listed = nil, 0, true
		pat := text(raw)
		if pat == "" {
			pat = "*"
		}
		// Clients send DOS wildcards for some patterns: < > and " for * ? and .
		pat = strings.NewReplacer("<", "*", ">", "?", `"`, ".").Replace(pat)
		p, self, err := x.view.Find(f.path)
		if err != nil {
			return statusOf(err), nil
		}
		if pat == "*" || pat == "*.*" {
			x.log("list "+f.path, nil)
			up := self
			if len(p) > 3 {
				_, up, _ = x.view.Find(winshell.WinPath(path.Dir(p)))
			}
			self.Name, up.Name = ".", ".."
			f.list = []vfs.Info{self, up}
		}
		for _, i := range x.view.List(p) {
			if winshell.Match(pat, i.Name) {
				f.list = append(f.list, i)
			}
		}
		if len(f.list) == 0 {
			return 0xc000000f, nil // no such file
		}
	}
	if f.at >= len(f.list) {
		return noMoreFiles, nil
	}
	var out []byte
	last := 0
	for ; f.at < len(f.list); f.at++ {
		e, has := entry(class, f.list[f.at], f.at)
		if !has {
			return invalidClass, nil
		}
		start := (len(out) + 7) &^ 7
		if start+len(e) > room {
			break
		}
		out = append(out, make([]byte, start-len(out))...)
		if start > 0 {
			le.PutUint32(out[last:], uint32(start-last)) //nolint:gosec // at most room
		}
		last = start
		out = append(out, e...)
		if flags&2 != 0 {
			f.at++
			break
		}
	}
	if len(out) == 0 {
		return bufferTooSmall, nil
	}
	return ok, buffer(out)
}

// buffer is the body of the replies that are all one buffer.
func buffer(b []byte) []byte {
	return append(le.AppendUint32([]byte{9, 0, headLen + 8, 0}, uint32(len(b))), b...) //nolint:gosec // bounded by the caller
}

// entry is a file in a directory listing of a class.
func entry(class byte, i vfs.Info, n int) ([]byte, bool) {
	name := wide(i.Name)
	b := make([]byte, 8, 128+len(name))
	if class != 12 { // names alone
		b = append(b, stamps(i, nil)...)
		size, all := sizes(i, nil)
		le.PutUint64(b[40:], size) // here the size comes first
		le.PutUint64(b[48:], all)
	}
	b = le.AppendUint32(b, uint32(len(name))) //nolint:gosec // at most 255 characters
	id := uint64(n+5) << 32                   //nolint:gosec // small
	switch class {
	case 1, 12:
	case 2:
		b = append(b, 0, 0, 0, 0)
	case 3:
		b = append(b, make([]byte, 4+26)...)
	case 37:
		b = le.AppendUint64(append(b, make([]byte, 4+26+2)...), id)
	case 38:
		b = le.AppendUint64(append(b, make([]byte, 4+4)...), id)
	default:
		return nil, false
	}
	return append(b, name...), true
}

func (x *conn) query(m *message, t *tree) (uint32, []byte) {
	_, f := x.open(m, 24)
	if f == nil {
		return fileClosed, nil
	}
	room := int(min(num32(m.body, 4), 64<<10))
	kind, class := num(m.body, 2, 1)[0], num(m.body, 3, 1)[0]
	var i vfs.Info
	if f.pipe == nil {
		_, i, _ = x.view.Find(f.path)
	}
	var b []byte
	switch kind {
	case 1:
		b = fileInfo(class, i, f)
	case 2:
		b = x.volume(class, t)
	case 3:
		b = security
	}
	if b == nil {
		return invalidClass, nil
	}
	if len(b) > room {
		if kind == 3 {
			return bufferTooSmall, nil
		}
		return bufferOverflow, buffer(b[:room])
	}
	return ok, buffer(b)
}

func fileInfo(class byte, i vfs.Info, f *file) []byte {
	size, all := sizes(i, f)
	dir := byte(0)
	if f.dir {
		dir = 1
	}
	standard := append(le.AppendUint64(le.AppendUint64(nil, all), size), 1, 0, 0, 0, 0, dir, 0, 0)
	if f.remove {
		standard[20] = 1
	}
	basic := append(le.AppendUint32(times(i), attributes(i)), 0, 0, 0, 0)
	name := ""
	if f.pipe == nil {
		name = f.path[min(2, len(f.path)):]
	}
	named := func() []byte { w := wide(name); return append(le.AppendUint32(nil, uint32(len(w))), w...) } //nolint:gosec // a path
	switch class {
	case 4:
		return basic
	case 5:
		return standard
	case 6:
		return make([]byte, 8)
	case 7, 16:
		return make([]byte, 4)
	case 8:
		return []byte{0xff, 1, 0x1f, 0}
	case 9, 48:
		return named()
	case 14:
		return make([]byte, 8)
	case 17:
		return []byte{1, 0, 0, 0}
	case 18:
		b := append(append(basic, standard...), make([]byte, 8+4)...)
		b = append(b, 0xff, 1, 0x1f, 0)
		b = append(b, make([]byte, 8+4)...)
		b = append(b, 1, 0, 0, 0)
		return append(b, named()...)
	case 22:
		if f.dir {
			return []byte{}
		}
		w := wide("::$DATA")
		return append(le.AppendUint64(le.AppendUint64(le.AppendUint32([]byte{0, 0, 0, 0}, uint32(len(w))), size), all), w...) //nolint:gosec // short
	case 34:
		return append(le.AppendUint32(le.AppendUint64(le.AppendUint64(times(i), all), size), attributes(i)), 0, 0, 0, 0)
	case 35:
		return append(le.AppendUint32(nil, attributes(i)), 0, 0, 0, 0)
	}
	return nil
}

func (x *conn) volume(class byte, t *tree) []byte {
	drive := byte('C')
	label := ""
	if strings.HasPrefix(t.root, "D") {
		drive, label = 'D', "DATA"
	}
	total, free, serial, made := winshell.Volume(x.d.Machine, drive, time.Now())
	units, left := uint64(total)/4096, uint64(free)/4096 //nolint:gosec // sizes
	switch class {
	case 1:
		w := wide(label)
		b := le.AppendUint32(le.AppendUint64(nil, ntlm.FileTime(made)), serial)
		return append(append(le.AppendUint32(b, uint32(len(w))), 1, 0), w...) //nolint:gosec // short
	case 3:
		return append(le.AppendUint64(le.AppendUint64(nil, units), left), 8, 0, 0, 0, 0, 2, 0, 0)
	case 4:
		return []byte{7, 0, 0, 0, 0x20, 0, 0, 0}
	case 5:
		return append([]byte{0xff, 0, 0xe7, 3, 0xff, 0, 0, 0, 8, 0, 0, 0}, wide("NTFS")...)
	case 7:
		return append(le.AppendUint64(le.AppendUint64(le.AppendUint64(nil, units), left), left), 8, 0, 0, 0, 0, 2, 0, 0)
	case 8:
		return append(append([]byte{}, x.guid...), make([]byte, 48)...)
	case 11:
		return []byte{0, 2, 0, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0, 0, 0x10, 0, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}
	}
	return nil
}

// security is a descriptor: owned by Administrators, everything allowed to them and to SYSTEM.
var security = func() []byte {
	admins := []byte{1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0}
	system := []byte{1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0}
	b := []byte{1, 0, 4, 0x80, 20, 0, 0, 0, 36, 0, 0, 0, 0, 0, 0, 0, 48, 0, 0, 0}
	b = append(append(b, admins...), system...)
	b = append(b, 2, 0, 8+24+20, 0, 2, 0, 0, 0)
	b = append(append(b, 0, 3, 24, 0, 0xff, 1, 0x1f, 0), admins...)
	return append(append(b, 0, 3, 20, 0, 0xff, 1, 0x1f, 0), system...)
}()

func (x *conn) set(m *message, t *tree) (uint32, []byte) {
	_, f := x.open(m, 16)
	if f == nil {
		return fileClosed, nil
	}
	b, has := cut(m.body, int(num16(m.body, 8))-headLen, int(num32(m.body, 4)))
	if !has {
		return invalidParam, nil
	}
	done := []byte{2, 0}
	if num(m.body, 2, 1)[0] != 1 || f.pipe != nil {
		return ok, done
	}
	switch num(m.body, 3, 1)[0] {
	case 10: // rename
		raw, has := cut(b, 20, int(num32(b, 16)))
		if !has || t.root == "" {
			return invalidParam, nil
		}
		to := join(t.root, strings.Trim(text(raw), `\`))
		x.log("rename "+f.path+" to "+to, nil)
		if _, _, err := x.view.Find(to); err == nil {
			if num(b, 0, 1)[0] == 0 {
				return nameTaken, nil
			}
			if err := x.view.Remove(to, false); err != nil {
				return statusOf(err), nil
			}
		}
		if err := x.view.Rename(f.path, to); err != nil {
			return statusOf(err), nil
		}
		f.path = to
	case 13, 64: // delete
		f.remove = num(b, 0, 1)[0]&1 != 0
		if p, i, err := x.view.Find(f.path); f.remove && err == nil && i.Mode.IsDir() && len(x.view.List(p)) > 0 {
			f.remove = false
			return notEmpty, nil
		}
	case 20: // end of file
		n := num64(b, 0)
		if s := x.load(f); s != ok {
			return s, nil
		}
		if n > maxPending || !x.grow(f, int(n)) { //nolint:gosec // just checked
			return diskFull, nil
		}
		x.pending -= len(f.data) - int(n) //nolint:gosec // as above
		f.data = f.data[:n]
	}
	return ok, done
}

// control is an IOCTL: mostly a pipe's.
func (x *conn) control(m *message, _ *tree) (uint32, []byte) {
	code := num32(m.body, 4)
	answer := func(status uint32, b []byte) (uint32, []byte) {
		out := le.AppendUint32([]byte{49, 0, 0, 0}, code)
		out = append(out, num(m.body, 8, 16)...)
		out = append(le.AppendUint32(out, headLen+48), 0, 0, 0, 0)
		out = le.AppendUint32(le.AppendUint32(out, headLen+48), uint32(len(b))) //nolint:gosec // bounded below
		return status, append(append(out, 0, 0, 0, 0, 0, 0, 0, 0), b...)
	}
	in, has := cut(m.body, int(num32(m.body, 24))-headLen, int(num32(m.body, 28)))
	switch code {
	case 0x0011c017: // write to a pipe and read from it
		_, f := x.open(m, 8)
		if f == nil || f.pipe == nil {
			return fileClosed, nil
		}
		if !has {
			return invalidParam, nil
		}
		f.pipe.write(in)
		b := f.pipe.take(int(min(num32(m.body, 44), maxIO)))
		if len(f.pipe.out) > 0 {
			return answer(bufferOverflow, b)
		}
		return answer(ok, b)
	case 0x00140204: // the negotiation, once more
		b := le.AppendUint32(nil, map[uint16]uint32{0x0202: 1, 0x0210: 7}[x.dialect])
		if x.dialect >= 0x0300 {
			b = le.AppendUint32(nil, 0x2f)
		}
		b = append(append(b, x.guid...), 1, 0)
		return answer(ok, le.AppendUint16(b, x.dialect))
	case 0x00060194, 0x000601b0: // DFS referrals
		return notFound, nil
	}
	return invalidRequest, nil
}
