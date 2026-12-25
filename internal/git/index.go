package git

import (
	"bytes"
	"crypto/sha1" //nolint:gosec // git's checksum
	"encoding/binary"
	"encoding/hex"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Staged is a file in the index.
type Staged struct {
	Path string
	File
	Size     int64
	At       time.Time // when the file was changed last, as it was then
	Dev      int       // the disk, or 0 for the usual one
	Inode    int
	UID, GID int
}

// Index reads the staging area, of version 2 or 3. What cannot be read is empty.
func (r Repo) Index() (l []Staged) {
	b, _ := r.Disk.Read("index")
	if len(b) < 12 || len(b) > maxObject || string(b[:4]) != "DIRC" || b[7] < 2 || b[7] > 3 {
		return nil
	}
	n := min(int(binary.BigEndian.Uint32(b[8:])), maxTree)
	b = b[12:]
	for range n {
		if len(b) < 63 {
			break
		}
		at := func(i int) int { return int(binary.BigEndian.Uint32(b[4*i:])) }
		head := 62
		if b[60]&0x40 != 0 { // two more bytes of flags
			head = 64
		}
		end := bytes.IndexByte(b[head:], 0)
		if end < 0 {
			break
		}
		l = append(l, Staged{Path: string(b[head : head+end]), File: File{strconv.FormatInt(int64(at(6)), 8), hex.EncodeToString(b[40:60])}, Size: int64(at(9)),
			At: time.Unix(int64(at(2)), int64(at(3))), Dev: at(4), Inode: at(5), UID: at(7), GID: at(8)})
		size := (head+end)/8*8 + 8
		if size > len(b) {
			break
		}
		b = b[size:]
	}
	return l
}

// SetIndex writes the staging area.
func (r Repo) SetIndex(l []Staged) error {
	slices.SortFunc(l, func(a, b Staged) int { return strings.Compare(a.Path, b.Path) })
	b := binary.BigEndian.AppendUint32([]byte("DIRC\x00\x00\x00\x02"), uint32(len(l)))
	for _, e := range l {
		start := len(b)
		mode, _ := strconv.ParseUint(e.Mode, 8, 32)
		sec, ns := uint32(e.At.Unix()), uint32(e.At.Nanosecond())
		dev := uint32(e.Dev)
		if dev == 0 {
			dev = 0x902
		}
		for _, v := range []uint32{sec, ns, sec, ns, dev, uint32(e.Inode), uint32(mode), uint32(e.UID), uint32(e.GID), uint32(e.Size)} {
			b = binary.BigEndian.AppendUint32(b, v)
		}
		id, err := hex.DecodeString(e.ID)
		if err != nil || len(id) != 20 {
			return ErrNotFound
		}
		b = binary.BigEndian.AppendUint16(append(b, id...), uint16(min(len(e.Path), 0xfff)))
		b = append(b, e.Path...)
		b = append(b, make([]byte, 8-(len(b)-start)%8)...)
	}
	sum := sha1.Sum(b) //nolint:gosec // git's checksum
	return r.Disk.Write("index", append(b, sum[:]...))
}
