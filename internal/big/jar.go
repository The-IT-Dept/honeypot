package big

import (
	"encoding/binary"
	"hash/crc32"
	"sort"
	"strings"
	"time"
)

// Jar is a Java archive that is made as it is read: a manifest, and classes that look like packed ones. It has its
// directory and its sums, and is a vfs.Maker.
type Jar struct {
	seed uint64
	size int64
	tar  Tar // the text between the classes
	at   []int64
	n    []int64 // how long each class is
}

const mostClass = 56 << 10

// NewJar makes one of size bytes, unless that is less than a few thousand or more than a gigabyte. The classes are named after the words, below the packages.
func NewJar(seed uint64, size int64, manifest string, at time.Time, packages, words []string) *Jar {
	j := &Jar{seed: seed}
	le := binary.LittleEndian
	at = at.UTC()
	stamp := uint32(at.Hour()<<11|at.Minute()<<5|at.Second()/2) | uint32((at.Year()-1980)<<9|int(at.Month())<<5|at.Day())<<16 //nolint:gosec // as MS-DOS has it
	var dir []byte
	count := 0
	add := func(name string, sum uint32, n int64, data []byte) {
		head := le.AppendUint32([]byte("\x0a\x00\x00\x08\x00\x00"), stamp) // stored, names in UTF-8
		head = le.AppendUint32(head, sum)
		head = le.AppendUint32(le.AppendUint32(head, uint32(n)), uint32(n)) //nolint:gosec // it is small
		head = le.AppendUint32(head, uint32(len(name)))                     //nolint:gosec // and no extra field
		dir = append(append(dir, "PK\x01\x02\x14\x00"...), head...)
		dir = le.AppendUint32(append(dir, make([]byte, 10)...), uint32(j.tar.size)) //nolint:gosec // it is below 4 GB
		dir = append(dir, name...)
		j.tar.put(append(append(append([]byte("PK\x03\x04"), head...), name...), data...))
		if data == nil && n > 0 {
			j.at, j.n = append(j.at, j.tar.size), append(j.n, n)
			j.tar.size += n
		}
		count++
	}
	add("META-INF/", 0, 0, nil)
	add("META-INF/MANIFEST.MF", crc32.ChecksumIEEE([]byte(manifest)), int64(len(manifest)), []byte(manifest))
	for i := 0; ; i++ {
		x := mix(seed + uint64(i)) //nolint:gosec // not negative
		name := packages[x>>8%uint64(len(packages))] + "/" + words[x>>20%uint64(len(words))] + words[x>>34%uint64(len(words))]
		if again := i / (len(packages) * len(words)); again > 0 || i%3 == 2 {
			name += "$" + string(rune('A'+i%26)) + strings.Repeat("x", again%9)
		}
		name += ".class"
		left := size - j.tar.size - int64(len(dir)) - 22 - 76 - 2*int64(len(name))
		n := int64(chunk + x>>45%(mostClass-chunk))
		if left < chunk || count > 60_000 {
			break
		}
		if left-n < chunk+300 { // the last one takes what there is
			n = left
		}
		add(name, uint32(x>>3), n, nil) //nolint:gosec // the sum that the class is given
	}
	end := append([]byte("PK\x05\x06\x00\x00\x00\x00"), make([]byte, 14)...)
	le.PutUint16(end[8:], uint16(count))       //nolint:gosec // see above
	le.PutUint16(end[10:], uint16(count))      //nolint:gosec // see above
	le.PutUint32(end[12:], uint32(len(dir)))   //nolint:gosec // it is small
	le.PutUint32(end[16:], uint32(j.tar.size)) //nolint:gosec // as above
	j.tar.put(append(dir, end...))
	j.size = j.tar.size
	return j
}

// Size is how long the file is.
func (j *Jar) Size() int64 { return j.size }

// Unmarked implements vfs.Unmarked.
func (j *Jar) Unmarked() {}

// Fill implements vfs.Maker.
func (j *Jar) Fill(b []byte, off int64, mark uint64) {
	end := off + int64(len(b))
	for i := sort.Search(len(j.at), func(i int) bool { return j.at[i]+j.n[i] > off }); i < len(j.at) && j.at[i] < end; i++ {
		p := j.class(i)
		from := max(off, j.at[i])
		copy(b[from-off:], p[from-j.at[i]:])
	}
	j.tar.over(b, off)
}

// class makes the i-th, with the sum that the directory says.
func (j *Jar) class(i int) []byte {
	p := make([]byte, (j.n[i]+7)&^7)
	name := mix(j.seed ^ uint64(i)<<32) //nolint:gosec // not negative
	for o := 0; o < len(p); o += 8 {
		binary.LittleEndian.PutUint64(p[o:], mix(name+uint64(o))) //nolint:gosec // not negative
	}
	p = p[:j.n[i]]
	copy(p, "\xca\xfe\xba\xbe\x00\x00\x00\x3d")
	last := p[len(p)-chunk:]
	want := uint32(mix(j.seed+uint64(i)) >> 3)                              //nolint:gosec // see NewJar
	fix(last, want^mul(after(chunk), crc32.ChecksumIEEE(p[:len(p)-chunk]))) // what the parts have, joined
	return p
}
