package rsync

import (
	"bytes"
	"compress/flate"
	"crypto/md5" //nolint:gosec // the protocol says so
	"encoding/binary"
	"hash"
	"io"

	"github.com/the-it-dept/honeypot/internal/longsum"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// sending is a file on its way to a client. No more of it is held than a piece.
type sending struct {
	*session
	f    *vfs.File
	sum  hash.Hash // of all of it, or of what is added to what the client has
	buf  []byte
	at   int64
	sent int64
}

// next reads up to n bytes.
func (s *sending) next(n int64) []byte {
	b := s.buf[:min(n, int64(len(s.buf)), s.f.Size()-s.at)]
	k, _ := s.f.ReadAt(b, s.at)
	return b[:k]
}

// went notes that b has gone.
func (s *sending) went(b []byte) {
	_, _ = s.sum.Write(b)
	s.sess.Sends(s.f, s.at, int64(len(b)), "rsync")
	if s.carried != nil {
		s.carried(int64(len(b)))
	}
	s.at += int64(len(b))
	s.sent += int64(len(b))
}

func (s *sending) ends() bool { return s.at >= s.f.Size() || s.w.err != nil || s.ctx.Err() != nil }

// pass takes the first n bytes, which the client has, into the sum.
func (s *sending) pass(n int64) bool {
	big := make([]byte, 256<<10)
	for at := int64(0); at < n; {
		if _, on := longsum.Turn(s.ctx, func() {
			for end := min(n, at+4<<20); at < end; {
				k, _ := s.f.ReadAt(big[:min(int64(len(big)), end-at)], at)
				if k == 0 {
					at = n
					break
				}
				_, _ = s.sum.Write(big[:k])
				at += int64(k)
			}
		}, false); !on {
			return false
		}
	}
	return true
}

// plain sends pieces, and the numbers of the blocks that the client has already.
func (s *sending) plain(same []int32, head [4]int32) {
	for !s.ends() {
		if size := int64(head[1]); len(same) > 0 && s.at == int64(same[0])*size {
			n := size
			if same[0] == head[0]-1 && head[3] > 0 {
				n = int64(head[3])
			}
			s.w.int32(-same[0] - 1)
			for end := s.at + n; s.at < end; {
				b := s.next(end - s.at)
				if len(b) == 0 {
					break
				}
				_, _ = s.sum.Write(b)
				s.at += int64(len(b))
			}
			same = same[1:]
			continue
		}
		n := int64(chunk)
		if len(same) > 0 {
			n = int64(same[0])*int64(head[1]) - s.at
		}
		b := s.next(n)
		if len(b) == 0 {
			break
		}
		s.w.int32(int32(len(b)))
		s.w.add(b...)
		s.went(b)
	}
	s.w.int32(0)
}

// packed sends all of it through deflate.
func (s *sending) packed() {
	level := flate.DefaultCompression
	if s.f.Size() > 1<<20 {
		level = flate.BestSpeed
	}
	p := &pieces{w: s.w}
	z, _ := flate.NewWriter(p, level)
	begun := s.at
	for !s.ends() {
		b := s.next(chunk)
		if len(b) == 0 {
			break
		}
		_, _ = z.Write(b)
		s.went(b)
	}
	if s.at > begun {
		_ = z.Flush()
		p.end()
	}
	s.w.add(0)
}

// asIs sends all of it in the format of a packer without packing it. Weights would not get smaller by it.
func (s *sending) asIs(how string) {
	const most = 16000 // of a piece, which has to be less than maxPiece with what comes before it
	if how == "zstd" && !s.w.begun {
		s.w.add(0x40, 6, 0x28, 0xb5, 0x2f, 0xfd, 0, 0x58) // one frame for all files, with a window of 2 MB
		s.w.begun = true
	}
	for !s.ends() {
		b := s.next(most)
		if len(b) == 0 {
			break
		}
		var head []byte
		if n := len(b); how == "zstd" {
			head = []byte{byte(n << 3), byte(n >> 5), byte(n >> 13)}
		} else if n < 15 {
			head = []byte{byte(n << 4)}
		} else {
			head = append(append([]byte{0xf0}, bytes.Repeat([]byte{0xff}, (n-15)/255)...), byte((n-15)%255))
		}
		n := len(head) + len(b)
		s.w.add(0x40|byte(n>>8), byte(n))
		s.w.add(head...)
		s.w.add(b...)
		s.went(b)
	}
	s.w.add(0)
}

// pieces frames what comes out of deflate.
type pieces struct {
	w *out
	b []byte
}

const (
	maxPiece = 16383
	flushEnd = 4 // bytes at the end of a flush, which are understood
)

func (p *pieces) Write(b []byte) (int, error) {
	p.b = append(p.b, b...)
	for len(p.b) >= maxPiece+flushEnd {
		p.put(maxPiece)
	}
	return len(b), p.w.err
}

func (p *pieces) put(n int) {
	p.w.add(0x40|byte(n>>8), byte(n))
	p.w.add(p.b[:n]...)
	p.b = p.b[:copy(p.b, p.b[n:])]
}

func (p *pieces) end() {
	if n := len(p.b) - flushEnd; n > 0 {
		p.put(n)
	}
	p.b = nil
}

// compare reads the sums of the blocks that the client has, and returns those which are the same in the same place
// here. That is all that taking up a broken transfer needs: nothing is looked for in other places.
func (x *session) compare(f *vfs.File, look bool, head [4]int32) (same []int32) {
	long := int(head[2])
	sums := make([]byte, 256*(4+long))
	block := []byte(nil)
	if look = look && head[1] > 0 && head[1] <= 1<<17 && long > 1; look {
		block = make([]byte, head[1])
	}
	for i := int32(0); i < head[0]; i += 256 {
		n := min(256, head[0]-i)
		b := sums[:int(n)*(4+long)]
		if _, x.r.err = io.ReadFull(x.r, b); x.r.err != nil {
			return nil
		}
		if !look {
			continue
		}
		_, on := longsum.Turn(x.ctx, func() {
			for k := range n {
				p := block
				if i+k == head[0]-1 && head[3] > 0 {
					p = block[:min(head[3], head[1])]
				}
				if m, _ := f.ReadAt(p, int64(i+k)*int64(head[1])); m < len(p) {
					look = false
					return
				}
				h := md5.New() //nolint:gosec // the protocol says so
				_, _ = h.Write(p)
				_, _ = h.Write(binary.LittleEndian.AppendUint32(nil, x.seed))
				if bytes.HasPrefix(h.Sum(nil), b[int(k)*(4+long)+4:int(k+1)*(4+long)]) {
					same = append(same, i+k)
				}
			}
		}, false)
		if !on {
			return nil
		}
	}
	return same
}

// name reads the name of a file from a list of them, each with a zero at its end.
func (r *in) name() (string, error) {
	var b []byte
	for len(b) < maxPath {
		if c := r.byte(); r.err != nil {
			return "", r.err
		} else if c == 0 {
			return string(b), nil
		} else {
			b = append(b, c)
		}
	}
	r.err = errProtocol
	return "", r.err
}
