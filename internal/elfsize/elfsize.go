// Package elfsize opens the programs that visitors bring. debug/elf believes what their tables say: it copies a name for
// every section, symbol and version, so that a few megabytes in which all of them have the same long name become many
// gigabytes, and it unpacks what is compressed to whatever size it has.
package elfsize

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"io"

	"github.com/the-it-dept/honeypot/internal/budget"
)

const (
	maxTable = 16 << 20 // a table of symbols or of names
	maxCost  = 64 << 20 // what all the names come to
	entry    = 100      // what each of them costs besides its text
)

// ErrTables is for a file whose tables come to too much, or are none.
var ErrTables = errors.New("elf: tables that cannot be read")

// Open is elf.NewFile for what a visitor sent. What its Symbols, DynamicSymbols and DynString make is counted, and
// charged to the holding of ctx. Nothing else of it is: read a section with Content.
func Open(ctx context.Context, r io.ReaderAt) (*elf.File, error) {
	h := budget.From(ctx)
	s := sizer{r: r, hold: h}
	defer func() { h.Release(s.held) }()
	if err := s.file(); err != nil {
		return nil, err
	}
	if err := h.Charge(s.cost); err != nil {
		return nil, err
	}
	return elf.NewFile(r)
}

// Content is up to most bytes of what is in a section.
func Content(s *elf.Section, most int64) []byte {
	b, _ := io.ReadAll(io.LimitReader(s.Open(), min(most, int64(min(s.Size, maxTable))))) //nolint:gosec // it fits
	return b
}

type sizer struct {
	r    io.ReaderAt
	word binary.ByteOrder
	wide bool // 64 bits
	l    []section
	cost int64

	hold *budget.Hold
	held int64 // while it reads
}

type section struct {
	kind      elf.SectionType
	flags     elf.SectionFlag
	link      uint32
	off, size uint64
}

func (s *sizer) read(off, n uint64) ([]byte, error) {
	if off > 1<<62 || n > maxTable {
		return nil, ErrTables
	}
	if err := s.hold.Charge(int64(n)); err != nil { //nolint:gosec // checked
		return nil, err
	}
	s.held += int64(n) //nolint:gosec // checked
	b := make([]byte, n)
	if got, err := s.r.ReadAt(b, int64(off)); got < len(b) { //nolint:gosec // checked
		return nil, err
	}
	return b, nil
}

// file goes through all that debug/elf would read.
func (s *sizer) file() error {
	h, err := s.read(0, 52)
	if err != nil {
		return err
	}
	if s.word = binary.LittleEndian; h[5] == 2 {
		s.word = binary.BigEndian
	}
	at, size := 46, uint64(40)
	shoff := uint64(s.word.Uint32(h[32:]))
	if s.wide = h[4] == 2; s.wide {
		if h, err = s.read(0, 64); err != nil {
			return err
		}
		at, size, shoff = 58, 64, s.word.Uint64(h[40:])
	}
	if shoff == 0 {
		return nil
	}
	// More than fit into 16 bits are counted elsewhere. No honest program has so many.
	each, n, names := uint64(s.word.Uint16(h[at:])), uint64(s.word.Uint16(h[at+2:])), uint32(s.word.Uint16(h[at+4:]))
	if each != size || n == 0 || n >= uint64(elf.SHN_LORESERVE) || uint64(names) >= n || s.word.Uint16(h[at-2:]) == 0xffff {
		return ErrTables
	}
	t, err := s.read(shoff, n*size)
	if err != nil {
		return err
	}
	for ; len(t) > 0; t = t[size:] {
		x := section{kind: elf.SectionType(s.word.Uint32(t[4:]))}
		if s.wide {
			x.flags, x.off, x.size, x.link = elf.SectionFlag(s.word.Uint64(t[8:])), s.word.Uint64(t[24:]), s.word.Uint64(t[32:]), s.word.Uint32(t[40:]) //nolint:gosec // only one bit matters
		} else {
			x.flags, x.off, x.size, x.link = elf.SectionFlag(s.word.Uint32(t[8:])), uint64(s.word.Uint32(t[16:])), uint64(s.word.Uint32(t[20:])), s.word.Uint32(t[24:])
		}
		s.l = append(s.l, x)
	}
	if names != 0 {
		t, err := s.names(names)
		if err != nil {
			return err
		}
		h, _ := s.read(shoff, n*size)
		for ; len(h) > 0; h = h[size:] {
			if err := s.name(t, s.word.Uint32(h)); err != nil {
				return err
			}
		}
	}
	return s.tables()
}

// content reads a table. A compressed one is none: only what a debugger reads may be that.
func (s *sizer) content(x section) ([]byte, error) {
	if x.flags&elf.SHF_COMPRESSED != 0 {
		return nil, ErrTables
	}
	b, err := s.read(x.off, x.size)
	if err == nil && bytes.HasPrefix(b, []byte("ZLIB")) { // the older way, by the name of the section
		return nil, ErrTables
	}
	return b, err
}

func (s *sizer) names(i uint32) ([]byte, error) {
	if uint64(i) >= uint64(len(s.l)) || s.l[i].kind != elf.SHT_STRTAB {
		return nil, ErrTables
	}
	return s.content(s.l[i])
}

// name counts the one at this place, and the search for its end, which may be in vain.
func (s *sizer) name(t []byte, at uint32) error {
	s.cost += entry
	if uint64(at) < uint64(len(t)) {
		n := bytes.IndexByte(t[at:], 0)
		if n < 0 {
			n = len(t) - int(at)
		}
		s.cost += int64(n)
	}
	if s.cost > maxCost {
		return ErrTables
	}
	return nil
}

// tables counts the first of each kind, which is the one that is read.
func (s *sizer) tables() error {
	seen := map[elf.SectionType]bool{}
	var str []byte // of the dynamic symbols, which the versions share
	for _, x := range s.l {
		if seen[x.kind] {
			continue
		}
		seen[x.kind] = true
		size, wide := 0, 0
		switch x.kind {
		case elf.SHT_SYMTAB, elf.SHT_DYNSYM:
			size, wide = 16, 24
		case elf.SHT_DYNAMIC:
			size, wide = 8, 16
		case elf.SHT_GNU_VERDEF, elf.SHT_GNU_VERNEED, elf.SHT_GNU_VERSYM:
			if _, err := s.content(x); err != nil {
				return err
			}
			continue
		default:
			continue
		}
		if s.wide {
			size = wide
		}
		b, err := s.content(x)
		if err != nil {
			return err
		}
		t, err := s.names(x.link)
		if err != nil {
			return err
		}
		if x.kind == elf.SHT_DYNSYM {
			str = t
		}
		for ; len(b) >= size; b = b[size:] {
			at := s.word.Uint32(b)
			if x.kind == elf.SHT_DYNAMIC {
				if tag := at; s.wide && s.word.Uint64(b) != uint64(elf.DT_NEEDED) || !s.wide && tag != uint32(elf.DT_NEEDED) {
					continue
				}
				if at = s.word.Uint32(b[4:]); s.wide {
					at = uint32(min(s.word.Uint64(b[8:]), 1<<32-1)) //nolint:gosec // it is that at most
				}
			}
			if err := s.name(t, at); err != nil {
				return err
			}
		}
	}
	return s.versions(str)
}

// versions follows the chains of versions, which may cross each other.
func (s *sizer) versions(str []byte) error {
	done := map[elf.SectionType]bool{}
	for _, x := range s.l {
		// Where the count, the first of the list, and the next record are; and in the list, the name and the next.
		size, count, first, next, each, name, after := 16, 2, 8, 12, 16, 8, 12
		switch {
		case done[x.kind]:
			continue
		case x.kind == elf.SHT_GNU_VERDEF:
			size, count, first, next, each, name, after = 20, 6, 12, 16, 8, 0, 4
		case x.kind != elf.SHT_GNU_VERNEED:
			continue
		}
		done[x.kind] = true
		d, err := s.content(x)
		if err != nil {
			return err
		}
		for i := 0; i+size <= len(d); {
			if x.kind == elf.SHT_GNU_VERNEED {
				if err := s.name(str, s.word.Uint32(d[i+4:])); err != nil {
					return err
				}
			}
			j := i + int(s.word.Uint32(d[i+first:]))
			for c := s.word.Uint16(d[i+count:]); c > 0 && j+each <= len(d); c-- {
				if err := s.name(str, s.word.Uint32(d[j+name:])); err != nil {
					return err
				}
				step := int(s.word.Uint32(d[j+after:]))
				if step == 0 {
					break
				}
				j += step
			}
			step := int(s.word.Uint32(d[i+next:]))
			if step == 0 {
				break
			}
			i += step
			s.cost += entry
		}
	}
	return nil
}
