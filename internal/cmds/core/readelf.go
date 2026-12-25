package core

import (
	"bytes"
	"context"
	"debug/elf"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"path"
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/elfsize"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
)

func init() { bin(readelf, "readelf", "x86_64-linux-gnu-readelf") }

// object is a program or an object file as the tools of binutils see it. The machine's own programs and what gcc makes
// here are noise behind correct headers: their sections are worked out from the segments, as gcc would lay them out.
type object struct {
	*elf.File
	secs                []*elf.Section
	raw                 []byte // the header
	shoff               uint64
	phsize, phnum       uint16
	shsize, shnum, last uint16
	flags               uint32
	ehsize              uint16
	size                int64
	own                 bool
	src                 string // of what gcc made here
	needs               []string
}

var (
	errNotELF = errors.New("file format not recognized")
	errCut    = errors.New("the headers are past the end of the file")
)

// meter lets so much be read of a file, whatever sizes its headers claim.
type meter struct {
	ctx  context.Context
	r    io.ReaderAt
	left int64
}

func (m *meter) ReadAt(b []byte, off int64) (int, error) {
	if m.left -= int64(len(b)); m.left < 0 || off < 0 || !shell.Charge(m.ctx, int64(2*len(b))) {
		return 0, io.ErrUnexpectedEOF
	}
	return m.r.ReadAt(b, off)
}

// readObject reads the headers of a file. With errCut the object has what the header says, and nothing else.
func readObject(ctx context.Context, p *shell.Proc, name string) (*object, error) {
	f, err := p.FS.Open(loc(p, name))
	if err != nil {
		return nil, err
	}
	head := make([]byte, min(64, f.Size()))
	if _, err := f.ReadAt(head, 0); err != nil && !errors.Is(err, io.EOF) || len(head) < 52 || string(head[:4]) != "\x7fELF" || head[4] == 2 && len(head) < 64 {
		return nil, errNotELF
	}
	o := &object{raw: head, size: f.Size()}
	bare := bytes.Clone(head) // without sections, which may be missing, the rest can be read all the same
	word := binary.ByteOrder(binary.LittleEndian)
	if head[5] == 2 {
		word = binary.BigEndian
	}
	at := 36
	if head[4] == 2 {
		at = 48
		o.shoff = word.Uint64(head[40:])
		clear(bare[40:48])
	} else {
		o.shoff = uint64(word.Uint32(head[32:]))
		clear(bare[32:36])
	}
	o.flags = word.Uint32(head[at:])
	for i, v := range []*uint16{&o.ehsize, &o.phsize, &o.phnum, &o.shsize, &o.shnum, &o.last} {
		*v = word.Uint16(head[at+4+2*i:])
	}
	clear(bare[at+12 : at+16])
	r := &meter{ctx, f, 48 << 20} // some of it twice
	if o.File, err = elfsize.Open(ctx, r); err == nil {
		o.secs = o.Sections
		return o, nil
	}
	if o.File, err = elfsize.Open(ctx, &patched{r, bare}); err != nil {
		if o.File, err = elfsize.Open(ctx, bytes.NewReader(bare)); err != nil {
			return nil, errNotELF
		}
		return o, errCut
	}
	switch {
	case o.Type == elf.ET_REL && o.shnum == 14 && head[4] == 2:
		o.own, o.secs = true, objectSections(o.size)
	case o.phnum == 13 && o.shnum == 31 && head[4] == 2 && o.Machine == elf.EM_X86_64 && o.shoff+31*64 <= uint64(o.size): //nolint:gosec // not negative
		o.own = true
	default:
		return o, errCut
	}
	if o.size <= maxSlurp {
		b, _ := p.FS.ReadFile(loc(p, name))
		o.src, _ = sourceIn(b)
	}
	if o.secs == nil {
		o.secs = programSections(o.Progs, o.src != "", o.shoff)
		o.needs = append(slices.Clone(world.Libraries[path.Base(loc(p, name))]), "libc.so.6")
	}
	return o, nil
}

// patched is a file with another header.
type patched struct {
	io.ReaderAt
	head []byte
}

func (q *patched) ReadAt(b []byte, off int64) (int, error) {
	n, err := q.ReaderAt.ReadAt(b, off)
	if off >= 0 && off < int64(len(q.head)) {
		copy(b[:n], q.head[off:])
	}
	return n, err
}

// section makes one of a table below: name, type, flags, address, offset, size, entry, link, info, alignment.
func section(name string, t elf.SectionType, flags elf.SectionFlag, n ...uint64) *elf.Section {
	return &elf.Section{SectionHeader: elf.SectionHeader{Name: name, Type: t, Flags: flags, Addr: n[0], Offset: n[1], Size: n[2], FileSize: n[2], Entsize: n[3], Link: uint32(n[4]), Info: uint32(n[5]), Addralign: n[6]}} //nolint:gosec // small
}

const (
	inMemory = elf.SHF_ALLOC
	code     = elf.SHF_ALLOC | elf.SHF_EXECINSTR
	written  = elf.SHF_ALLOC | elf.SHF_WRITE
	words    = elf.SHF_MERGE | elf.SHF_STRINGS
	relocs   = elf.SectionType(4) // those with an addend
)

func programSections(segs []*elf.Prog, symbols bool, end uint64) []*elf.Section {
	text, ro, data, unwind := segs[3], segs[4], segs[5], segs[10]
	t, d, at := text.Off+text.Filesz, data.Off, data.Vaddr
	tail := d + data.Filesz
	l := []*elf.Section{
		section("", 0, 0, 0, 0, 0, 0, 0, 0, 0),
		section(".interp", 1, inMemory, 0x318, 0x318, 0x1c, 0, 0, 0, 1),
		section(".note.gnu.property", 7, inMemory, 0x338, 0x338, 0x30, 0, 0, 0, 8),
		section(".note.gnu.build-id", 7, inMemory, 0x368, 0x368, 0x24, 0, 0, 0, 4),
		section(".note.ABI-tag", 7, inMemory, 0x38c, 0x38c, 0x20, 0, 0, 0, 4),
		section(".gnu.hash", elf.SHT_GNU_HASH, inMemory, 0x3b0, 0x3b0, 0x24, 0, 6, 0, 8),
		section(".dynsym", elf.SHT_DYNSYM, inMemory, 0x3d8, 0x3d8, 0xa8, 0x18, 7, 1, 8),
		section(".dynstr", elf.SHT_STRTAB, inMemory, 0x480, 0x480, 0x8f, 0, 0, 0, 1),
		section(".gnu.version", elf.SHT_GNU_VERSYM, inMemory, 0x510, 0x510, 0xe, 2, 6, 0, 2),
		section(".gnu.version_r", elf.SHT_GNU_VERNEED, inMemory, 0x520, 0x520, 0x30, 0, 7, 1, 8),
		section(".rela.dyn", relocs, inMemory, 0x550, 0x550, 0xc0, 0x18, 6, 0, 8),
		section(".rela.plt", relocs, inMemory|elf.SHF_INFO_LINK, 0x610, 0x610, 0x18, 0x18, 6, 24, 8),
		section(".init", 1, code, 0x1000, 0x1000, 0x1b, 0, 0, 0, 4),
		section(".plt", 1, code, 0x1020, 0x1020, 0x20, 0x10, 0, 0, 16),
		section(".plt.got", 1, code, 0x1040, 0x1040, 0x10, 0x10, 0, 0, 16),
		section(".plt.sec", 1, code, 0x1050, 0x1050, 0x10, 0x10, 0, 0, 16),
		section(".text", 1, code, 0x1060, 0x1060, t-0x1060-0x10, 0, 0, 0, 16),
		section(".fini", 1, code, t-0x10, t-0x10, 0xd, 0, 0, 0, 4),
		section(".rodata", 1, inMemory, ro.Off, ro.Off, unwind.Off-ro.Off, 0, 0, 0, 32),
		section(".eh_frame_hdr", 1, inMemory, unwind.Off, unwind.Off, unwind.Filesz, 0, 0, 0, 4),
		section(".eh_frame", 1, inMemory, (unwind.Off+unwind.Filesz+7)&^7, (unwind.Off+unwind.Filesz+7)&^7, ro.Off+ro.Filesz-(unwind.Off+unwind.Filesz+7)&^7, 0, 0, 0, 8),
		section(".init_array", elf.SHT_INIT_ARRAY, written, at, d, 8, 8, 0, 0, 8),
		section(".fini_array", elf.SHT_FINI_ARRAY, written, at+8, d+8, 8, 8, 0, 0, 8),
	}
	if !symbols {
		l = append(l, section(".data.rel.ro", 1, written, at+0x10, d+0x10, 0x10, 0, 0, 0, 8))
		l[11].Info++
	}
	l = append(l, section(".dynamic", elf.SHT_DYNAMIC, written, at+0x20, d+0x20, 0x1f0, 0x10, 7, 0, 8),
		section(".got", 1, written, at+0x210, d+0x210, 0x38, 8, 0, 0, 8),
		section(".data", 1, written, at+0x248, d+0x248, tail-d-0x248, 0, 0, 0, 8),
		section(".bss", elf.SHT_NOBITS, written, at+tail-d, tail, 0x20, 0, 0, 0, 8))
	names := end - 0x11d
	if symbols {
		return append(l, section(".comment", 1, words, 0, tail, 0x2d, 1, 0, 0, 1), section(".symtab", elf.SHT_SYMTAB, 0, 0, tail+0x34, 0x3a8, 0x18, 29, 19, 8),
			section(".strtab", elf.SHT_STRTAB, 0, 0, tail+0x3dc, 0x1db, 0, 0, 0, 1), section(".shstrtab", elf.SHT_STRTAB, 0, 0, names, 0x11a, 0, 0, 0, 1))
	}
	return append(l, section(".gnu_debugaltlink", 1, 0, 0, names-0x80, 0x49, 0, 0, 0, 1), section(".gnu_debuglink", 1, 0, 0, names-0x34, 0x34, 0, 0, 0, 4), section(".shstrtab", elf.SHT_STRTAB, 0, 0, names, 0x11a, 0, 0, 0, 1))
}

func objectSections(size int64) []*elf.Section {
	end := uint64(size) - 14*64 //nolint:gosec // it has them
	return []*elf.Section{
		section("", 0, 0, 0, 0, 0, 0, 0, 0, 0),
		section(".text", 1, code, 0, 0x40, end-0x408, 0, 0, 0, 1),
		section(".rela.text", relocs, elf.SHF_INFO_LINK, 0, end-0x120, 0x78, 0x18, 11, 1, 8),
		section(".data", 1, written, 0, end-0x3c8, 0, 0, 0, 0, 1),
		section(".bss", elf.SHT_NOBITS, written, 0, end-0x3c8, 0, 0, 0, 0, 1),
		section(".rodata", 1, inMemory, 0, end-0x3c8, 0x100, 0, 0, 0, 1),
		section(".comment", 1, words, 0, end-0x2c8, 0x2e, 1, 0, 0, 1),
		section(".note.GNU-stack", 1, 0, 0, end-0x29a, 0, 0, 0, 0, 1),
		section(".note.gnu.property", 7, inMemory, 0, end-0x298, 0x20, 0, 0, 0, 8),
		section(".eh_frame", 1, inMemory, 0, end-0x278, 0x58, 0, 0, 0, 8),
		section(".rela.eh_frame", relocs, elf.SHF_INFO_LINK, 0, end-0xa8, 0x30, 0x18, 11, 9, 8),
		section(".symtab", elf.SHT_SYMTAB, 0, 0, end-0x220, 0xf0, 0x18, 12, 6, 8),
		section(".strtab", elf.SHT_STRTAB, 0, 0, end-0x130, 0x10, 0, 0, 0, 1),
		section(".shstrtab", elf.SHT_STRTAB, 0, 0, end-0x78, 0x74, 0, 0, 0, 1),
	}
}

// data is the content of a section; that of the machine's own programs is noise, but for a few.
func (o *object) data(name string) ([]byte, bool) {
	for _, s := range o.secs {
		if s.Name != name {
			continue
		}
		if !o.own {
			return elfsize.Content(s, maxSlurp), true
		}
		return map[string][]byte{".interp": []byte("/lib64/ld-linux-x86-64.so.2\x00"), ".comment": []byte("GCC: " + gccPackage + "\x00")}[name], true
	}
	return nil, false
}

func (o *object) dynamic() (at uint64, l []dyn) {
	if !o.own {
		s := o.SectionByType(elf.SHT_DYNAMIC)
		if s == nil {
			return 0, nil
		}
		b, _ := s.Data()
		names, _ := o.DynString(elf.DT_NEEDED)
		size := 16
		if o.Class == elf.ELFCLASS32 {
			size = 8
		}
		for ; len(b) >= size && len(l) < 1000; b = b[size:] {
			d := dyn{}
			if size == 16 {
				d.tag, d.val = elf.DynTag(o.ByteOrder.Uint64(b)), o.ByteOrder.Uint64(b[8:]) //nolint:gosec // as it is
			} else {
				d.tag, d.val = elf.DynTag(o.ByteOrder.Uint32(b)), uint64(o.ByteOrder.Uint32(b[4:])) //nolint:gosec // as it is
			}
			if d.tag == elf.DT_NEEDED && len(names) > 0 {
				d.name, names = names[0], names[1:]
			}
			if l = append(l, d); d.tag == elf.DT_NULL {
				break
			}
		}
		return s.Offset, l
	}
	if o.Type == elf.ET_REL {
		return 0, nil
	}
	for _, n := range o.needs {
		l = append(l, dyn{elf.DT_NEEDED, 1, n})
	}
	sec := map[string]*elf.Section{}
	for _, s := range o.secs {
		sec[s.Name] = s
	}
	l = append(l, []dyn{{12, 0x1000, ""}, {13, sec[".fini"].Addr, ""}, {25, sec[".init_array"].Addr, ""}, {27, 8, ""}, {26, sec[".fini_array"].Addr, ""}, {28, 8, ""}, {elf.DT_GNU_HASH, 0x3b0, ""}, {5, 0x480, ""}, {6, 0x3d8, ""},
		{10, 0x8f, ""}, {11, 24, ""}, {21, 0, ""}, {3, sec[".got"].Addr, ""}, {2, 24, ""}, {20, 7, ""}, {23, 0x610, ""}, {7, 0x550, ""}, {8, 192, ""}, {9, 24, ""}, {30, 8, ""}, {elf.DT_FLAGS_1, 0x8000001, ""},
		{elf.DT_VERNEED, 0x520, ""}, {elf.DT_VERNEEDNUM, 1, ""}, {elf.DT_VERSYM, 0x510, ""}, {elf.DT_RELACOUNT, 3, ""}, {0, 0, ""}}...)
	return sec[".dynamic"].Offset, l
}

type dyn struct {
	tag  elf.DynTag
	val  uint64
	name string
}

// symbols are those of a file, or those that a program links with.
func (o *object) symbols(linked bool) []elf.Symbol {
	if o.own {
		return nil
	}
	l, _ := o.Symbols()
	if linked {
		l, _ = o.DynamicSymbols()
	}
	return l[:min(len(l), 50_000)]
}

func kindOf(o *object) string {
	switch o.Type {
	case elf.ET_REL:
		return "REL (Relocatable file)"
	case elf.ET_EXEC:
		return "EXEC (Executable file)"
	case elf.ET_CORE:
		return "CORE (Core file)"
	case elf.ET_NONE:
		return "NONE (None)"
	case elf.ET_DYN:
		_, l := o.dynamic()
		if slices.ContainsFunc(l, func(d dyn) bool { return d.tag == elf.DT_FLAGS_1 && d.val&uint64(elf.DF_1_PIE) != 0 }) {
			return "DYN (Position-Independent Executable file)"
		}
		return "DYN (Shared object file)"
	}
	return fmt.Sprintf("<unknown>: %x", uint16(o.Type))
}

var machines = map[elf.Machine]string{elf.EM_386: "Intel 80386", elf.EM_X86_64: "Advanced Micro Devices X86-64", elf.EM_ARM: "ARM", elf.EM_AARCH64: "AArch64", elf.EM_MIPS: "MIPS R3000", elf.EM_PPC: "PowerPC", elf.EM_PPC64: "PowerPC64",
	elf.EM_SPARC: "Sparc", elf.EM_SH: "Renesas / SuperH SH", elf.EM_68K: "MC68000", elf.EM_RISCV: "RISC-V", elf.EM_S390: "IBM S/390"}

func readelf(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "v") {
		return 0
	}
	f, st := parse(p, "a,all h,file-header l,program-headers,segments S,section-headers,sections e,headers s,syms,symbols ,dyn-syms d,dynamic r,relocs V,version-info A,arch-specific n,notes W,wide g,section-groups t,section-details C,demangle? u,unwind D,use-dynamic I,histogram x:,hex-dump p:,string-dump R:,relocated-dump w?,debug-dump z,decompress T,silent-truncation L,lint c,archive-index H,help", 1)
	if f == nil {
		if st != 0 {
			warn(p, "%s", readelfUsage)
		}
		return st
	}
	if len(f.args) == 0 || len(f.seq) == 0 {
		if len(f.args) == 0 && len(f.seq) > 0 {
			warn(p, "readelf: Warning: Nothing to do.")
		}
		warn(p, "%s", readelfUsage)
		return 1
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	for _, name := range f.args {
		if ctx.Err() != nil {
			break
		}
		if len(f.args) > 1 {
			o.s("\nFile: ", name, "\n")
		}
		x, err := readObject(ctx, p, name)
		switch {
		case err == nil, errors.Is(err, errCut):
		case errors.Is(err, errNotELF):
			status = 1
			if i, e := p.FS.Stat(loc(p, name)); e == nil && i.Len() < 4 {
				warn(p, "readelf: Error: %s: Failed to read file's magic number", name)
				continue
			}
			warn(p, "readelf: Error: Not an ELF file - it has the wrong magic bytes at the start")
			continue
		case isNotExist(err):
			status = 1
			warn(p, "readelf: Error: '%s': No such file", name)
			continue
		case isDir(p, name):
			status = 1
			warn(p, "readelf: Error: '%s' is not an ordinary file", name)
			continue
		default:
			status = 1
			warn(p, "readelf: Error: Input file '%s' is not readable.", name)
			continue
		}
		view{x, o, f}.show(ctx)
		if err != nil {
			o.flush()
			status = 1
			warn(p, "readelf: Error: Reading %d bytes extends past end of file for section headers", int(x.shsize)*int(x.shnum))
		}
	}
	return status
}

const readelfUsage = "Usage: readelf <option(s)> elf-file(s)\n Display information about the contents of ELF format files\n Options are: -a -h -l -S -g -t -e -s -n -r -u -d -V -A -c -D -L -x -p -R -z -w -I -W -T -H -v"

type view struct {
	*object
	o *out
	f *flags
}

func (v view) show(ctx context.Context) {
	f, o, x := v.f, v.o, v.object
	all, heads := f.has("a"), f.has("a", "e")
	if heads || f.has("h") {
		v.header()
	}
	wide := f.has("W")
	if heads || f.has("S", "t") {
		if !heads && !f.has("h") {
			o.f("There are %d section headers, starting at offset %#x:\n", x.shnum, x.shoff)
		}
		if len(x.secs) > 0 {
			v.sections(ctx, wide)
		}
	}
	if all || f.has("g") {
		o.s("\nThere are no section groups in this file.\n")
	}
	if heads || f.has("l") {
		v.segments(wide, !heads && !f.has("h"))
	}
	if all || f.has("d") {
		v.linking()
	}
	if (all || f.has("r")) && !slices.ContainsFunc(x.secs, func(s *elf.Section) bool { return s.Type == relocs || s.Type == elf.SHT_REL }) {
		o.s("\nThere are no relocations in this file.\n")
	}
	if all && x.Machine == elf.EM_X86_64 {
		o.s("No processor specific unwind information to decode\n")
	}
	if all || f.has("s", "dyn-syms") {
		v.table(ctx, ".dynsym", x.symbols(true), wide)
	}
	if all || f.has("s") {
		v.table(ctx, ".symtab", x.symbols(false), wide)
	}
	if (all || f.has("V")) && !slices.ContainsFunc(x.secs, func(s *elf.Section) bool { return s.Type == elf.SHT_GNU_VERSYM }) {
		o.s("\nNo version information found in this file.\n")
	}
	for _, d := range f.seq {
		if d.key == "x" || d.key == "p" {
			v.dump(ctx, d.val, d.key == "x")
		}
	}
}

func (v view) header() {
	x := v.object
	class, order, system := "ELF64", "2's complement, little endian", map[byte]string{0: "UNIX - System V", 3: "UNIX - GNU", 9: "UNIX - FreeBSD", 97: "ARM"}[x.raw[7]]
	if x.raw[4] == 1 {
		class = "ELF32"
	}
	if x.raw[5] == 2 {
		order = "2's complement, big endian"
	}
	phoff := uint64(x.ehsize)
	if x.phnum == 0 {
		phoff = 0
	}
	flags := fmt.Sprintf("%#x", x.flags)
	if x.Machine == elf.EM_ARM && x.flags>>24 == 5 {
		flags += ", Version5 EABI"
		if x.flags&0x200 != 0 {
			flags += ", soft-float ABI"
		} else if x.flags&0x400 != 0 {
			flags += ", hard-float ABI"
		}
	}
	v.o.s("ELF Header:\n  Magic:   ", fmt.Sprintf("% x ", x.raw[:16]), "\n")
	for _, l := range [][2]string{{"Class", class}, {"Data", order}, {"Version", "1 (current)"}, {"OS/ABI", or(system, fmt.Sprintf("<unknown: %x>", x.raw[7]))}, {"ABI Version", fmt.Sprint(x.raw[8])},
		{"Type", kindOf(x)}, {"Machine", or(machines[x.Machine], fmt.Sprintf("<unknown>: %#x", uint16(x.Machine)))}, {"Version", fmt.Sprintf("%#x", uint32(x.Version))}, {"Entry point address", fmt.Sprintf("%#x", x.Entry)},
		{"Start of program headers", fmt.Sprint(phoff, " (bytes into file)")}, {"Start of section headers", fmt.Sprint(x.shoff, " (bytes into file)")}, {"Flags", flags}, {"Size of this header", fmt.Sprint(x.ehsize, " (bytes)")},
		{"Size of program headers", fmt.Sprint(x.phsize, " (bytes)")}, {"Number of program headers", fmt.Sprint(x.phnum)}, {"Size of section headers", fmt.Sprint(x.shsize, " (bytes)")},
		{"Number of section headers", fmt.Sprint(x.shnum)}, {"Section header string table index", fmt.Sprint(x.last)}} {
		v.o.f("  %-34s %s\n", l[0]+":", l[1])
	}
}

// short cuts a name to n places, as readelf does unless it is told -W.
func short(s string, n int, wide bool) string {
	if s = printableName(s); wide || len(s) <= n {
		return s
	}
	return s[:max(0, n-5)] + "[...]"
}

func typeName(t elf.SectionType) string {
	s := strings.TrimPrefix(t.String(), "SHT_")
	if strings.HasPrefix(s, "GNU_VER") {
		s = s[4:]
	}
	return s
}

func (v view) sections(ctx context.Context, wide bool) {
	small := v.Class == elf.ELFCLASS32
	v.o.s("\nSection Headers:\n")
	switch {
	case small:
		v.o.s("  [Nr] Name              Type            Addr     Off    Size   ES Flg Lk Inf Al\n")
	case wide:
		v.o.s("  [Nr] Name              Type            Address          Off    Size   ES Flg Lk Inf Al\n")
	default:
		v.o.s("  [Nr] Name              Type             Address           Offset\n       Size              EntSize          Flags  Link  Info  Align\n")
	}
	for i, s := range v.secs {
		if budget.Rest(ctx) != nil {
			return
		}
		flags := ""
		for _, b := range []struct {
			f elf.SectionFlag
			c string
		}{{1, "W"}, {2, "A"}, {4, "X"}, {0x10, "M"}, {0x20, "S"}, {0x40, "I"}, {0x80, "L"}, {0x100, "O"}, {0x200, "G"}, {0x400, "T"}, {0x800, "C"}} {
			if s.Flags&b.f != 0 {
				flags += b.c
			}
		}
		name, kind := short(s.Name, 17, wide), typeName(s.Type)
		switch {
		case small || wide:
			w := 16
			if small {
				w = 8
			}
			v.o.f("  [%2d] %-17s %-15s %0*x %06x %06x %02x %3s %2d %3d %2d\n", i, name, kind, w, s.Addr, s.Offset, s.Size, s.Entsize, flags, s.Link, s.Info, s.Addralign)
		default:
			v.o.f("  [%2d] %-17s %-15s  %016x  %08x\n       %016x  %016x %3s    %4d  %4d     %d\n", i, name, kind, s.Addr, s.Offset, s.Size, s.Entsize, flags, s.Link, s.Info, s.Addralign)
		}
	}
	v.o.s("Key to Flags:\n  W (write), A (alloc), X (execute), M (merge), S (strings), I (info),\n  L (link order), O (extra OS processing required), G (group), T (TLS),\n  C (compressed), x (unknown), o (OS specific), E (exclude),\n  D (mbind), ")
	if v.Machine == elf.EM_X86_64 {
		v.o.s("l (large), ")
	}
	v.o.s("p (processor specific)\n")
}

func (v view) segments(wide, alone bool) {
	x := v.object
	if len(x.Progs) == 0 {
		v.o.s("\nThere are no program headers in this file.\n")
		return
	}
	if alone {
		v.o.f("\nElf file type is %s\nEntry point %#x\nThere are %d program headers, starting at offset %d\n", kindOf(x), x.Entry, x.phnum, x.ehsize)
	}
	small := x.Class == elf.ELFCLASS32
	v.o.s("\nProgram Headers:\n")
	switch {
	case small:
		v.o.s("  Type           Offset   VirtAddr   PhysAddr   FileSiz MemSiz  Flg Align\n")
	case wide:
		v.o.s("  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n")
	default:
		v.o.s("  Type           Offset             VirtAddr           PhysAddr\n                 FileSiz            MemSiz              Flags  Align\n")
	}
	for _, s := range x.Progs {
		mode := []byte("   ")
		for i, b := range []elf.ProgFlag{elf.PF_R, elf.PF_W, elf.PF_X} {
			if s.Flags&b != 0 {
				mode[i] = "RWE"[i]
			}
		}
		kind := strings.TrimPrefix(s.Type.String(), "PT_")
		if strings.Contains(kind, "+") || kind == s.Type.String() {
			kind = fmt.Sprintf("LOOS+%#x", uint32(s.Type)-0x60000000)
		}
		switch {
		case small:
			v.o.f("  %-14s 0x%06x 0x%08x 0x%08x 0x%05x 0x%05x %s %#x\n", kind, s.Off, s.Vaddr, s.Paddr, s.Filesz, s.Memsz, mode, s.Align)
		case wide:
			v.o.f("  %-14s 0x%06x 0x%016x 0x%016x 0x%06x 0x%06x %s %#x\n", kind, s.Off, s.Vaddr, s.Paddr, s.Filesz, s.Memsz, mode, s.Align)
		default:
			v.o.f("  %-14s 0x%016x 0x%016x 0x%016x\n                 0x%016x 0x%016x  %s    %#x\n", kind, s.Off, s.Vaddr, s.Paddr, s.Filesz, s.Memsz, mode, s.Align)
		}
		if s.Type == elf.PT_INTERP && s.Filesz < 4096 {
			b := make([]byte, s.Filesz)
			n, _ := s.ReadAt(b, 0)
			v.o.s("      [Requesting program interpreter: ", printableName(strings.TrimRight(string(b[:n]), "\x00")), "]\n")
		}
	}
	if len(x.secs) == 0 {
		return
	}
	v.o.s("\n Section to Segment mapping:\n  Segment Sections...\n")
	for i, s := range x.Progs[:min(len(x.Progs), 200)] {
		v.o.f("   %02d     ", i)
		for _, c := range x.secs[:min(len(x.secs), 200)] {
			if c.Flags&elf.SHF_ALLOC != 0 && s.Memsz > 0 && c.Addr >= s.Vaddr && c.Addr+c.Size <= s.Vaddr+s.Memsz && s.Type != elf.PT_PHDR && (c.Type != elf.SHT_NOBITS || s.Type == elf.PT_LOAD) {
				v.o.s(printableName(c.Name), " ")
			}
		}
		v.o.s("\n")
	}
}

func (v view) linking() {
	at, l := v.dynamic()
	if l == nil {
		v.o.s("\nThere is no dynamic section in this file.\n")
		return
	}
	v.o.f("\nDynamic section at offset %#x contains %d entries:\n  Tag        Type                         Name/Value\n", at, len(l))
	w := 16
	if v.Class == elf.ELFCLASS32 {
		w = 8
	}
	for _, d := range l {
		name, val := strings.TrimPrefix(d.tag.String(), "DT_"), fmt.Sprintf("%#x", d.val)
		switch d.tag {
		case elf.DT_NEEDED:
			val = "Shared library: [" + printableName(d.name) + "]"
		case elf.DT_PLTRELSZ, elf.DT_RELASZ, elf.DT_RELAENT, elf.DT_RELSZ, elf.DT_RELENT, elf.DT_STRSZ, elf.DT_SYMENT, elf.DT_INIT_ARRAYSZ, elf.DT_FINI_ARRAYSZ:
			val = fmt.Sprint(d.val, " (bytes)")
		case elf.DT_PLTREL:
			val = map[uint64]string{7: "RELA", 17: "REL"}[d.val] //nolint:misspell // the name of a section type
		case elf.DT_VERNEEDNUM, elf.DT_VERDEFNUM, elf.DT_RELACOUNT, elf.DT_RELCOUNT:
			val = fmt.Sprint(d.val)
		case elf.DT_FLAGS:
			if d.val&8 != 0 {
				val = "BIND_NOW"
			}
		case elf.DT_FLAGS_1:
			val = "Flags:"
			for _, b := range []struct {
				f elf.DynFlag1
				s string
			}{{elf.DF_1_NOW, " NOW"}, {elf.DF_1_NODELETE, " NODELETE"}, {elf.DF_1_NOOPEN, " NOOPEN"}, {elf.DF_1_PIE, " PIE"}} {
				if d.val&uint64(b.f) != 0 {
					val += b.s
				}
			}
		}
		v.o.f(" 0x%0*x %-20s %s\n", w, uint64(d.tag), "("+name+")", val) //nolint:gosec // as it is
	}
}

func (v view) table(ctx context.Context, name string, l []elf.Symbol, wide bool) {
	if len(l) == 0 {
		return
	}
	w := 16
	if v.Class == elf.ELFCLASS32 {
		w = 8
	}
	v.o.f("\nSymbol table '%s' contains %d entries:\n   Num:    Value%*s Size Type    Bind   Vis      Ndx Name\n", name, len(l)+1, w-7, "")
	v.o.f("%6d: %0*x %5d %-7s %-6s %-8s%4s %s\n", 0, w, 0, 0, "NOTYPE", "LOCAL", "DEFAULT", "UND", "")
	for i, s := range l {
		if budget.Rest(ctx) != nil {
			return
		}
		at, label, after := sectionIndex(s), s.Name, ""
		if elf.ST_TYPE(s.Info) == elf.STT_SECTION && label == "" && int(s.Section) < len(v.secs) {
			label = v.secs[s.Section].Name
		}
		if s.Version != "" && name == ".dynsym" {
			after = "@" + s.Version
			if s.Section == elf.SHN_UNDEF {
				after += fmt.Sprintf(" (%d)", s.VersionIndex.Index())
			}
		}
		v.o.s(fmt.Sprintf("%6d: %0*x %5d %-7s %-6s %-8s%4s %s%s\n", i+1, w, s.Value, s.Size, strings.TrimPrefix(elf.ST_TYPE(s.Info).String(), "STT_"), strings.TrimPrefix(elf.ST_BIND(s.Info).String(), "STB_"),
			strings.TrimPrefix(elf.ST_VISIBILITY(s.Other).String(), "STV_"), at, short(label, 21-len(after), wide), printableName(after)))
	}
}

func sectionIndex(s elf.Symbol) string {
	switch s.Section {
	case elf.SHN_UNDEF:
		return "UND"
	case elf.SHN_ABS:
		return "ABS"
	case elf.SHN_COMMON:
		return "COM"
	}
	return fmt.Sprint(int(s.Section))
}

func (v view) dump(ctx context.Context, name string, hex bool) {
	b, ok := v.data(name)
	if !ok {
		v.o.s("readelf: Warning: Section '", printableName(name), "' was not dumped because it does not exist\n")
		return
	}
	if len(b) == 0 {
		v.o.s("Section '", name, "' has no data to dump.\n")
		return
	}
	if !hex {
		v.o.s("\nString dump of section '", name, "':\n")
		for at := 0; at < len(b) && budget.Rest(ctx) == nil; {
			n := bytes.IndexByte(b[at:], 0)
			if n < 0 {
				n = len(b) - at
			}
			if n > 0 {
				v.o.f("  [%6x]  %s\n", at, printableName(string(b[at:at+n])))
			}
			at += n + 1
		}
		v.o.s("\n")
		return
	}
	at := uint64(0)
	for _, s := range v.secs {
		if s.Name == name {
			at = s.Addr
		}
	}
	v.o.s("\nHex dump of section '", name, "':\n")
	for i := 0; i < len(b) && budget.Rest(ctx) == nil; i += 16 {
		row, text := b[i:min(len(b), i+16)], []byte{}
		hexes := ""
		for j := range 16 {
			if j < len(row) {
				hexes += fmt.Sprintf("%02x", row[j])
				text = append(text, map[bool]byte{true: row[j], false: '.'}[row[j] >= 32 && row[j] < 127])
			} else {
				hexes += "  "
			}
			if j%4 == 3 {
				hexes += " "
			}
		}
		v.o.f("  0x%08x %s%s\n", at+uint64(i), hexes, text) //nolint:gosec // not negative
	}
	v.o.s("\n")
}
