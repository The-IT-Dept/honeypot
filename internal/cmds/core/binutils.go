package core

import (
	"bytes"
	"context"
	"debug/elf"
	"errors"
	"fmt"
	"io"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	for name, run := range map[string]shell.Command{"nm": nm, "size": sizeCmd, "objdump": objdump, "as": assemble, "ld": link, "ar": ar, "strip": strip, "objcopy": strip, "ranlib": ranlib, "addr2line": addr2line} {
		if name == "ld" {
			bin(run, "ld", "ld.bfd", "x86_64-linux-gnu-ld")
			continue
		}
		bin(run, name, "x86_64-linux-gnu-"+name)
	}
}

// ofBinutils answers --version, and the short options that ask the same.
func ofBinutils(p *shell.Proc, short string) bool {
	n := strings.TrimPrefix(base(p), "x86_64-linux-gnu-")
	brief := n == "ld" && slices.Contains(p.Args, "-v")
	asked := len(p.Args) > 0 && len(p.Args[0]) == 2 && p.Args[0][0] == '-' && strings.Contains(short, p.Args[0][1:])
	if !brief && !asked && !slices.Contains(p.Args, "--version") {
		return false
	}
	title := "GNU " + map[string]string{"as": "assembler"}[n]
	if n != "as" {
		title += n
	}
	title += " (GNU Binutils for Ubuntu) 2.42\n"
	if brief || n == "ld" && slices.Contains(p.Args, "-V") {
		_, _ = io.WriteString(p.Stdout, title)
		if !brief {
			_, _ = io.WriteString(p.Stdout, "  Supported emulations:\n   elf_x86_64\n   elf32_x86_64\n   elf_i386\n   elf_iamcu\n   i386pep\n   i386pe\n")
		}
		return true
	}
	later, end := "(at your option) any later version.", ""
	switch n {
	case "as":
		later, end = "later.", "This assembler was configured for a target of `x86_64-linux-gnu'.\n"
	case "ld":
		later = "(at your option) a later version."
	}
	_, _ = io.WriteString(p.Stdout, title+"Copyright (C) 2024 Free Software Foundation, Inc.\nThis program is free software; you may redistribute it under the terms of\nthe GNU General Public License version 3 or "+later+"\nThis program has absolutely no warranty.\n"+end)
	return true
}

// bfd opens a file and complains as every tool of the library does.
func bfd(ctx context.Context, p *shell.Proc, name string) *object {
	x, err := readObject(ctx, p, name)
	switch {
	case err == nil:
		return x
	case isDir(p, name):
		errf(p, "Warning: '%s' is a directory", name)
	case isNotExist(err):
		errf(p, "'%s': No such file", name)
	case errors.Is(err, errNotELF), errors.Is(err, errCut):
		errf(p, "%s: %s", name, errNotELF)
	default:
		errf(p, "%s: %s", name, errno(err))
	}
	return nil
}

// objects calls show with every object named, a.out if there is none.
func objects(ctx context.Context, p *shell.Proc, names []string, show func(name string, x *object)) int {
	if len(names) == 0 {
		names = []string{"a.out"}
	}
	status := 0
	for _, n := range names {
		if ctx.Err() != nil {
			break
		}
		if x := bfd(ctx, p, n); x != nil {
			show(n, x)
		} else {
			status = 1
		}
	}
	return status
}

func nm(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "V") {
		return 0
	}
	f, st := parse(p, "a,debug-syms A,print-file-name o B C,demangle? D,dynamic g,extern-only u,undefined-only U,defined-only n,numeric-sort p,no-sort r,reverse-sort S,print-size j,just-symbols P,portability W,no-weak l,line-numbers s,print-armap f:,format ,size-sort t:,radix h,help", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	return objects(ctx, p, f.args, func(name string, x *object) {
		if len(f.args) > 1 {
			o.s("\n", name, ":\n")
		}
		l := x.symbols(f.has("D"))
		if x.src != "" && !f.has("D") {
			l = sourceSymbols(ctx, x)
		}
		if len(l) == 0 && (x.src == "" || f.has("D")) { // an object of gcc's has the name of its source at least
			o.flush()
			errf(p, "%s: no symbols", name)
			return
		}
		l = slices.DeleteFunc(slices.Clone(l), func(s elf.Symbol) bool {
			t, undefined := elf.ST_TYPE(s.Info), s.Section == elf.SHN_UNDEF
			return (t == elf.STT_FILE || t == elf.STT_SECTION) && !f.has("a") || s.Name == "" || f.has("u") && !undefined || f.has("U") && undefined || f.has("g") && elf.ST_BIND(s.Info) == elf.STB_LOCAL
		})
		switch {
		case f.has("n"):
			slices.SortStableFunc(l, func(a, b elf.Symbol) int { return int(min(1, max(-1, int64(a.Value)-int64(b.Value)))) }) //nolint:gosec // order only
		case !f.has("p"):
			slices.SortStableFunc(l, func(a, b elf.Symbol) int { return strings.Compare(a.Name, b.Name) })
		}
		if f.has("r") {
			slices.Reverse(l)
		}
		w := 16
		if x.Class == elf.ELFCLASS32 {
			w = 8
		}
		for _, s := range l {
			if budget.Rest(ctx) != nil {
				return
			}
			at := fmt.Sprintf("%0*x", w, s.Value)
			if s.Section == elf.SHN_UNDEF {
				at = strings.Repeat(" ", w)
			}
			if f.has("S") && s.Size > 0 {
				at += fmt.Sprintf(" %0*x", w, s.Size)
			}
			label := printableName(s.Name)
			if s.Version != "" {
				label += "@" + printableName(s.Version)
			}
			if f.has("j") {
				o.s(label, "\n")
				continue
			}
			if f.has("A", "o") {
				o.s(name, ":")
			}
			o.s(at, " ", classOf(x, s), " ", label, "\n")
		}
	})
}

// classOf is the class of a symbol as nm shows it.
func classOf(x *object, s elf.Symbol) string {
	c, weak := "t", elf.ST_BIND(s.Info) == elf.STB_WEAK
	switch {
	case s.Section == elf.SHN_UNDEF && weak:
		return "w"
	case s.Section == elf.SHN_UNDEF:
		return "U"
	case s.Section == elf.SHN_COMMON:
		return "C"
	case weak && elf.ST_TYPE(s.Info) == elf.STT_OBJECT:
		return "V"
	case weak:
		return "W"
	case s.Section == elf.SHN_ABS:
		c = "a"
	case int(s.Section) < len(x.secs):
		switch h := x.secs[s.Section]; {
		case h.Type == elf.SHT_NOBITS:
			c = "b"
		case h.Flags&elf.SHF_EXECINSTR != 0:
		case h.Flags&elf.SHF_WRITE != 0:
			c = "d"
		case h.Flags&elf.SHF_ALLOC != 0:
			c = "r"
		default:
			c = "n"
		}
	}
	if elf.ST_BIND(s.Info) == elf.STB_GLOBAL {
		return strings.ToUpper(c)
	}
	return c
}

var (
	definition = regexp.MustCompile(`(?m)^(static\s+)?[A-Za-z_][\w \t*]*?[ \t*]([A-Za-z_]\w*)\s*\([^;{}]*\)\s*\{`)
	called     = regexp.MustCompile(`\b([a-z_]\w*)\s*\(`)
	labels     = regexp.MustCompile(`(?m)^\s*\.?glob[a]?l\s+([A-Za-z_]\w*)`)
	notCalls   = strings.Fields("if while for switch return sizeof main defined")
)

// sourceSymbols are the names in what gcc or as made here.
func sourceSymbols(ctx context.Context, x *object) []elf.Symbol {
	var l []elf.Symbol
	seen, at := map[string]bool{}, uint64(0)
	text := slices.IndexFunc(x.secs, func(s *elf.Section) bool { return s.Name == ".text" })
	add := func(name string, section elf.SectionIndex, bind elf.SymBind) {
		if !seen[name] && len(l) < 500 {
			seen[name] = true
			s := elf.Symbol{Name: name, Info: elf.ST_INFO(bind, elf.STT_FUNC), Section: section}
			if section != elf.SHN_UNDEF {
				s.Value, at = x.secs[text].Addr+at, at+0x20+uint64(len(name)*7)
			}
			l = append(l, s)
		}
	}
	list, odd, _ := units(ctx, x.src)
	if !odd {
		at := func(name string) elf.SectionIndex {
			return elf.SectionIndex(max(0, slices.IndexFunc(x.secs, func(s *elf.Section) bool { return s.Name == name }))) //nolint:gosec // an index
		}
		for _, u := range list {
			for _, n := range u.Names() {
				bind := elf.STB_GLOBAL
				if n.Private {
					bind = elf.STB_LOCAL
				}
				switch {
				case !n.Defined:
					add(n.Name, elf.SHN_UNDEF, bind)
				case n.Func:
					add(n.Name, at(".text"), bind)
				case n.Zero:
					add(n.Name, at(".bss"), bind)
				case n.Fixed:
					add(n.Name, at(".rodata"), bind)
				default:
					add(n.Name, at(".data"), bind)
				}
			}
		}
		return l
	}
	for _, m := range labels.FindAllStringSubmatch(x.src, 500) {
		add(m[1], elf.SectionIndex(text), elf.STB_GLOBAL) //nolint:gosec // an index
	}
	for _, m := range definition.FindAllStringSubmatch(x.src, 500) {
		add(m[2], elf.SectionIndex(text), map[bool]elf.SymBind{true: elf.STB_LOCAL, false: elf.STB_GLOBAL}[m[1] != ""]) //nolint:gosec // an index
	}
	if len(seen) > 0 && !labels.MatchString(x.src) {
		for _, m := range called.FindAllStringSubmatch(literal.ReplaceAllString(x.src, ""), 2000) {
			if !slices.Contains(notCalls, m[1]) {
				add(m[1], elf.SHN_UNDEF, elf.STB_GLOBAL)
			}
		}
	}
	return l
}

func sizeCmd(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "V") {
		return 0
	}
	f, st := parse(p, "A B G d o x h,help t,totals ,format: ,radix:", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	first := true
	return objects(ctx, p, f.args, func(name string, x *object) {
		if f.has("A") {
			o.s(name, "  :\n", fmt.Sprintf("%-18s %6s   %s\n", "section", "size", "addr"))
			total := uint64(0)
			for _, s := range x.secs {
				if s.Type != elf.SHT_NULL && s.Type != elf.SHT_SYMTAB && s.Type != elf.SHT_STRTAB && (s.Type != relocs || s.Flags&elf.SHF_ALLOC != 0) || s.Name == ".dynstr" {
					total += s.Size
					o.f("%-18s %6d   %4d\n", printableName(s.Name), s.Size, s.Addr)
				}
			}
			o.f("%-18s %6d\n\n\n", "Total", total)
			return
		}
		var text, data, bss uint64
		for _, s := range x.secs {
			switch {
			case s.Flags&elf.SHF_ALLOC == 0:
			case s.Type == elf.SHT_NOBITS:
				bss += s.Size
			case s.Flags&elf.SHF_WRITE != 0:
				data += s.Size
			default:
				text += s.Size
			}
		}
		if first {
			o.s("   text\t   data\t    bss\t    dec\t    hex\tfilename\n")
		}
		first = false
		o.f("%7d\t%7d\t%7d\t%7d\t%7x\t%s\n", text, data, bss, text+data+bss, text+data+bss, name)
	})
}

var bfdNames = map[elf.Machine][2]string{elf.EM_X86_64: {"elf64-x86-64", "i386:x86-64"}, elf.EM_386: {"elf32-i386", "i386"}}

func objdump(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "v") {
		return 0
	}
	f, st := parse(p, "a,archive-headers f,file-headers p,private-headers h,section-headers,headers x,all-headers d,disassemble? D,disassemble-all S,source s,full-contents g,debugging t,syms T,dynamic-syms r,reloc R,dynamic-reloc j:,section M:,disassembler-options m:,architecture b:,target C,demangle? l,line-numbers w,wide z,disassemble-zeroes W?,dwarf ,no-show-raw-insn ,start-address: ,stop-address: i,info H,help", 1)
	if f == nil || !f.has("a", "f", "p", "h", "x", "d", "D", "S", "s", "g", "t", "T", "r", "R", "W", "i") {
		if f != nil || st != 0 {
			warn(p, "%s", objdumpUsage)
			return 2 - min(1, st)
		}
		return st
	}
	o := stdout(p)
	defer o.flush()
	return objects(ctx, p, f.args, func(name string, x *object) {
		format, known := bfdNames[x.Machine]
		if !known {
			format = [2]string{map[byte]string{1: "elf32", 2: "elf64"}[x.raw[4]] + map[byte]string{1: "-little", 2: "-big"}[x.raw[5]], "UNKNOWN!"}
		}
		o.s("\n", name, ":     file format ", format[0], "\n")
		if f.has("x") {
			o.s(name, "\n")
		}
		if f.has("f", "x") {
			_, links := x.dynamic()
			flags, names := 0, []string{}
			for _, b := range []struct {
				on   bool
				bit  int
				name string
			}{{x.Type == elf.ET_REL, 1, "HAS_RELOC"}, {x.Type == elf.ET_EXEC, 2, "EXEC_P"}, {x.src != "" || len(x.symbols(false)) > 0, 0x10, "HAS_SYMS"}, {links != nil && x.Type == elf.ET_DYN, 0x40, "DYNAMIC"}, {x.Type != elf.ET_REL, 0x100, "D_PAGED"}} {
				if b.on {
					flags, names = flags|b.bit, append(names, b.name)
				}
			}
			o.f("architecture: %s, flags 0x%08x:\n%s\nstart address 0x%0*x\n", format[1], flags, strings.Join(names, ", "), int(x.raw[4])*8, x.Entry)
		}
		o.s("\n")
		if f.has("h", "x") {
			view{x, o, f}.outline()
		}
		if f.has("t", "x") {
			o.s("SYMBOL TABLE:\n")
			l := x.symbols(false)
			if x.src != "" {
				l = sourceSymbols(ctx, x)
			}
			view{x, o, f}.symbolTable(ctx, l, false)
		}
		if f.has("T") {
			if _, l := x.dynamic(); l == nil {
				o.flush()
				errf(p, "%s: not a dynamic object", name)
			}
			o.s("DYNAMIC SYMBOL TABLE:\n")
			view{x, o, f}.symbolTable(ctx, x.symbols(true), true)
		}
		if f.has("d", "D", "S") {
			if !known {
				o.flush()
				errf(p, "can't disassemble for architecture UNKNOWN!\n")
				return
			}
			for _, s := range x.secs {
				if s.Flags&elf.SHF_EXECINSTR != 0 && s.Size > 0 {
					o.s("\nDisassembly of section ", printableName(s.Name), ":\n")
				}
			}
		}
	})
}

const objdumpUsage = "Usage: objdump <option(s)> <file(s)>\n Display information from object <file(s)>.\n At least one of the following switches must be given: -a -f -p -P -h -x -d -D -S -s -g -e -G -W -L -t -T -r -R -v -i -H"

func (v view) outline() {
	v.o.s("Sections:\nIdx Name          Size      VMA               LMA               File off  Algn\n")
	moved := map[int]bool{} // the sections that have relocations
	for _, r := range v.secs {
		if v.Type == elf.ET_REL && (r.Type == relocs || r.Type == elf.SHT_REL) {
			moved[int(r.Info)] = true
		}
	}
	n, w := 0, 16
	if v.Class == elf.ELFCLASS32 {
		w = 8
	}
	for i, s := range v.secs {
		if s.Type == elf.SHT_NULL || s.Type == elf.SHT_SYMTAB || s.Type == elf.SHT_STRTAB && s.Flags == 0 || s.Type == relocs && s.Flags&elf.SHF_ALLOC == 0 {
			continue
		}
		var has []string
		for _, b := range []struct {
			on   bool
			name string
		}{{s.Type != elf.SHT_NOBITS, "CONTENTS"}, {s.Flags&elf.SHF_ALLOC != 0, "ALLOC"}, {s.Flags&elf.SHF_ALLOC != 0 && s.Type != elf.SHT_NOBITS, "LOAD"}, {moved[i], "RELOC"}, {s.Flags&elf.SHF_WRITE == 0, "READONLY"},
			{s.Flags&elf.SHF_EXECINSTR != 0, "CODE"}, {s.Flags&elf.SHF_ALLOC != 0 && s.Flags&elf.SHF_EXECINSTR == 0 && s.Type != elf.SHT_NOBITS, "DATA"}} {
			if b.on {
				has = append(has, b.name)
			}
		}
		power := 0
		for a := s.Addralign; a > 1; a >>= 1 {
			power++
		}
		v.o.f("%3d %-13s %08x  %0*x  %0*x  %08x  2**%d\n                  %s\n", n, printableName(s.Name), s.Size, w, s.Addr, w, s.Addr, s.Offset, power, strings.Join(has, ", "))
		n++
	}
}

func (v view) symbolTable(ctx context.Context, l []elf.Symbol, linked bool) {
	if len(l) == 0 {
		v.o.s("no symbols\n")
	}
	w := 16
	if v.Class == elf.ELFCLASS32 {
		w = 8
	}
	for _, s := range l {
		if budget.Rest(ctx) != nil {
			return
		}
		at := map[elf.SectionIndex]string{elf.SHN_UNDEF: "*UND*", elf.SHN_ABS: "*ABS*", elf.SHN_COMMON: "*COM*"}[s.Section]
		if at == "" && int(s.Section) < len(v.secs) {
			at = v.secs[s.Section].Name
		}
		how := []byte("       ")
		if s.Section != elf.SHN_UNDEF {
			how[0] = map[elf.SymBind]byte{elf.STB_LOCAL: 'l', elf.STB_GLOBAL: 'g', elf.STB_WEAK: ' '}[elf.ST_BIND(s.Info)] | ' '
		}
		if elf.ST_BIND(s.Info) == elf.STB_WEAK {
			how[1] = 'w'
		}
		if c := map[elf.SymType]byte{elf.STT_FUNC: 'F', elf.STT_FILE: 'f', elf.STT_OBJECT: 'O'}[elf.ST_TYPE(s.Info)]; c != 0 {
			how[6] = c
		}
		name, version := printableName(s.Name), ""
		if linked {
			switch how[5] = 'D'; {
			case s.Version == "":
				version = "  Base       "
			case s.Section == elf.SHN_UNDEF:
				version = fmt.Sprintf(" %-12s", "("+printableName(s.Version)+")")
			default:
				version = fmt.Sprintf("  %-11s", printableName(s.Version))
			}
		}
		if t := elf.ST_TYPE(s.Info); t == elf.STT_FILE || t == elf.STT_SECTION {
			how[5] = 'd'
			name = or(name, at)
		}
		v.o.f("%0*x %s %s\t%0*x%s %s\n", w, s.Value, how, printableName(at), w, s.Size, version, name)
	}
	v.o.s("\n\n")
}

// assemble keeps the source, and makes of it an object that ld takes. What it says is recorded; it never runs.
func assemble(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "") {
		return 0
	}
	f, st := parse(p, "o:,output ,32 ,64 ,x32 g,gen-debug ,gstabs ,gdwarf-5 ,noexecstack ,execstack W,no-warn I: a? D K v ,defsym: ,strip-local-absolute R,reduce-memory-overheads", 1)
	if f == nil {
		return st
	}
	src := budget.NewText(ctx, maxSource, nil)
	files := f.args
	if len(files) == 0 {
		files = []string{"-"}
	}
	for _, n := range files {
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			warn(p, "Assembler messages:\nError: can't open %s for reading: %s", n, errno(err))
			return 1
		}
		_, _ = src.Write(b[:min(len(b), maxSource-src.Len()+1)])
	}
	name := or(f.get("o", ""), "a.out")
	if s := src.String(); s != "" {
		e := scriptEvent(p, "as", s)
		e.File = loc(p, files[0])
		e.SHA256, _ = p.Deps.Quarantine.Put(bytesOf(ctx, s))
		note(p, e)
	}
	if src.Err() != nil || !p.Sleep(ctx, 15*time.Millisecond) {
		return 1
	}
	b := builtELF(ctx, p, 1, src.String())
	if b == nil {
		return 1
	}
	if err := save(p, name, b, 0o644, false); err != nil {
		warn(p, "Assembler messages:\nFatal error: can't create %s: %s", name, errno(err))
		return 1
	}
	return 0
}

func link(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "V") {
		return 0
	}
	f, st := parse(p, "o:,output e:,entry m: L:,library-path l:,library s,strip-all S,strip-debug T:,script N,omagic n,nmagic O: z: r,relocatable ,static ,shared ,pie ,no-pie ,dynamic-linker: I: h:,soname ,gc-sections ,build-id? E,export-dynamic ,as-needed M,print-map ,start-group ,end-group ,oformat: ,Ttext: x X t,trace", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		return errf(p, "no input files")
	}
	src := budget.NewText(ctx, maxSlurp, nil)
	some := false
	status, started := 0, false
	for _, n := range f.args {
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			status = errf(p, "cannot find %s: %s", n, errno(err))
			continue
		}
		part, ours := sourceIn(b)
		switch {
		case ours:
			if some {
				src.WriteByte(0)
			}
			some = true
			src.WriteString(part)
			started = started || strings.Contains(part, "_start") || f.has("e") && strings.Contains(part, f.get("e", ""))
		case bytes.HasPrefix(b, []byte("\x7fELF")), bytes.HasPrefix(b, []byte("!<arch>\n")):
			started = true
		default:
			warn(p, "%s:%s: file format not recognized; treating as linker script\n%[1]s:%[2]s:1: syntax error", p.Name, n)
			return 1
		}
	}
	if status != 0 || !p.Sleep(ctx, 20*time.Millisecond) {
		return 1
	}
	if !started && !f.has("r", "shared") {
		errf(p, "warning: cannot find entry symbol %s; defaulting to 0000000000401000", f.get("e", "_start"))
	}
	name, kind := f.get("o", "a.out"), uint16(3)
	if f.has("r") {
		kind = 1
	}
	var b []byte
	if src.Err() == nil {
		b = builtELF(ctx, p, kind, src.String())
	}
	if b == nil {
		return errf(p, "final link failed: %s", errno(syscall.ENOMEM))
	}
	if err := save(p, name, b, 0o755, false); err != nil {
		return errf(p, "cannot open output file %s: %s", name, errno(err))
	}
	_ = p.FS.Chmod(loc(p, name), 0o777&^umask(p))
	return 0
}

// strip and objcopy leave a program as it was: nobody can tell from what it says of itself.
func strip(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "V") {
		return 0
	}
	copies := strings.HasSuffix(base(p), "objcopy")
	f, st := parse(p, "s,strip-all g,strip-debug S d ,strip-unneeded ,only-keep-debug R:,remove-section K:,keep-symbol N:,strip-symbol o: p,preserve-dates D U x,discard-all X,discard-locals w,wildcard v,verbose I:,input-target O:,output-target B:,binary-architecture j:,only-section ,strip-section-headers ,add-section: ,set-section-flags: ,add-gnu-debuglink: ,compress-debug-sections? h,help", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		warn(p, "Usage: %s", map[bool]string{true: "objcopy [option(s)] in-file [out-file]\n Copies a binary file, possibly transforming it in the process", false: "strip <option(s)> in-file(s)\n Removes symbols and sections from files"}[copies])
		return 1
	}
	in, out := f.args, f.get("o", "")
	if copies && len(in) == 2 {
		in, out = in[:1], in[1]
	}
	return objects(ctx, p, in, func(name string, _ *object) {
		if out != "" {
			if b, err := slurpFile(ctx, p, name); err == nil {
				_ = drop(p, out, b, 0o755)
			}
		}
	})
}

func ranlib(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "vV") {
		return 0
	}
	f, st := parse(p, "D U t", 1)
	if f == nil {
		return st
	}
	for _, n := range f.args {
		if b, err := slurpFile(ctx, p, n); err != nil {
			return errf(p, "'%s': No such file", n)
		} else if !bytes.HasPrefix(b, []byte("!<arch>\n")) {
			return errf(p, "%s: %s", n, errNotELF)
		}
	}
	return 0
}

func addr2line(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "v") {
		return 0
	}
	f, st := parse(p, "e:,exe a,addresses b:,target f,functions s,basenames i,inlines p,pretty-print C,demangle? j:,section h,help", 1)
	if f == nil {
		return st
	}
	if bfd(ctx, p, f.get("e", "a.out")) == nil {
		return 1
	}
	o := stdout(p)
	defer o.flush()
	one := func(a string) {
		if f.has("a") {
			n, _ := strconv.ParseUint(strings.TrimPrefix(a, "0x"), 16, 64)
			o.f("0x%016x\n", n)
		}
		if f.has("f") {
			o.s("??\n")
		}
		o.s("??:0\n")
	}
	for _, a := range f.args {
		one(a)
	}
	if len(f.args) == 0 {
		for l := newLines(ctx, p.Stdin, o); ; {
			b, _, ok := l.next()
			if !ok {
				break
			}
			one(string(b))
		}
	}
	return 0
}

const maxFileName = 255

type arMember struct {
	name string
	data []byte
}

// ar keeps archives in the common format, so that a library somebody makes here is what they can take away.
func ar(ctx context.Context, p *shell.Proc) int {
	if ofBinutils(p, "V") {
		return 0
	}
	if len(p.Args) < 2 {
		warn(p, "Usage: ar [emulation options] [-]{dmpqrstx}[abcDfilMNoOPsSTuvV] [--plugin <name>] [member-name] [count] archive-file file...\n       ar -M [<mri-script]")
		return 1
	}
	how, file, names := strings.TrimPrefix(p.Args[0], "-"), p.Args[1], p.Args[2:]
	op, talks := strings.IndexAny(how, "dpqrstx"), strings.Contains(how, "v")
	if bad := strings.Trim(how, "abcdDfilmMNoOpPqrsStTuvVx"); bad != "" || op < 0 {
		if bad != "" {
			errf(p, "invalid option -- '%c'", bad[0])
		}
		warn(p, "Usage: ar [emulation options] [-]{dmpqrstx}[abcDfilMNoOPsSTuvV] [--plugin <name>] [member-name] [count] archive-file file...\n       ar -M [<mri-script]")
		return 1
	}
	o := stdout(p)
	defer o.flush()
	b, err := slurpFile(ctx, p, file)
	makes := how[op] == 'r' || how[op] == 'q'
	var l []arMember
	switch {
	case err != nil && (!makes || !isNotExist(err)):
		return errf(p, "%s: %s", file, errno(err))
	case err == nil:
		var ok bool
		if l, ok = unpackAr(b); !ok {
			return errf(p, "%s: %s", file, errNotELF)
		}
	}
	index := func(n string) int {
		n = path.Base(n)
		return slices.IndexFunc(l, func(m arMember) bool { return m.name == n })
	}
	switch how[op] {
	case 's':
		return 0
	case 'r', 'q', 'd':
		if err != nil && !strings.Contains(how, "c") {
			o.flush()
			errf(p, "creating %s", file)
		}
		for _, n := range names {
			if budget.Rest(ctx) != nil {
				return 1
			}
			at := index(n)
			if how[op] == 'd' {
				if at >= 0 {
					l = slices.Delete(l, at, at+1)
				}
				continue
			}
			b, err := slurpFile(ctx, p, n)
			if err != nil {
				return errf(p, "%s: %s", n, errno(err))
			}
			did := "a - "
			if at >= 0 && how[op] == 'r' {
				did, l[at].data = "r - ", b
			} else {
				l = append(l, arMember{path.Base(n), b})
			}
			if talks {
				o.s(did, n, "\n")
			}
		}
		all, err := packAr(ctx, l)
		if err != nil {
			return errf(p, "%s: %s", file, errno(syscall.ENOMEM))
		}
		if err := drop(p, file, all, umasked); err != nil {
			return errf(p, "%s: %s", file, errno(err))
		}
		return 0
	}
	wanted := map[string]bool{}
	for _, n := range names {
		wanted[path.Base(n)] = true
		if budget.Rest(ctx) != nil {
			return 1
		}
		if index(n) < 0 {
			o.s("no entry ", n, " in archive\n")
		}
	}
	for _, m := range l {
		if budget.Rest(ctx) != nil || len(names) > 0 && !wanted[m.name] {
			continue
		}
		switch how[op] {
		case 't':
			if talks {
				o.f("rw-r--r-- 0/0 %6d Jan  1 00:00 1970 ", len(m.data))
			}
			o.s(m.name, "\n")
		case 'p':
			if talks {
				o.s("\n<", m.name, ">\n\n")
			}
			o.w(m.data)
		case 'x':
			if talks {
				o.s("x - ", m.name, "\n")
			}
			if err := drop(p, m.name, m.data, umasked); err != nil {
				return errf(p, "%s: %s", m.name, errno(err))
			}
		}
	}
	return 0
}

func packAr(ctx context.Context, l []arMember) ([]byte, error) {
	b, long := budget.NewText(ctx, 2*maxSlurp, nil), budget.NewText(ctx, maxSource, nil)
	b.WriteString("!<arch>\n")
	names := make([]string, len(l))
	for i, m := range l {
		if names[i] = m.name + "/"; len(m.name) > 15 {
			names[i] = fmt.Sprint("/", long.Len())
			long.WriteString(m.name + "/\n")
		}
	}
	put := func(name, rest, names string, data []byte) {
		n := len(names) + len(data)
		fmt.Fprintf(b, "%-16s%s%-10d`\n", name, rest, n)
		b.WriteString(names)
		_, _ = b.Write(data)
		if n%2 == 1 {
			b.WriteByte('\n')
		}
	}
	if long.Len() > 0 {
		put("//", strings.Repeat(" ", 32), long.String(), nil)
	}
	for i, m := range l {
		put(names[i], fmt.Sprintf("%-12d%-6d%-6d%-8s", 0, 0, 0, "644"), "", m.data)
	}
	for _, t := range []*budget.Text{long, b} {
		if t.Err() != nil {
			return nil, t.Err()
		}
	}
	if l := bytesOf(ctx, b.String()); l != nil {
		return l, nil
	}
	return nil, budget.ErrSpent
}

func unpackAr(b []byte) ([]arMember, bool) {
	b, ok := bytes.CutPrefix(b, []byte("!<arch>\n"))
	if !ok {
		return nil, false
	}
	var l []arMember
	long := ""
	for len(b) >= 60 && len(l) < 10_000 {
		name := strings.TrimRight(string(b[:16]), " ")
		n, err := strconv.Atoi(strings.TrimRight(string(b[48:58]), " "))
		if err != nil || n < 0 || n > len(b)-60 {
			return nil, false
		}
		data := b[60 : 60+n]
		switch at, err := strconv.Atoi(strings.TrimPrefix(name, "/")); {
		case name == "//":
			long = string(data)
			name = ""
		case name == "/", name == "/SYM64/":
			name = ""
		case name[:min(1, len(name))] == "/" && err == nil && at >= 0 && at < len(long):
			name, _, _ = strings.Cut(long[at:min(len(long), at+maxFileName+1)], "/") // which all of them may share
		default:
			name = strings.TrimSuffix(name, "/")
		}
		if name = path.Base("/" + name); name != "/" && name != ".." {
			l = append(l, arMember{name, data})
		}
		b = b[min(len(b), 60+n+n%2):]
	}
	return l, true
}
