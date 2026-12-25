package core

import (
	_ "embed"
	"strings"
	"testing"
)

//go:embed testdata/elf.tar.gz
var elfFiles string

// elfWant is what the tools of Ubuntu's binutils 2.42 say of those files.
//
//go:embed testdata/elf.txt
var elfWant string

func TestReadELF(t *testing.T) {
	b := newBox(t)
	fs := b.d.Homes.For("198.51.100.7").As(0, 0)
	if err := fs.WriteFile("/tmp/elf.tar.gz", []byte(elfFiles), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, c := range strings.Split(elfWant, "$ ")[1:] {
		line, want, _ := strings.Cut(c, "\n")
		if got, _ := b.as("root", "cd /tmp; [ -e h ] || tar xzf elf.tar.gz; "+line+" 2>&1"); got != want {
			t.Errorf("%s:\n%s\nwant\n%s", line, got, want)
		}
	}
}

// A machine with a compiler has an assembler and a linker, and its own programs are readable.
func TestBinutils(t *testing.T) {
	b := newBox(t)
	b.want("as --version | sed -n '1p;$p'; ld -v; objdump --version | head -1", "GNU assembler (GNU Binutils for Ubuntu) 2.42\nThis assembler was configured for a target of `x86_64-linux-gnu'.\nGNU ld (GNU Binutils for Ubuntu) 2.42\nGNU objdump (GNU Binutils for Ubuntu) 2.42\n")
	b.want("readelf -h /bin/ls | grep -E 'Class|Type|Machine'; nm /bin/ls 2>&1; readelf -d /bin/ls | grep NEEDED", "  Class:                             ELF64\n  Type:                              DYN (Position-Independent Executable file)\n"+
		"  Machine:                           Advanced Micro Devices X86-64\nnm: /bin/ls: no symbols\n 0x0000000000000001 (NEEDED)             Shared library: [libselinux.so.1]\n 0x0000000000000001 (NEEDED)             Shared library: [libpcre2-8.so.0]\n 0x0000000000000001 (NEEDED)             Shared library: [libc.so.6]\n")
	b.want("readelf -SW /bin/ls | awk '{print $1, $2}' | grep -A1 -w '16]\\|30]'; readelf -l /bin/ls | tail -11 | head -2", "[16] .text\n[17] .fini\n--\n[30] .shstrtab\nKey to\n   02     .interp .note.gnu.property .note.gnu.build-id .note.ABI-tag .gnu.hash .dynsym .dynstr .gnu.version .gnu.version_r .rela.dyn .rela.plt \n   03     .init .plt .plt.got .plt.sec .text .fini \n")
	b.want(`cd /tmp; printf '.globl _start\n_start: mov $60,%%eax\n syscall\n' > s.s; as s.s -o s.o && ld s.o -o s && readelf -h s.o | grep Type; nm s | cut -d' ' -f2-; ld none.o; echo $?`, "  Type:                              REL (Relocatable file)\nT _start\nld: cannot find none.o: No such file or directory\n1\n")
	kept := false
	for _, e := range b.events(ScriptRun) {
		kept = kept || e.Data["interpreter"] == "as" && strings.Contains(e.Command, "_start") && e.SHA256 != ""
	}
	if !kept {
		t.Error("the source given to as is not kept")
	}
	b.want(`cd /tmp; echo 'int main(){puts("hi");return 0;}' > c.c; gcc -w -c c.c && nm c.o; gcc -w c.c -o c; strip c && ./c; ar rcs lib.a c.o a_name_longer_than_that.c 2>&1; cp c.c a_name_longer_than_that.c; ar rcv lib.a c.o a_name_longer_than_that.c; ar t lib.a; mkdir x; cd x; ar x ../lib.a; cmp c.o ../c.o && ls`,
		"0000000000000000 T main\n                 U puts\nhi\nar: a_name_longer_than_that.c: No such file or directory\na - c.o\na - a_name_longer_than_that.c\nc.o\na_name_longer_than_that.c\na_name_longer_than_that.c\nc.o\n")
}

func FuzzObject(f *testing.F) {
	f.Add([]byte("\x7fELF\x01\x02\x01"))
	f.Add([]byte("!<arch>\n//                                              4         `\nab/\n"))
	b := newBox(f)
	fs := b.d.Homes.For("198.51.100.7").As(0, 0)
	_ = fs.WriteFile("/tmp/elf.tar.gz", []byte(elfFiles), 0o644)
	b.as("root", "cd /tmp; tar xzf elf.tar.gz")
	for _, n := range []string{"/tmp/h", "/tmp/c.o"} {
		if d, err := fs.ReadFile(n); err == nil {
			f.Add(d)
		}
	}
	f.Fuzz(func(t *testing.T, d []byte) {
		b.t = t
		if err := fs.WriteFile("/tmp/x", d, 0o644); err != nil {
			t.Skip()
		}
		b.as("root", "cd /tmp; readelf -aW -x .text -p .comment x; readelf -a x; nm -a x; objdump -xtTd x; size -A x; size x; ar tv x; ar p x | wc -c")
	})
}
