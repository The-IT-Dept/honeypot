package embedded

import (
	"bytes"
	"debug/elf"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/testkit"
)

func shout(l []byte) []byte { return bytes.ToUpper(l) }

func TestFilter(t *testing.T) {
	in := "$ \x1b[?2004hbash: one\r\nbash: two\r\nbatch\r\nba\nbash: \nx bash: three\nbash: cut"
	want := "$ bash: one\r\nBASH: TWO\r\nbatch\r\nba\nBASH: \nx bash: three\n"
	for size := 1; size <= len(in); size++ {
		var out bytes.Buffer
		f := &filter{w: &out, v: &Device{Mangled: []string{"bash: "}, Wording: shout}}
		// The sequence that is taken out always arrives whole, since the shell writes it so.
		parts := []string{in[:10]}
		for rest := in[10:]; rest != ""; {
			n := min(size, len(rest))
			parts, rest = append(parts, rest[:n]), rest[n:]
		}
		for _, p := range parts {
			if n, err := f.Write([]byte(p)); n != len(p) || err != nil {
				t.Fatal(n, err)
			}
		}
		if out.String() != want {
			t.Fatalf("in pieces of %d: %q", size, out.String())
		}
	}
}

// A line that never ends must not be held back for ever.
func TestFilterLetsGo(t *testing.T) {
	var out bytes.Buffer
	f := &filter{w: &out, v: &Device{Mangled: []string{"bash: "}, Wording: shout}}
	_, _ = f.Write([]byte("bash: " + strings.Repeat("x", 1<<20)))
	if out.Len() != 6+1<<20 || cap(f.held) > 2<<20 {
		t.Errorf("%d bytes came through", out.Len())
	}
}

func TestELF(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	b := ELF(d.Machine, "busybox", 4096)
	f, err := elf.NewFile(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	if f.Machine != elf.EM_ARM || f.Class != elf.ELFCLASS32 || f.Type != elf.ET_EXEC || len(f.Progs) != 1 || f.Progs[0].Filesz != 4096 {
		t.Errorf("%+v", f.FileHeader)
	}
}
