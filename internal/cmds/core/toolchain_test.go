package core_test

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/bomb"
)

// archived is an archive of l.
func archived(l ...[]byte) []byte {
	b := []byte("!<arch>\n")
	for i, x := range l {
		b = append(fmt.Appendf(b, "%-16s%-12d%-6d%-6d%-8o%-10d`\n", fmt.Sprintf("m%d.o/", i), 0, 0, 0, 0o644, len(x)), x...)
		if len(b)%2 > 0 {
			b = append(b, '\n')
		}
	}
	return b
}

// manySections is a relocatable file whose sections all have the same bytes, the first of them as their names.
func manySections(n, kind int, body []byte) []byte {
	le := binary.LittleEndian
	b := append([]byte("\x7fELF\x02\x01\x01"), make([]byte, 57)...)
	b[16], b[18], b[20], b[52], b[58] = 1, 62, 1, 64, 64
	le.PutUint16(b[60:], uint16(n)) //nolint:gosec // it is below 65536
	le.PutUint16(b[62:], 1)
	le.PutUint64(b[40:], uint64(64+len(body)))
	b = append(b, body...)
	for i := range n {
		h := make([]byte, 64)
		le.PutUint32(h[0:], 1)
		le.PutUint32(h[4:], uint32(kind)) //nolint:gosec // a small constant
		if i == 1 {
			le.PutUint32(h[4:], 3)
		}
		le.PutUint64(h[24:], 64)
		le.PutUint64(h[32:], uint64(len(body)))
		h[40], h[56] = 1, 24
		b = append(b, h...)
	}
	return b
}

// TestTheToolchainIsBounded gives the compiler driver, the assembler, the linker and what reads their files the largest of
// everything. That takes a minute, so without BOMB it is a part of them.
func TestTheToolchainIsBounded(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	object := manySymbols()
	nested := object
	for range 40 {
		nested = archived(nested)
	}
	many := make([][]byte, 60_000)
	for i := range many {
		many[i] = []byte("x")
	}
	files := map[string][]byte{
		"e.o":       object,
		"l.a":       archived(object, object[:len(object)/2]),
		"n.a":       nested,
		"many.a":    archived(many...),
		"names.a":   append(append([]byte("!<arch>\n"), fmt.Appendf(nil, "%-48s%-10d`\n", "//", 3_000_000)...), append(bytes.Repeat([]byte("n"), 3_000_000), bytes.Repeat(fmt.Appendf(nil, "%-48s%-10d`\n", "/0", 0), 40_000)...)...),
		"s.o":       manySections(65_000, 1, bytes.Repeat([]byte("a"), 2_000_000)),
		"moves.o":   manySections(60_000, 4, bytes.Repeat([]byte("\x01\x00\x00\x00\x00\x00\x00\x00"), 200_000)),
		"note.o":    manySections(60_000, 7, bytes.Repeat([]byte("\x04\x00\x00\x00\x04\x00\x00\x00\x03\x00\x00\x00GNU\x00abcd"), 100_000)),
		"dynamic.o": manySections(60_000, 6, bytes.Repeat([]byte("\x01\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00"), 100_000)),
		"symbols.o": manySections(60_000, 2, bytes.Repeat([]byte("\x01\x00\x00\x00\x12\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"), 50_000)),
		"nest.c":    []byte("#define f(x) x\nint main(){return " + strings.Repeat("f(", 5000) + "0" + strings.Repeat(")", 5000) + ";}\n"),
		"str.c":     []byte("#define s(x) " + strings.Repeat("#x ", 3000) + "\nchar *p=s(" + strings.Repeat("a", 1_500_000) + ");int main(){return 0;}\n"),
		"paste.c":   []byte("#define c(a,b) a##b\n#define d(x) c(x,x)\nint " + strings.Repeat("d(", 31) + "abcdefgh" + strings.Repeat(")", 31) + ";int main(){return 0;}\n"),
		"long.c":    []byte("#define S \"" + strings.Repeat("a", 1_000_000) + "\"\n" + strings.Repeat("S ", 100_000) + "\n"),
		"big.c":     []byte("char a[] = \"" + strings.Repeat("a", 6_000_000) + "\"; int b[2000000] = {[1999999] = 1}; int main(){return a[b[3]];}\n"),
		"missing.c": []byte("int main(){" + strings.Repeat("u();v();w();", 60_000) + "}\n"),
		"wrong.c":   []byte("int main(){" + strings.Repeat("a", 3_000_000) + "=1;" + strings.Repeat("\n?", 50_000) + "}\n"),
		"big.s":     []byte(".globl _start\n_start:\n" + strings.Repeat(" mov $1, %eax\nl: .ascii \"text\"\n", 200_000)),
		"fill.s":    []byte(".globl _start\n_start: .fill 2000000000, 8, 1\n.skip 1<<40\n.rept 100000000\nnop\n.endr\n"),
		"fork.c": []byte(`#include <string.h>
#include <unistd.h>
int main(int argc, char **argv) {
	for (int i = 0; i < 1500; i++) {
		if (argc == 2) memset(argv[1], 0, strlen(argv[1])), argv[0][0] = 'a' + i % 26;
		if (!fork()) return pause();
	}
}`),
		"args":    []byte(strings.Repeat("e.o ", 20_000)),
		"libs":    []byte(strings.Repeat("-lnone"+strings.Repeat("n", 100)+" ", 20_000)),
		"defines": []byte(strings.Repeat("-DA"+strings.Repeat("n", 100)+"=1 ", 10_000)),
	}
	var n atomic.Int32
	run := func(ctx context.Context, src string) {
		at := netip.AddrPortFrom(netip.AddrFrom4([4]byte{198, 18, 7, byte(n.Add(1))}), 4000) // what an earlier one left there holds memory still
		s := svc.NewSession(d.Bus, "ssh", at, 22)
		defer s.End()
		s.Log(event.Event{Kind: event.Login, Data: map[string]any{"accepted": true}})
		fs := d.Homes.For(shell.HomeKey(at.Addr())).As(0, 0)
		for f, b := range files {
			if strings.Contains(src, f) {
				if err := fs.WriteFile("/tmp/"+f, b, 0o755); err != nil {
					t.Fatal(err)
				}
			}
		}
		shell.New(shell.Options{Deps: d, Sess: s, User: "root", Stdin: strings.NewReader(""), Stdout: io.Discard, Stderr: io.Discard}).Run(ctx, "cd /tmp; "+src)
	}
	var l []string
	for _, f := range []string{"e.o", "l.a", "n.a", "many.a", "names.a", "s.o", "moves.o", "note.o", "dynamic.o", "symbols.o"} {
		for _, tool := range []string{"readelf -aW", "readelf -n", "readelf -x 1 -p 1 -x 2", "readelf -S --wide", "objdump -x", "objdump -d", "objdump -s", "objdump -tTr", "nm -a", "nm -D -C", "size -A", "size", "strings -a", "strip -o out", "ar t", "ar p", "ar x", "ar rcs out.a", "ar rcs l.a", "ranlib", "ld -r -o out", "ld -o out", "gcc -o out", "gcc -shared -o out.so", "file", "objcopy", "./"} {
			l = append(l, strings.Replace(tool+" "+f, "./ ", "./", 1))
		}
	}
	for _, f := range []string{"nest.c", "str.c", "paste.c", "long.c", "big.c", "missing.c", "wrong.c"} {
		for _, how := range []string{"gcc -E %s", "gcc -E %s | wc -c", "gcc -S -o - %s", "gcc -c %s", "gcc %s -o out && ./out", "gcc -g -Wall -Wextra %s", "gcc %[1]s %[1]s %[1]s", "gcc -MM %s", "x=$(gcc -E %s); y=$x$x$x"} {
			l = append(l, fmt.Sprintf(how, f))
		}
	}
	l = append(l, "as big.s -o out", "as fill.s -o out", "gcc -c big.s", "gcc big.s fill.s", "as big.s -o out.o && ld out.o -o out", "ld $(cat args) -o out", "gcc $(cat args)", "ar rcs out.a $(cat args)", "nm $(cat args)", "size $(cat args)", "gcc big.c $(cat libs)", "ld e.o $(cat libs)", "gcc $(cat defines) big.c", "gcc $(cat defines) -E - </dev/null", "ar rcs x.a big.c; ar rcs y.a x.a x.a; ar rcs x.a y.a y.a; ar t x.a; nm x.a; gcc x.a y.a",
		"gcc fork.c -o out; ./out $(seq 1 20000)", "gcc fork.c -o out; a=$(head -c 120000 /dev/zero | tr '\\0' a); ./out $a $a $a $a $a $a $a $a $a $a $a $a", "gcc fork.c -o out; a=$(head -c 120000 /dev/zero | tr '\\0' a); ./out $a",
		"gcc -include long.c -include long.c big.c", "gcc -x c - <big.c", "cat big.c | gcc -x c -E - | gcc -x c -")
	if _, whole := bomb.Whole(); !whole {
		var some []string
		for i, x := range l {
			if i%8 == 0 || strings.Contains(x, " -E ") || strings.HasPrefix(x, "gcc -c") || strings.Contains(x, "fork") {
				some = append(some, x)
			}
		}
		l = some
	}
	bomb.Lang{Funcs: l, Call: func(f string, _ []string) string { return f }, Run: run}.Keep(t, func(f string) string { return f }, nil)
	for _, f := range []string{"nm l.a", "readelf -aW s.o", "gcc missing.c", "ld n.a", "ar rcs out.a many.a"} {
		bomb.Run(t, f, func(ctx context.Context) { run(ctx, "while :; do "+f+" & "+f+"; done") })
	}
}
