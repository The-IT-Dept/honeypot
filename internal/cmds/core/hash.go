package core

import (
	"bufio"
	"context"
	"crypto/md5"  //nolint:gosec // md5sum
	"crypto/sha1" //nolint:gosec // sha1sum
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"hash"
	"io"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
)

var digests = map[string]func() hash.Hash{"md5": md5.New, "sha1": sha1.New, "sha224": sha256.New224, "sha256": sha256.New, "sha384": sha512.New384, "sha512": sha512.New}

func init() {
	for name, h := range map[string]func() hash.Hash{"md5sum": md5.New, "sha1sum": sha1.New, "sha224sum": sha256.New224,
		"sha256sum": sha256.New, "sha384sum": sha512.New384, "sha512sum": sha512.New} {
		bin(sum(h), name)
	}
	bin(cksum, "cksum")
	bin(oldSum, "sum")
	bin(baseCmd, "base64")
	bin(baseCmd, "base32")
}

func digest(ctx context.Context, p *shell.Proc, r io.Reader, h hash.Hash) (string, error) {
	if s, ok := longSum(ctx, p, r, h); ok {
		return s, ctx.Err()
	}
	_, err := io.Copy(h, &quit{ctx, r})
	return hex.EncodeToString(h.Sum(nil)), err
}

func sum(newHash func() hash.Hash) shell.Command {
	return func(ctx context.Context, p *shell.Proc) int {
		f, st := parse(p, "b,binary c,check t,text w,warn z,zero ,tag ,quiet ,status ,strict ,ignore-missing", 1)
		if f == nil {
			return st
		}
		o := stdout(p)
		defer o.flush()
		label := strings.ToUpper(strings.TrimSuffix(base(p), "sum"))
		if f.has("c") {
			return checkSums(ctx, p, f, o, newHash)
		}
		return inputs(ctx, p, f.args, func(name string, r io.Reader) bool {
			s, _ := digest(ctx, p, r, newHash())
			mark := " "
			if f.has("b") {
				mark = "*"
			}
			end := "\n"
			if f.has("z") {
				end = "\x00"
			} else if strings.ContainsAny(name, "\n\r\\") {
				o.s("\\")
				name = strings.NewReplacer("\\", `\\`, "\n", `\n`, "\r", `\r`).Replace(name)
			}
			if f.has("tag") {
				o.s(label, " (", name, ") = ", s, end)
			} else {
				o.s(s, " ", mark, name, end)
			}
			return o.flush()
		})
	}
}

func checkSums(ctx context.Context, p *shell.Proc, f *flags, o *out, newHash func() hash.Hash) int {
	kind := strings.ToUpper(strings.TrimSuffix(base(p), "sum"))
	size := newHash().Size() * 2
	split := func(s string) (want, name string, ok bool) {
		s = strings.TrimPrefix(strings.TrimLeft(s, " \t"), "\\")
		if rest, tag := strings.CutPrefix(s, kind+" ("); tag { // as --tag writes them
			if i := strings.LastIndex(rest, ") = "); i >= 0 {
				return rest[i+4:], rest[:i], len(rest[i+4:]) == size
			}
			return "", "", false
		}
		want, name, ok = strings.Cut(s, " ")
		if !ok || len(want) != size || len(name) < 2 || strings.Trim(want, "0123456789abcdefABCDEF") != "" {
			return "", "", false
		}
		return want, name[1:], true
	}
	return inputs2(ctx, p, f.args, func(file string, r io.Reader) int {
		if file == "-" {
			file = "'standard input'"
		}
		bad, unread, good, wrong, tried := 0, 0, 0, 0, 0
		l := newLines(ctx, r, o)
		for n := 1; ; n++ {
			b, _, ok := l.next()
			if !ok {
				break
			}
			if len(b) == 0 || b[0] == '#' {
				continue
			}
			want, name, ok := split(string(b))
			if !ok {
				if wrong++; f.has("w") {
					o.flush()
					errf(p, "%s: %d: improperly formatted %s checksum line", file, n, kind)
				}
				continue
			}
			tried++
			rd, err := open(ctx, p, name)
			if err != nil {
				if isNotExist(err) && f.has("ignore-missing") {
					continue
				}
				unread++
				o.flush()
				errf(p, "%s: %s", name, errno(err))
				if !f.has("status") {
					o.s(name, ": FAILED open or read\n")
				}
				continue
			}
			got, _ := digest(ctx, p, rd, newHash())
			if strings.EqualFold(got, want) {
				if good++; !f.has("quiet", "status") {
					o.s(name, ": OK\n")
				}
			} else if bad++; !f.has("status") {
				o.s(name, ": FAILED\n")
			}
		}
		o.flush()
		warning := func(n int, one, many string) {
			switch {
			case f.has("status") || n == 0:
			case n == 1:
				errf(p, "WARNING: 1 %s", one)
			default:
				errf(p, "WARNING: %d %s", n, many)
			}
		}
		if tried == 0 {
			return errf(p, "%s: no properly formatted checksum lines found", file)
		}
		warning(wrong, "line is improperly formatted", "lines are improperly formatted")
		warning(unread, "listed file could not be read", "listed files could not be read")
		warning(bad, "computed checksum did NOT match", "computed checksums did NOT match")
		if f.has("ignore-missing") && good+bad+unread == 0 {
			if !f.has("status") {
				errf(p, "%s: no file was verified", file)
			}
			return 1
		}
		if bad+unread > 0 || f.has("strict") && wrong > 0 {
			return 1
		}
		return 0
	})
}

// inputs2 is inputs for a function that has a status of its own. The worst one counts.
func inputs2(ctx context.Context, p *shell.Proc, names []string, f func(name string, r io.Reader) int) int {
	worst := 0
	st := inputs(ctx, p, names, func(name string, r io.Reader) bool {
		worst = max(worst, f(name, r))
		return ctx.Err() == nil
	})
	return max(st, worst)
}

var crcTable = func() (t [256]uint32) {
	for i := range t {
		c := uint32(i) << 24
		for range 8 {
			if c&(1<<31) != 0 {
				c = c<<1 ^ 0x04c11db7
			} else {
				c <<= 1
			}
		}
		t[i] = c
	}
	return t
}()

// posixCRC is cksum's checksum: the CRC of the data and then of its length.
func posixCRC(ctx context.Context, r io.Reader) (uint32, int64) {
	b := bufio.NewReaderSize(&quit{ctx, r}, 32<<10)
	var c uint32
	var n int64
	for {
		x, err := b.ReadByte()
		if err != nil {
			break
		}
		c = c<<8 ^ crcTable[byte(c>>24)^x]
		n++
	}
	for l := n; l > 0; l >>= 8 {
		c = c<<8 ^ crcTable[byte(c>>24)^byte(l)]
	}
	return ^c, n
}

func cksum(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a:,algorithm c,check l:,length z,zero ,tag ,untagged ,raw ,base64 ,debug", 1)
	if f == nil {
		return st
	}
	a := f.get("a", "crc")
	if a != "crc" && digests[a] == nil {
		errf(p, "invalid argument %s for %s", curly(a), curly("--algorithm"))
		warn(p, "Try '%s --help' for more information.", p.Name)
		return 1
	}
	o := stdout(p)
	defer o.flush()
	return inputs(ctx, p, f.args, func(name string, r io.Reader) bool {
		if a != "crc" {
			s, _ := digest(ctx, p, r, digests[a]())
			if f.has("untagged") {
				o.s(s, "  ", name, "\n")
			} else {
				o.s(strings.ToUpper(a), " (", name, ") = ", s, "\n")
			}
			return o.ok
		}
		c, n := posixCRC(ctx, r)
		if len(f.args) == 0 {
			name = ""
		} else {
			name = " " + name
		}
		return o.f("%d %d%s\n", c, n, name)
	})
}

func oldSum(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "r s,sysv", 1)
	if f == nil {
		return st
	}
	o := stdout(p)
	defer o.flush()
	return inputs(ctx, p, f.args, func(name string, r io.Reader) bool {
		b := bufio.NewReader(&quit{ctx, r})
		var c uint32
		var n int64
		for {
			x, err := b.ReadByte()
			if err != nil {
				break
			}
			if f.has("s") {
				c += uint32(x)
			} else {
				c = (c>>1 + c&1<<15 + uint32(x)) & 0xffff
			}
			n++
		}
		if f.has("s") {
			c = c&0xffff + c>>16
			c = c&0xffff + c>>16
			o.f("%d %d", c, (n+511)/512)
		} else {
			o.f("%05d %5d", c, (n+1023)/1024)
		}
		if len(f.args) > 0 {
			o.s(" ", name)
		}
		return o.s("\n")
	})
}

type coder interface {
	EncodeToString([]byte) string
	Decode(dst, src []byte) (int, error)
	DecodedLen(int) int
}

func baseCmd(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,decode i,ignore-garbage w:,wrap", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 0, 1) {
		return 1
	}
	var enc coder = base64.StdEncoding
	in, out, alphabet := 3, 4, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
	if strings.HasPrefix(base(p), "base32") {
		enc, in, out, alphabet = base32.StdEncoding, 5, 8, "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567="
	}
	wrap, err := strconv.Atoi(f.get("w", "76"))
	if err != nil || wrap < 0 {
		return errf(p, "invalid wrap size: %s", curly(f.get("w", "")))
	}
	name := "-"
	if len(f.args) > 0 {
		name = f.args[0]
	}
	r, err := open(ctx, p, name)
	if err != nil {
		return errf(p, "%s: %s", name, errno(err))
	}
	o := stdout(p)
	defer o.flush()
	buf := make([]byte, in*out*3*64)
	r = &quit{ctx, r}
	if !f.has("d") {
		col := 0
		for {
			n, err := io.ReadFull(r, buf)
			for s := enc.EncodeToString(buf[:n]); s != ""; {
				if wrap == 0 {
					o.s(s)
					col = 1
					break
				}
				k := min(len(s), wrap-col)
				o.s(s[:k])
				s = s[k:]
				if col += k; col == wrap {
					o.s("\n")
					col = 0
				}
			}
			if err != nil || !o.ok {
				break
			}
		}
		if col > 0 && wrap > 0 {
			o.s("\n")
		}
		return 0
	}
	// Decode group by group, so that output starts at once and stops at the first bad byte. Padding may be followed
	// by more, as when several encodings are joined.
	var group []byte
	dst := make([]byte, enc.DecodedLen(out)+1)
	bad := false
	for !bad && o.ok {
		n, err := r.Read(buf)
		for _, c := range buf[:n] {
			if c == '\n' {
				continue
			}
			if strings.IndexByte(alphabet, c) < 0 {
				if f.has("i") {
					continue
				}
				bad = true
				break
			}
			if group = append(group, c); len(group) == out {
				k, err := enc.Decode(dst, group)
				o.w(dst[:k])
				group = group[:0]
				if err != nil {
					bad = true
					break
				}
			}
		}
		if err != nil {
			break
		}
		o.flush()
	}
	if len(group) > 0 { // what there is of an unfinished group is still written
		n := len(group)
		for len(group) < out {
			group = append(group, '=')
		}
		if k, err := enc.Decode(dst, group); err == nil {
			o.w(dst[:k])
		} else if n > 1 {
			for i := range group[n:] {
				group[n+i] = 'A'
			}
			_, _ = enc.Decode(dst, group)
			o.w(dst[:n*in/out])
		}
		bad = true
	}
	o.flush()
	if bad {
		return errf(p, "invalid input")
	}
	return 0
}
