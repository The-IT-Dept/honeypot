package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

func init() { bin(split, "split") }

// maxPieces is how many files one split makes before the disk is "full".
const maxPieces = 2000

func split(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	for i, a := range args { // -5 is -l 5
		if a == "--" {
			break
		}
		if len(a) > 1 && a[0] == '-' && strings.Trim(a[1:], "0123456789") == "" && (i == 0 || len(args[i-1]) != 2 || args[i-1][0] != '-') {
			args[i] = "-l" + a[1:]
		}
	}
	f, st := parseArgs(p, "l:,lines b:,bytes C:,line-bytes n:,number d ,numeric-suffixes? x ,hex-suffixes? a:,suffix-length t:,separator u,unbuffered ,filter: ,additional-suffix: ,verbose e,elide-empty-files", 1, args)
	if f == nil {
		return st
	}
	mode, digits, start := "", "abcdefghijklmnopqrstuvwxyz", int64(0)
	fixed := false
	delim := byte('\n')
	seen := false
	for _, x := range f.seq {
		switch x.key {
		case "l", "b", "C", "n":
			if mode != "" {
				errf(p, "cannot split in more than one way")
				return mistake(p, 1)
			}
			mode = x.key
		case "d", "x", "numeric-suffixes", "hex-suffixes":
			base, kind := 10, "numerical"
			if digits = "0123456789"; x.key == "x" || x.key == "hex-suffixes" {
				base, kind, digits = 16, "hexadecimal", "0123456789abcdef"
			}
			if len(x.key) > 1 && x.val != "" {
				n, err := strconv.ParseUint(x.val, base, 31)
				if err != nil {
					errf(p, "%s: invalid start value for %s suffix", curly(x.val), kind)
					return mistake(p, 1)
				}
				start, fixed = int64(n), true //nolint:gosec // 31 bits
			}
		case "t":
			switch v := x.val; {
			case v == "":
				return errf(p, "empty record separator")
			case v != `\0` && len(v) > 1:
				return errf(p, "multi-character separator %s", curly(strings.ReplaceAll(v, `\`, `\\`)))
			case seen && delim != v[0]:
				return errf(p, "multiple separator characters specified")
			case v == `\0`:
				delim = 0
			default:
				delim = v[0]
			}
			seen = true
		}
	}
	if s := f.get("additional-suffix", ""); strings.Contains(s, "/") {
		errf(p, "invalid suffix %s, contains directory separator", curly(s))
		return mistake(p, 1)
	}
	if !operands(p, f, 0, 2) {
		return 1
	}
	in, prefix := "-", "x"
	if len(f.args) > 0 {
		in = f.args[0]
	}
	if len(f.args) > 1 {
		prefix = f.args[1]
	}
	alen := 2
	if v := f.get("a", ""); f.has("a") {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return errf(p, "invalid suffix length: %s", curly(v))
		}
		if n > 0 {
			alen, fixed = min(n, 4096), true
		}
	}
	// What each piece takes: n lines or bytes, or for -n one of so many chunks.
	n, pick, by := int64(1000), int64(0), ""
	if mode == "" {
		mode = "l"
	} else if v := f.get(mode, ""); mode == "n" {
		if by = v[:min(2, len(v))]; by == "l/" || by == "r/" {
			v = v[2:]
		} else {
			by = ""
		}
		k, of, some := strings.Cut(v, "/")
		if !some {
			k, of = "", v
		}
		var ok bool
		if n, ok = size(of); !ok || n < 1 {
			return errf(p, "invalid number of chunks: %s", curly(of))
		}
		n = min(n, 1<<60)
		if some {
			if pick, ok = size(k); !ok || pick < 1 || pick > n {
				return errf(p, "invalid chunk number: %s", curly(k))
			}
		}
		need := 1
		for room := int64(len(digits)); room < n+start && need < 16; room *= int64(len(digits)) {
			need++
		}
		if f.has("a") && fixed && need > alen {
			return errf(p, "the suffix length needs to be at least %d", need)
		}
		alen, fixed = max(alen, need), true
	} else {
		var ok bool
		if n, ok = size(v); !ok && v != "" && strings.Trim(v, "0123456789") == "" {
			n, ok = 1<<62, true
		}
		if !ok || n < 1 {
			return errf(p, "invalid number of %s: %s", map[bool]string{true: "bytes", false: "lines"}[mode == "b"], curly(v))
		}
	}
	var b []byte
	r, err := open(ctx, p, in)
	whole, isWhole := bigFile(r)
	if mode != "b" && (mode != "n" || by != "") {
		isWhole = false
	}
	if err == nil && !isWhole {
		b, err = slurp(ctx, r)
	}
	if err != nil {
		if isDir(p, in) {
			return errf(p, "%s: Is a directory", in)
		}
		return errf(p, "cannot open %s for reading: %s", quote(in), errno(err))
	}

	// suffix names file i, or returns "" when there are no names left. Unless the length was given, names grow: yz is
	// followed by zaaa.
	suffix := func(i int) string {
		lead, w := "", alen
		for {
			room := 1
			for k := 0; k < w && room < 1<<40; k++ {
				room *= len(digits)
			}
			if !fixed {
				room -= room / len(digits)
			}
			if i < room {
				break
			}
			if fixed {
				return ""
			}
			i -= room
			lead += digits[len(digits)-1:]
			w++
		}
		s := make([]byte, w)
		for j := w - 1; j >= 0; j-- {
			s[j] = digits[i%len(digits)]
			i /= len(digits)
		}
		return lead + string(s) + f.get("additional-suffix", "")
	}
	made, status := 0, 0
	var body *vfs.Body
	var from io.Reader // the next piece, when it is one of a big file
	put := func(part []byte) bool {
		if len(part) == 0 && from == nil && (f.has("e") || f.has("filter")) {
			return true
		}
		name := suffix(made + int(start))
		if name == "" {
			errf(p, "output file suffixes exhausted")
			return false
		}
		if name = prefix + name; made == maxPieces {
			errf(p, "%s: No space left on device", name)
			return false
		}
		made++
		if cmd := f.get("filter", ""); cmd != "" {
			if f.has("verbose") {
				_, _ = fmt.Fprintf(p.Stdout, "executing with FILE=%s\n", quoteName(name))
			}
			switch status = with(p, pieceOf(from, part), nil, nil).With("FILE="+name).Script(ctx, cmd); {
			case status > 128 && killedBy(status-128) != "":
				errf(p, "with FILE=%s, signal %s from command: %s", name, killedBy(status-128), cmd)
			case status != 0:
				errf(p, "with FILE=%s, exit %d from command: %s", name, status, cmd)
			}
			return status == 0 && ctx.Err() == nil
		}
		if f.has("verbose") {
			_, _ = fmt.Fprintf(p.Stdout, "creating file %s\n", quote(name))
		}
		var err error
		if body != nil {
			err = p.FS.WriteBody(loc(p, name), body, false, 0o666&^umask(p))
		} else {
			if from != nil {
				part, _ = slurp(ctx, from)
			}
			err = save(p, name, part, umasked, false)
		}
		if err != nil {
			errf(p, "%s: %s", name, errno(err))
			return false
		}
		return ctx.Err() == nil
	}
	failed := func() int { return or2(status, 1) }
	if isWhole {
		all := whole.left()
		sizes := func(i int64) int64 {
			if mode == "b" {
				return n
			}
			return all/n + int64(b2i(i < all%n))
		}
		if pick > 0 {
			for i := range pick - 1 {
				whole.at += sizes(i)
			}
			whole.end = whole.at + sizes(pick-1)
			_, _ = io.CopyBuffer(struct{ io.Writer }{p.Stdout}, &quit{ctx, whole}, make([]byte, 64<<10))
			return 0
		}
		if !cutUp(ctx, p, whole, sizes, func(b *vfs.Body, r io.Reader) bool { body, from = b, r; return put(nil) }) {
			return failed()
		}
		return 0
	}

	if mode == "n" {
		chunk := func(k int64) []byte { // of the bytes
			each, over := int64(len(b))/n, int64(len(b))%n
			from := k*each + min(k, over)
			to := from + each
			if k < over {
				to++
			}
			if by != "l/" {
				return b[from:to]
			}
			// The lines which begin in it.
			next := func(i int64) int64 {
				if i == 0 || i >= int64(len(b)) {
					return min(i, int64(len(b)))
				}
				if j := bytes.IndexByte(b[i-1:], delim); j >= 0 {
					return i + int64(j)
				}
				return int64(len(b))
			}
			return b[next(from):next(to)]
		}
		if by == "r/" {
			lines := splitDelim(b, delim)
			chunk = func(k int64) []byte {
				var part []byte
				for ; k < int64(len(lines)); k += n {
					part = append(part, lines[k]...)
				}
				return part
			}
		}
		if pick > 0 {
			_, _ = p.Stdout.Write(chunk(pick - 1))
			return 0
		}
		for k := range n {
			if !put(chunk(k)) {
				return failed()
			}
		}
		return 0
	}
	for len(b) > 0 {
		k := 0
		switch mode {
		case "b":
			k = int(min(n, int64(len(b))))
		case "l":
			for l := int64(0); l < n && k < len(b); l++ {
				k += len(cutLine(b[k:], delim))
			}
		case "C": // as many whole lines as fit, and a longer one in pieces
			for k < len(b) {
				l := len(cutLine(b[k:], delim))
				if int64(k+l) > n {
					if k == 0 {
						k = int(n)
					}
					break
				}
				k += l
			}
		}
		if !put(b[:k]) {
			return failed()
		}
		b = b[k:]
	}
	return 0
}

// cutLine is the first line of b with its end.
func cutLine(b []byte, delim byte) []byte {
	if i := bytes.IndexByte(b, delim); i >= 0 {
		return b[:i+1]
	}
	return b
}

func splitDelim(b []byte, delim byte) (l [][]byte) {
	for len(b) > 0 {
		x := cutLine(b, delim)
		l, b = append(l, x), b[len(x):]
	}
	return l
}

// killedBy is the name of a signal which ends a program, or "".
func killedBy(n int) string {
	return map[int]string{1: "HUP", 2: "INT", 3: "QUIT", 6: "ABRT", 9: "KILL", 11: "SEGV", 13: "PIPE", 14: "ALRM", 15: "TERM"}[n]
}

func or2(n, other int) int {
	if n != 0 {
		return n
	}
	return other
}

func pieceOf(r io.Reader, b []byte) io.Reader {
	if r != nil {
		return r
	}
	return bytes.NewReader(b)
}
