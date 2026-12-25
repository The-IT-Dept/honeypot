package core

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"

	"github.com/the-it-dept/honeypot/internal/budget"
	"github.com/the-it-dept/honeypot/internal/cmds/core/cc"
	"github.com/the-it-dept/honeypot/internal/cmds/core/unix"
	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { shell.Built = built }

// codeAt is where the code of a program starts, which is its source, packed: it looks as random, and goes wherever the
// file is copied to.
const codeAt = 0x1060

// codeOf makes the code of a program, or nil if it is too much.
func codeOf(ctx context.Context, src string) []byte {
	b := budget.NewText(ctx, maxSlurp, nil)
	w, _ := flate.NewWriter(b, flate.BestCompression)
	sum := uint32(0)
	for at := 0; at < len(src); at += 64 << 10 {
		part := []byte(src[at:min(len(src), at+64<<10)])
		sum = crc32.Update(sum, crc32.IEEETable, part)
		if _, err := w.Write(part); err != nil || budget.Rest(ctx) != nil {
			return nil
		}
	}
	if w.Close() != nil {
		return nil
	}
	if _, err := b.Write(binary.LittleEndian.AppendUint32(nil, sum)); err != nil {
		return nil
	}
	return bytesOf(ctx, b.String())
}

// bytesOf is a copy of s, which counts for as long as the command runs, or nil when there is no room for it.
func bytesOf(ctx context.Context, s string) []byte {
	if budget.From(ctx).Charge(int64(len(s))) != nil {
		return nil
	}
	return append(make([]byte, 0, len(s)), s...)
}

// sourceIn is what a program or an object was made from, if gcc made it here.
func sourceIn(program []byte) (string, bool) {
	if len(program) < codeAt+8 || !bytes.HasPrefix(program, []byte("\x7fELF\x02")) {
		return "", false
	}
	r := bytes.NewReader(program[codeAt:])
	b, err := io.ReadAll(io.LimitReader(flate.NewReader(r), maxSource))
	var sum [4]byte
	if _, short := io.ReadFull(r, sum[:]); err != nil || short != nil || len(b) == 0 || binary.LittleEndian.Uint32(sum[:]) != crc32.ChecksumIEEE(b) {
		return "", false
	}
	return string(b), true
}

// built finds what follows the source of a program that gcc made here. One that it cannot follow crashes, as many of
// those that people bring do at their first try, and what was missing is written down.
func built(program []byte) shell.Command {
	src, ok := sourceIn(program)
	if !ok {
		return nil
	}
	return func(ctx context.Context, p *shell.Proc) int {
		if !shell.Charge(ctx, int64(len(src))) { // it is kept as long as the program runs, for what may have to be written down
			return 137
		}
		unknown := func(what string) {
			e := scriptEvent(p, "a.out", src)
			e.Data["unsupported"] = what
			note(p, e)
		}
		l, odd, big := units(ctx, src)
		var x *cc.Program
		if !odd {
			var err error
			x, _, _, err = cc.Link(ctx, l, inGcc, false)
			big = err != nil
		}
		if big || ctx.Err() != nil { // as where there is no memory to load it
			_ = p.Signal(pid(p), 9)
			return 137
		}
		if x == nil {
			unknown("source")
			_ = p.Signal(pid(p), 11)
			return 139
		}
		sys := unix.New(ctx, p)
		var calls atomic.Int32
		sys.Calls = func(to netip.AddrPort) { // a scanner has more than anybody wants to read
			if calls.Add(1) <= 50 {
				note(p, event.Event{Kind: event.Forward, User: p.User.Name, Data: map[string]any{"target": to.String(), "via": "a.out"}})
			}
		}
		return x.Run(sys, cc.Options{Argv: append([]string{p.Name}, p.Args...), Env: p.Environ(), Unknown: unknown})
	}
}

// literals are the texts of a source, which are in the program as they are. None goes over the end of a line.
func literals(ctx context.Context, src string) string {
	b := budget.NewText(ctx, maxSlurp, nil)
	for n := 2000; n > 0 && src != "" && budget.Rest(ctx) == nil; {
		part := src
		if len(part) > 64<<10 {
			if i := strings.IndexByte(src[64<<10:], '\n'); i >= 0 {
				part = src[:64<<10+i+1]
			}
		}
		src = src[len(part):]
		for _, m := range literal.FindAllString(part, n) {
			n--
			if s, _, ok := pyString(m, false); ok {
				b.WriteString(s)
				b.WriteByte(0)
			}
		}
	}
	return b.String()
}
