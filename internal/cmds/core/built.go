package core

import (
	"bytes"
	"compress/flate"
	"context"
	"encoding/binary"
	"hash/crc32"
	"io"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cc"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { shell.Built = built }

// codeAt is where the code of a program starts, which is its source, packed: it looks as random, and goes wherever the
// file is copied to.
const codeAt = 0x1060

// codeOf makes the code of a program.
func codeOf(src string) []byte {
	var b bytes.Buffer
	w, _ := flate.NewWriter(&b, flate.BestCompression)
	_, _ = io.WriteString(w, src)
	_ = w.Close()
	return binary.LittleEndian.AppendUint32(b.Bytes(), crc32.ChecksumIEEE([]byte(src)))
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
// those that people bring do at their first try.
func built(program []byte) shell.Command {
	src, ok := sourceIn(program)
	if !ok {
		return nil
	}
	return func(ctx context.Context, p *shell.Proc) int {
		unknown := func(what string) {
			e := scriptEvent(p, "a.out", src)
			e.Data["unsupported"] = what
			note(p, e)
		}
		x, err := cc.Parse(src)
		if err != nil {
			unknown("source")
			return aborted(p, "Segmentation fault (core dumped)", 139)
		}
		m := p.Deps.Machine
		status, said := x.Run(ctx, cc.Host{
			Out: func(s string) error { _, err := io.WriteString(p.Stdout, s); return err },
			Err: func(s string) error { _, err := io.WriteString(p.Stderr, s); return err },
			In:  inputLines(p),
			Sleep: func(d time.Duration) bool {
				for ; d > time.Minute; d -= time.Minute {
					if !p.Sleep(ctx, time.Minute) {
						return false
					}
				}
				return p.Sleep(ctx, d)
			},
			Now: func() time.Time { return now(p) }, Getenv: p.Getenv,
			System: func(c string) int { return child(p).Script(ctx, c) },
			Read: func(name string) (string, error) {
				b, err := p.FS.ReadFile(loc(p, name))
				return string(b[:min(len(b), 1<<20)]), err
			},
			Write: func(name, data string, end bool) error { return save(p, name, []byte(data), umasked, end) },
			Name:  m.Hostname, UID: p.User.UID, GID: p.User.GID, PID: pid(p), PPID: pid(p) - 1, CPUs: m.CPUs,
			Args: append([]string{p.Name}, p.Args...), Missing: unknown,
		})
		if said != "" {
			return aborted(p, said, status)
		}
		return status
	}
}

// aborted says what the shell says of a program that a signal ended.
func aborted(p *shell.Proc, said string, status int) int {
	_, _ = io.WriteString(p.Stderr, said+"\n")
	return status
}

// literals are the texts of a source, which are in the program as they are.
func literals(src string) string {
	var b strings.Builder
	for _, m := range literal.FindAllString(src, 2000) {
		if s, _, ok := pyString(m, false); ok {
			b.WriteString(s + "\x00")
		}
	}
	return b.String()
}
