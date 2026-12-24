package core

import (
	"context"
	"path"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(shred, "shred") }

func shred(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "f,force n:,iterations s:,size u ,remove? v,verbose x,exact z,zero ,random-source:", 1)
	if f == nil {
		return st
	}
	passes := 3
	if f.has("n") {
		n, err := strconv.Atoi(f.get("n", ""))
		if err != nil || n < 0 {
			return errf(p, "invalid number of passes: %s", curly(f.get("n", "")))
		}
		passes = min(n, 100)
	}
	if v := f.get("s", ""); f.has("s") {
		if _, ok := size(v); !ok {
			return errf(p, "invalid file size: %s", curly(v))
		}
	}
	if _, ok := choice(p, f, "remove", "--remove", "unlink wipe wipesync"); !ok {
		return 1
	}
	if len(f.args) == 0 {
		errf(p, "missing file operand")
		return mistake(p, 1)
	}
	total := passes
	if f.has("z") {
		total++
	}
	status := 0
	for _, n := range f.args {
		full, name := loc(p, n), quoteName(n)
		i, err := p.FS.Stat(full)
		if err == nil && i.Mode.IsDir() {
			err = syscall.EISDIR
		}
		if err == nil && !i.Mode.IsRegular() {
			status = errf(p, "%s: invalid file type", name)
			continue
		}
		b := []byte(nil)
		if err == nil {
			b = make([]byte, min((i.Len()+4095)/4096*4096, maxSlurp/4))
			if f.has("x") {
				b = b[:min(int64(len(b)), i.Len())]
			}
			if !f.has("z") {
				_, _ = noise().Read(b)
			}
			err = save(p, n, b, 0o600, false)
		}
		if err != nil {
			status = errf(p, "%s: failed to open for writing: %s", name, errno(err))
			continue
		}
		for k := 1; k <= total && f.has("v"); k++ {
			what := "random"
			switch {
			case k > passes:
				what = "000000"
			case passes > 3 && k > 1 && k < passes: // patterns go between random passes
				what = []string{"ffffff", "aaaaaa", "555555", "924924", "249249", "6db6db"}[k%6]
			}
			warn(p, "%s: %s: pass %d/%d (%s)...", p.Name, name, k, total, what)
		}
		p.Sleep(ctx, 20*time.Millisecond)
		if !f.has("u", "remove") {
			continue
		}
		if f.has("v") {
			warn(p, "%s: %s: removing", p.Name, name)
			dir, last := path.Split(n)
			was := name
			for k := len(last); k > 0; k-- {
				to := quoteName(dir + strings.Repeat("0", k))
				warn(p, "%s: %s: renamed to %s", p.Name, was, to)
				was = to
			}
		}
		if err := p.FS.Remove(full); err != nil {
			status = errf(p, "%s: failed to remove: %s", name, errno(err))
		} else if f.has("v") {
			warn(p, "%s: %s: removed", p.Name, name)
		}
	}
	return status
}
