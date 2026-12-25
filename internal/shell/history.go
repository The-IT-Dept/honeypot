package shell

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/vfs"
)

func (r *runner) builtinHistory(ctx context.Context, args []string) int {
	s := r.sh
	var clean, del, print, store bool
	file := byte(0)
	where := ""
	args, st := r.flagArgs("history", args, "canrwps", "d", func(c byte, val string) int {
		switch c {
		case 'c':
			clean = true
		case 'd':
			del, where = true, val
		case 'p':
			print = true
		case 's':
			store = true
		default:
			if file != 0 && file != c {
				r.errorf("history: cannot use more than one of -anrw")
				return 1
			}
			file = c
		}
		return 0
	})
	if st != 0 {
		return st
	}
	if clean {
		s.mu.Lock()
		s.history, s.saved, s.times = nil, 0, nil
		s.mu.Unlock()
		if file == 0 {
			return 0
		}
	}
	s.mu.Lock()
	h, times := slices.Clone(s.history), slices.Clone(s.times)
	s.mu.Unlock()
	switch {
	case store:
		if len(args) > 0 {
			r.dropLast("history") // the command itself is not kept
			s.remember(strings.Join(args, " "), r.sys.Now())
		}
		return 0
	case print:
		r.dropLast("history")
		for _, a := range args {
			x := r.bang(a)
			if x.bad != "" {
				r.errorf("%s", x.bad)
				r.errorf("history: %s: history expansion failed", a)
				st = 1
				continue
			}
			r.print(ctx, "history", x.line+"\n")
		}
		return st
	case del:
		return r.forgetHistory(where, h)
	case file != 0:
		name := r.historyFile()
		if len(args) > 0 {
			name = vfs.Abs(r.dir, args[0])
		}
		if name == "" {
			return 0
		}
		switch file {
		case 'w':
			_ = r.sys.FS.WriteFile(name, []byte(strings.Join(append(h, ""), "\n")), 0o600)
		case 'a':
			r.saveHistory(name)
		default:
			b, err := r.sys.FS.ReadFile(name)
			if err != nil {
				r.errorf("history: %s: cannot read: %s", name, errText(err))
				return 1
			}
			if file == 'r' {
				r.readHistory(b)
			}
		}
		if file != 'r' && file != 'n' {
			s.mu.Lock()
			s.saved = len(s.history)
			s.mu.Unlock()
		}
		return 0
	}
	n := len(h)
	if len(args) > 0 {
		k, ok := wholeNumber(args[0])
		if !ok {
			r.errorf("history: %s: numeric argument required", args[0])
			return 1
		}
		if len(args) > 1 {
			r.errorf("history: too many arguments")
			return 1
		}
		if k < 0 {
			k = -k
		}
		n = int(min(k, int64(n)))
	}
	format := r.get("HISTTIMEFORMAT")
	var b strings.Builder
	for i := len(h) - n; i < len(h); i++ {
		when := ""
		if format.Set {
			when = strftime(format.Str, times[i])
		}
		fmt.Fprintf(&b, "%5d  %s%s\n", i+1, when, h[i])
	}
	return r.print(ctx, "history", b.String())
}

// forgetHistory is history -d, which takes an offset or a range.
func (r *runner) forgetHistory(where string, h []string) int {
	s := r.sh
	place := func(t string) (int, bool) {
		n, ok := wholeNumber(t)
		if n < 0 {
			n += int64(len(h)) + 1
		}
		return int(n), ok && n >= 1 && n <= int64(len(h))
	}
	a, b, both := where, where, false
	if i := strings.IndexByte(where[min(1, len(where)):], '-'); i >= 0 {
		a, b, both = where[:i+1], where[i+2:], true
	}
	from, ok := place(a)
	to, ok2 := place(b)
	if _, number := wholeNumber(a); !number && !both {
		r.errorf("history: %s: numeric argument required", where)
		return 1
	}
	if !ok || !ok2 || to < from {
		bad := a
		if ok {
			bad = b
		}
		r.errorf("history: %s: history position out of range", bad)
		return 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if to <= len(s.history) {
		s.history = slices.Delete(slices.Clone(s.history), from-1, to)
		s.times = slices.Delete(slices.Clone(s.times), from-1, to)
		s.saved = min(s.saved, len(s.history))
	}
	return 0
}

// dropLast takes the entry of the command that is running out of the history.
func (r *runner) dropLast(name string) {
	s := r.sh
	s.mu.Lock()
	defer s.mu.Unlock()
	if n := len(s.history); n > 0 && r.mode == modePrompt && strings.Contains(s.history[n-1], name) {
		s.history, s.times = s.history[:n-1:n-1], s.times[:n-1:n-1]
		s.saved = min(s.saved, n-1)
	}
}

// builtinFc lists, edits and repeats commands.
func (r *runner) builtinFc(ctx context.Context, args []string) int {
	var list, bare, reverse, again bool
	ed := ""
	var ends []string // -5 is a place, not an option
	for len(args) > 0 {
		if a := args[0]; len(a) > 1 && a[0] == '-' && (a[1] >= '0' && a[1] <= '9') {
			break
		}
		n := len(args)
		if len(args[0]) < 2 || args[0][0] != '-' {
			break
		}
		k := 1
		if strings.HasSuffix(args[0], "e") && n > 1 {
			k = 2
		}
		_, st := r.flagArgs("fc", args[:k], "lnrs", "e", func(c byte, val string) int {
			switch c {
			case 'l':
				list = true
			case 'n':
				bare = true
			case 'r':
				reverse = true
			case 's':
				again = true
			case 'e':
				ed = val
			}
			return 0
		})
		if st != 0 {
			return st
		}
		args = args[k:]
	}
	ends = args
	s := r.sh
	s.mu.Lock()
	h := slices.Clone(s.history)
	s.mu.Unlock()
	if r.mode == modePrompt && len(h) > 0 {
		h = h[:len(h)-1] // the fc itself
	}
	if len(h) == 0 && !again {
		return 0
	}
	place := func(t string, none int) int {
		if n, ok := wholeNumber(t); ok {
			switch {
			case n < 0:
				n += int64(len(h)) + 1
			case n == 0:
				n = int64(len(h))
			}
			return int(max(1, min(n, int64(len(h)))))
		}
		if t == "" {
			return none
		}
		for i := len(h); i > 0; i-- {
			if strings.HasPrefix(h[i-1], t) {
				return i
			}
		}
		return 0
	}
	if again || ed == "-" {
		var swaps [][2]string
		for len(ends) > 0 {
			from, to, ok := strings.Cut(ends[0], "=")
			if !ok {
				break
			}
			swaps, ends = append(swaps, [2]string{from, to}), ends[1:]
		}
		i := place(at(ends, 0, ""), len(h))
		if i == 0 {
			r.errorf("fc: no command found")
			return 1
		}
		c := h[i-1]
		for _, w := range swaps {
			c = strings.ReplaceAll(c, w[0], w[1])
		}
		return r.repeat(ctx, c)
	}
	last := len(h)
	first := last
	if list {
		first = max(1, last-15)
	}
	from := place(at(ends, 0, ""), first)
	to := from
	if list {
		to = last
	}
	to = place(at(ends, 1, ""), to)
	if from == 0 || to == 0 {
		r.errorf("fc: history specification out of range")
		return 1
	}
	if from > to {
		from, to, reverse = to, from, !reverse
	}
	picked := h[from-1 : to]
	if list {
		var b strings.Builder
		for i := range picked {
			k := i
			if reverse {
				k = len(picked) - 1 - i
			}
			if !bare {
				fmt.Fprint(&b, from+k)
			}
			b.WriteString("\t " + picked[k] + "\n")
		}
		return r.print(ctx, "fc", b.String())
	}
	tmp := fmt.Sprintf("/tmp/bash-fc.%06d", r.sh.rand(1000000))
	if r.sys.FS.WriteFile(tmp, []byte(strings.Join(picked, "\n")+"\n"), 0o600) != nil {
		return 1
	}
	defer func() { _ = r.sys.FS.Remove(tmp) }()
	r.eval(ctx, or(ed, or(r.getVar("FCEDIT"), or(r.getVar("EDITOR"), "ed")))+" "+tmp, "")
	if r.status != 0 || r.stopped(ctx) {
		return max(r.status, 1)
	}
	b, _ := r.sys.FS.ReadFile(tmp)
	return r.repeat(ctx, strings.TrimRight(string(b), "\n"))
}

// repeat runs a command from the history. It is shown first, and takes the place of the fc that asked for it.
func (r *runner) repeat(ctx context.Context, src string) int {
	r.printErr(src + "\n")
	r.dropLast("fc")
	r.sh.remember(src, r.sys.Now())
	r.eval(ctx, src, "")
	return r.status
}

// readHistory adds the entries of a history file. A line of # and a number is the time of the next entry.
func (r *runner) readHistory(b []byte) {
	b = b[max(0, len(b)-maxHistSize):]
	l := strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	when := r.sys.Now()
	for _, h := range l[max(0, len(l)-maxHistFile):] {
		if h == "" {
			continue
		}
		if n, ok := wholeNumber(h[1:]); h[0] == '#' && ok {
			when = time.Unix(n, 0).UTC()
			continue
		}
		r.sh.remember(h, when)
	}
}
