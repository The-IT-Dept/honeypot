package core

import (
	"context"
	"fmt"
	"math/big"
	"strconv"
	"strings"

	"github.com/the-it-dept/honeypot/internal/cmds/core/cfmt"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() { bin(seq, "seq") }

// longDouble is the precision of the numbers seq counts in on this machine.
const longDouble = 64

// seqNumber reads a number as strtold does. nan is reported apart, because big.Float has none.
func seqNumber(s string) (n *big.Float, nan, ok bool) {
	s = strings.TrimLeft(s, " \t\n\v\f\r")
	low := strings.ToLower(strings.TrimLeft(s, "+-"))
	if len(s)-len(low) > 1 || len(s) > 4096 || strings.ContainsAny(low, "_") {
		return nil, false, false
	}
	switch {
	case low == "nan":
		return nil, true, true
	case low == "inf" || low == "infinity":
		return new(big.Float).SetInf(s[0] == '-'), false, true
	case strings.HasPrefix(low, "0b") || strings.HasPrefix(low, "0o"):
		return nil, false, false
	}
	if _, e, _ := strings.Cut(low, map[bool]string{true: "p", false: "e"}[strings.HasPrefix(low, "0x")]); len(e) > 6 {
		return nil, false, false
	}
	base := 10
	if strings.HasPrefix(low, "0x") {
		base = 0
	}
	n, _, err := big.ParseFloat(s, base, longDouble, big.ToNearestEven)
	if err != nil {
		return nil, false, false
	}
	return n, false, true
}

// seqFormat splits a -f format around its one directive.
func seqFormat(p *shell.Proc, s string) (pre string, spec cfmt.Spec, post string, ok bool) {
	plain := func(s string) string { return strings.ReplaceAll(s, "%%", "%") }
	i := 0
	for ; i < len(s) && (s[i] != '%' || i+1 < len(s) && s[i+1] == '%'); i++ {
		if s[i] == '%' {
			i++
		}
	}
	if i >= len(s) {
		errf(p, "format %s has no %% directive", curly(s))
		return
	}
	pre = plain(s[:i])
	spec, n := cfmt.Parse(s[i+1:])
	j := i + 1 + n
	switch {
	case i+1 == len(s) || n == 0:
		errf(p, "format %s ends in %%", curly(s))
		return
	case strings.IndexByte("aAeEfFgG", spec.Verb) < 0:
		errf(p, "format %s has unknown %%%c directive", curly(s), spec.Verb)
		return
	case strings.Contains(strings.ReplaceAll(s[j:], "%%", ""), "%"):
		errf(p, "format %s has too many %% directives", curly(s))
		return
	}
	return pre, spec, plain(s[j:]), true
}

func seq(ctx context.Context, p *shell.Proc) int {
	// Negative numbers are not options, and options end at the first number.
	i := 0
	for i < len(p.Args) {
		a := p.Args[i]
		if a == "--" || len(a) < 2 || a[0] != '-' || a[1] >= '0' && a[1] <= '9' || a[1] == '.' {
			break
		}
		if i++; a == "-s" || a == "-f" || a == "--separator" || a == "--format" {
			i++
		}
	}
	args := p.Args
	if i < len(p.Args) && p.Args[i] != "--" {
		args = append(append(append([]string(nil), p.Args[:i]...), "--"), p.Args[i:]...)
	}
	f, st := parseArgs(p, "+s:,separator f:,format w,equal-width", 1, args)
	if f == nil {
		return st
	}
	if !operands(p, f, 1, 3) {
		return 1
	}
	var pre, post string
	var spec cfmt.Spec
	if f.has("f") {
		var ok bool
		if pre, spec, post, ok = seqFormat(p, f.get("f", "")); !ok {
			return 1
		}
		if f.has("w") {
			errf(p, "format string may not be specified when printing equal width strings")
			return mistake(p, 1)
		}
	}
	first, step, last := big.NewFloat(1).SetPrec(longDouble), big.NewFloat(1).SetPrec(longDouble), new(big.Float)
	whole, dec, wide := true, 0, 0
	for i, a := range f.args {
		n, nan, ok := seqNumber(a)
		if nan {
			errf(p, "invalid %s argument: %s", curly("not-a-number"), curly(a))
			return mistake(p, 1)
		}
		if !ok {
			errf(p, "invalid floating point argument: %s", curly(a))
			return mistake(p, 1)
		}
		digits := strings.TrimPrefix(a, "+")
		if whole = whole && strings.Trim(strings.TrimPrefix(digits, "-"), "0123456789") == ""; a[0] == '-' && n.Sign() == 0 {
			whole = false
		}
		_, frac, _ := strings.Cut(strings.ToLower(digits), ".")
		frac, exp, _ := strings.Cut(frac, "e")
		places := len(frac)
		if exp != "" {
			e, _ := strconv.Atoi(exp)
			places = max(0, places-e)
		}
		places = min(places, 1000)
		switch {
		case i == len(f.args)-1:
			last = n
		case i == 0:
			first, dec = n, places
		default:
			if step, dec = n, max(dec, places); n.Sign() == 0 {
				errf(p, "invalid Zero increment value: %s", curly(a))
				return mistake(p, 1)
			}
		}
	}
	if first.IsInf() || step.IsInf() {
		return 0
	}
	show := func(x *big.Float) string {
		s := x.Text('f', dec)
		if pad := wide - len(s); pad > 0 {
			sign := ""
			if s[0] == '-' {
				sign, s = "-", s[1:]
			}
			s = sign + strings.Repeat("0", pad) + s
		}
		return s
	}
	if f.has("w") && !last.IsInf() {
		wide = max(len(show(first)), len(show(last)))
	}
	if f.has("f") {
		show = func(x *big.Float) string {
			v, _ := x.Float64()
			return pre + spec.Float(v) + post
		}
	}
	o := stdout(p)
	defer o.flush()
	sep := f.get("s", "\n")
	down := step.Sign() < 0
	past := func(x *big.Float) bool { return !down && x.Cmp(last) > 0 || down && x.Cmp(last) < 0 }
	if past(first) {
		return 0
	}

	n := 0
	put := func(s string) bool {
		if n > 0 {
			o.s(sep)
		}
		n++
		return o.s(s) && (n&1023 != 0 || ctx.Err() == nil)
	}
	if whole && !f.has("f") { // exact, of any size
		v := []*big.Int{big.NewInt(1), big.NewInt(1), nil}
		for i, a := range f.args {
			x, _ := new(big.Int).SetString(strings.TrimPrefix(a, "+"), 10)
			switch {
			case i == len(f.args)-1:
				v[2] = x
			case i == 0:
				v[0] = x
			default:
				v[1] = x
			}
		}
		if room := new(big.Int).Add(new(big.Int).Abs(v[1]), new(big.Int).Abs(v[2])); v[0].IsInt64() && room.BitLen() < 62 {
			by, to := v[1].Int64(), v[2].Int64()
			for x := v[0].Int64(); by > 0 && x <= to || by < 0 && x >= to; x += by {
				t := strconv.FormatInt(x, 10)
				if len(t) < wide {
					t = fmt.Sprintf("%0*d", wide, x)
				}
				if !put(t) {
					return 1
				}
			}
		} else {
			for x := v[0]; x.Cmp(v[2])*v[1].Sign() <= 0; x.Add(x, v[1]) {
				if !put(fmt.Sprintf("%0*d", wide, x)) {
					return 1
				}
			}
		}
		o.s("\n")
		return 0
	}
	before := ""
	for i := int64(0); ; i++ {
		x := new(big.Float).SetPrec(longDouble).SetInt64(i)
		x.Mul(x, step).Add(x, first)
		if i == 0 {
			x = first
		}
		s := show(x)
		if past(x) { // unless it is the last number but for the rounding
			y, _, ok := seqNumber(strings.TrimSuffix(strings.TrimPrefix(s, pre), post))
			if !ok || y == nil || y.Cmp(last) != 0 || s == before {
				break
			}
			put(s)
			break
		}
		if !put(s) {
			return 1
		}
		before = s
	}
	o.s("\n")
	return 0
}
