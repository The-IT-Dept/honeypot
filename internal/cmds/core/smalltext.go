package core

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"io"
	"math"
	"path"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/blake2b"

	"github.com/the-it-dept/honeypot/internal/cmds/core/helptext"
	"github.com/the-it-dept/honeypot/internal/cmds/core/rx"
	"github.com/the-it-dept/honeypot/internal/shell"
)

func init() {
	bin(b2sum, "b2sum")
	bin(shasum, "shasum")
	bin(basenc, "basenc")
	bin(numfmt, "numfmt")
	bin(tsort, "tsort")
	bin(pr, "pr")
	bin(pathchk, "pathchk")
	bin(csplit, "csplit")
	bin(col, "col")
	bin(colrm, "colrm")
	bin(look, "look")
	bin(ul, "ul", "colcrt")
	bin(funzip, "funzip")
	bin(tempfile, "tempfile")
	each(packedGrep, "zgrep", "zegrep", "zfgrep", "bzgrep", "bzegrep", "bzfgrep", "xzgrep", "xzegrep", "xzfgrep", "lzgrep", "lzegrep", "lzfgrep")
	each(packedDiff, "zdiff", "zcmp", "bzdiff", "bzcmp", "xzdiff", "xzcmp", "lzdiff", "lzcmp")
	each(packedPager, "zless", "zmore", "bzless", "bzmore", "xzless", "xzmore", "lzless", "lzmore")
}

func b2sum(ctx context.Context, p *shell.Proc) int {
	bits := 512
	if i := slices.IndexFunc(p.Args, func(a string) bool { return strings.HasPrefix(a, "-l") || strings.HasPrefix(a, "--length") }); i >= 0 {
		v := strings.TrimPrefix(strings.TrimPrefix(strings.TrimPrefix(p.Args[i], "--length"), "-l"), "=")
		q := *child(p)
		q.Args = slices.Delete(slices.Clone(p.Args), i, i+1)
		if v == "" && i < len(q.Args) {
			v = q.Args[i]
			q.Args = slices.Delete(q.Args, i, i+1)
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 512 || n%8 != 0 {
			errf(p, "invalid length: %s", curly(v))
			if n > 512 {
				return errf(p, "maximum digest length for %s is 512 bits", curly("BLAKE2b"))
			}
			return errf(p, "length is not a multiple of 8")
		}
		if n > 0 {
			bits = n
		}
		p = &q
	}
	return sum(func() hash.Hash { h, _ := blake2b.New(bits/8, nil); return h })(ctx, p)
}

// shasum is Perl's, which takes the algorithm as an option.
func shasum(ctx context.Context, p *shell.Proc) int {
	algo, args := "1", []string{}
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		v, short := strings.CutPrefix(a, "-a")
		long, isLong := strings.CutPrefix(a, "--algorithm")
		switch {
		case a == "-v" || a == "--version":
			_, _ = io.WriteString(p.Stdout, "6.04\n")
			return 0
		case short || isLong:
			if v = strings.TrimPrefix(v, "="); isLong {
				v = strings.TrimPrefix(long, "=")
			}
			if v == "" && i+1 < len(p.Args) {
				i++
				v = p.Args[i]
			}
			algo = v
		default:
			args = append(args, a)
		}
	}
	for _, a := range args {
		if n, ok := strings.CutPrefix(a, "--"); ok && n != "" && !hasWord("check tag binary text status quiet strict warn ignore-missing help", n) {
			warn(p, "Unknown option: %s\nType shasum -h for help", n)
			return 1
		}
	}
	h, ok := digests["sha"+algo]
	if !ok {
		return errf(p, "Unrecognized algorithm")
	}
	q := *child(p)
	q.Args = args
	return sum(h)(ctx, &q)
}

func basenc(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d,decode i,ignore-garbage w:,wrap ,base64 ,base64url ,base32 ,base32hex ,base16 ,base2msbf ,base2lsbf ,z85", 1)
	if f == nil {
		return st
	}
	kind := f.last("base64", "base64url", "base32", "base32hex", "base16", "base2msbf", "base2lsbf", "z85")
	if kind == "" {
		errf(p, "missing encoding type")
		return mistake(p, 1)
	}
	if !operands(p, f, 0, 1) {
		return 1
	}
	name := append(f.args, "-")[0]
	b, err := slurpFile(ctx, p, name)
	if err != nil {
		return errf(p, "%s: %s", name, errno(err))
	}
	var enc interface {
		EncodeToString(b []byte) string
		DecodeString(s string) ([]byte, error)
	}
	switch kind {
	case "base64":
		enc = base64.StdEncoding
	case "base64url":
		enc = base64.URLEncoding
	case "base32":
		enc = base32.StdEncoding
	case "base32hex":
		enc = base32.HexEncoding
	default:
		enc = byDigits(kind)
	}
	if f.has("d") {
		s := strings.ReplaceAll(string(b), "\n", "")
		if f.has("i") {
			s = strings.Map(func(r rune) rune {
				if r < 0x80 && (isAlnum(byte(r)) || strings.ContainsRune("+/-_=", r)) {
					return r
				}
				return -1
			}, s)
		}
		d, err := enc.DecodeString(s)
		_, _ = p.Stdout.Write(d)
		if err != nil {
			return errf(p, "invalid input")
		}
		return 0
	}
	if kind == "z85" && len(b)%4 != 0 {
		return errf(p, "invalid input (length must be multiple of 4 characters)")
	}
	wrap, err := strconv.Atoi(f.get("w", "76"))
	if err != nil || wrap < 0 {
		return errf(p, "invalid wrap size: %s", curly(f.get("w", "")))
	}
	o := stdout(p)
	defer o.flush()
	for s := enc.EncodeToString(b); s != ""; {
		n := len(s)
		if wrap > 0 {
			n = min(n, wrap)
		}
		if o.s(s[:n]); wrap > 0 {
			o.s("\n")
		}
		s = s[n:]
	}
	return 0
}

// byDigits encodes to base 16 or 2, or as Z85.
type byDigits string

const z85 = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ.-:+=^!/*?&<>()[]{}@%$#"

func (k byDigits) EncodeToString(b []byte) string {
	switch k {
	case "base16":
		return strings.ToUpper(hex.EncodeToString(b))
	case "z85":
		var s []byte
		for ; len(b) >= 4; b = b[4:] {
			n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			var g [5]byte
			for i := 4; i >= 0; i-- {
				g[i] = z85[n%85]
				n /= 85
			}
			s = append(s, g[:]...)
		}
		return string(s)
	}
	s := make([]byte, 0, 8*len(b))
	for _, c := range b {
		for i := range 8 {
			at := i
			if k == "base2msbf" {
				at = 7 - i
			}
			s = append(s, '0'+c>>at&1)
		}
	}
	return string(s)
}

func (k byDigits) DecodeString(s string) ([]byte, error) {
	switch k {
	case "base16":
		n := len(s) &^ 1
		b, err := hex.DecodeString(strings.ToUpper(s[:n]))
		if n != len(s) {
			err = hex.ErrLength
		}
		return b, err
	case "z85":
		var b []byte
		for ; len(s) >= 5; s = s[5:] {
			n := uint64(0)
			for i := range 5 {
				d := strings.IndexByte(z85, s[i])
				if d < 0 {
					return b, hex.ErrLength
				}
				n = n*85 + uint64(d)
			}
			b = append(b, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
		}
		if s != "" {
			return b, hex.ErrLength
		}
		return b, nil
	}
	var b []byte
	for ; len(s) >= 8; s = s[8:] {
		c := byte(0)
		for i := range 8 {
			if s[i] != '0' && s[i] != '1' {
				return b, hex.ErrLength
			}
			at := i
			if k == "base2msbf" {
				at = 7 - i
			}
			c |= (s[i] - '0') << at
		}
		b = append(b, c)
	}
	if s != "" {
		return b, hex.ErrLength
	}
	return b, nil
}

func numfmt(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "d:,delimiter z,zero-terminated ,debug ,field: ,format: ,from: ,from-unit: ,grouping ,header? ,invalid: ,padding: ,round: ,suffix: ,to: ,to-unit:", 1)
	if f == nil {
		return st
	}
	scale := func(o string, more ...string) (string, bool) {
		all := [][]string{{"none"}}
		for _, m := range append(more, "si", "iec", "iec-i") {
			all = append(all, []string{m})
		}
		return argMatch(p, "--"+o, f.get(o, "none"), all)
	}
	from, ok := scale("from", "auto")
	if !ok {
		return 1
	}
	to, ok := scale("to")
	if !ok {
		return 1
	}
	round, ok := argMatch(p, "--round", f.get("round", "from-zero"), [][]string{{"up"}, {"down"}, {"from-zero"}, {"towards-zero"}, {"nearest"}})
	if !ok {
		return 1
	}
	invalid := f.get("invalid", "abort")
	pad, err := strconv.Atoi(f.get("padding", "0"))
	if err != nil || f.has("padding") && pad == 0 {
		return errf(p, "invalid padding value %s", curly(f.get("padding", "")))
	}
	pad = max(-1<<12, min(pad, 1<<12))
	fields, bad := []span{{1, 1 << 30}}, ""
	if s := f.get("field", "1"); s != "-" {
		fields, bad = ranges(s)
	}
	if bad != "" {
		errf(p, "%s", bad)
		return mistake(p, 1)
	}
	prec := -1
	before, after := "", ""
	if s := f.get("format", ""); s != "" {
		i := strings.IndexByte(s, '%')
		j := strings.IndexByte(s, 'f')
		if i < 0 || j < i {
			return errf(p, "format %s has no %% directive", curly(s))
		}
		before, after = s[:i], s[j+1:]
		w, pr, has := strings.Cut(strings.Trim(s[i+1:j], "'0"), ".")
		if has {
			prec, _ = strconv.Atoi(pr)
			prec = min(prec, 40)
		}
		if n, err := strconv.Atoi(w); err == nil {
			pad = max(-1<<12, min(n, 1<<12))
		}
	}
	unit := func(k string) float64 {
		n, _ := size(f.get(k, "1"))
		return float64(max(n, 1))
	}
	fromUnit, toUnit := unit("from-unit"), unit("to-unit")
	status := 0
	convert := func(s string) (string, bool) {
		n, dec, why := parseUnit(strings.TrimSuffix(strings.TrimSpace(s), f.get("suffix", "\x00")), from)
		if why != "" {
			if invalid != "ignore" {
				errf(p, "%s", why)
			}
			if invalid != "ignore" {
				status = 2
			}
			return s, invalid != "abort"
		}
		n = n * fromUnit / toUnit
		t := ""
		if to == "none" {
			d := dec
			if prec >= 0 {
				d = prec
			}
			t = strconv.FormatFloat(rounded(n, d, round), 'f', d, 64)
			if f.has("grouping") && !strings.HasPrefix(p.Getenv("LC_ALL")+p.Getenv("LANG"), "C") {
				t = grouped(t)
			}
		} else {
			t = inUnits(n, to, round, prec)
		}
		t += f.get("suffix", "")
		if k := pad - len(t); k > 0 {
			t = strings.Repeat(" ", k) + t
		} else if k := -pad - len(t); k > 0 {
			t += strings.Repeat(" ", k)
		}
		return before + t + after, true
	}
	o := stdout(p)
	defer o.flush()
	header := 0
	if f.has("header") {
		header = 1
		if v := f.get("header", ""); v != "" {
			header, _ = strconv.Atoi(v)
		}
	}
	line := func(s, end string) bool {
		if len(f.args) == 0 && header > 0 {
			header--
			return o.s(s, end)
		}
		var parts, gaps []string
		if d := f.get("d", ""); d != "" {
			parts = strings.Split(s, d)
		} else {
			for i := 0; i < len(s); {
				j := i
				for j < len(s) && (s[j] == ' ' || s[j] == '\t') {
					j++
				}
				k := j
				for k < len(s) && s[k] != ' ' && s[k] != '\t' {
					k++
				}
				gaps, parts = append(gaps, s[i:j]), append(parts, s[j:k])
				i = k
			}
		}
		var b strings.Builder
		for i, x := range parts {
			ok := true
			if inRanges(fields, i+1) {
				x, ok = convert(x)
			}
			if !ok {
				o.flush()
				return false
			}
			if gaps != nil {
				b.WriteString(gaps[i])
			} else if i > 0 {
				b.WriteString(f.get("d", ""))
			}
			b.WriteString(x)
		}
		return o.s(b.String(), end)
	}
	if len(f.args) > 0 {
		for _, a := range f.args {
			if !line(a, "\n") {
				break
			}
		}
		return status
	}
	l := newLines(ctx, p.Stdin, o)
	if f.has("z") {
		l.delim = 0
	}
	for b, ended, ok := l.next(); ok; b, ended, ok = l.next() {
		end := string([]byte{l.delim})
		if !ended {
			end = ""
		}
		if !line(string(b), end) {
			break
		}
	}
	return status
}

// parseUnit reads a number with the suffix a scale allows, and says how many decimals it had.
func parseUnit(s, from string) (n float64, decimals int, why string) {
	i := 0
	if strings.HasPrefix(s, "-") {
		i++
	}
	for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
		i++
	}
	n, err := strconv.ParseFloat(s[:min(i, 60)], 64)
	if err != nil {
		return 0, 0, "invalid number: " + curly(s)
	}
	if _, d, ok := strings.Cut(s[:i], "."); ok {
		decimals = len(d)
	}
	rest := s[i:]
	if rest == "" {
		return n, decimals, ""
	}
	at := strings.IndexByte("KMGTPEZYRQ", rest[0])
	if rest[0] == 'k' {
		at = 0
	}
	switch {
	case at < 0:
		return 0, 0, "invalid suffix in input: " + curly(s)
	case from == "none":
		return 0, 0, "rejecting suffix in input: " + curly(s) + " (consider using --from)"
	case from == "iec-i" && rest[1:] != "i":
		return 0, 0, "missing 'i' suffix in input: " + curly(s) + " (e.g Ki/Mi/Gi)"
	case rest[1:] != "" && (rest[1:] != "i" || from != "auto" && from != "iec-i"):
		return 0, 0, "invalid suffix in input " + curly(s) + ": " + curly(rest[1:])
	}
	k := 1000.0
	if from == "iec" || from == "iec-i" || rest[1:] == "i" {
		k = 1024
	}
	return n * math.Pow(k, float64(at+1)), 0, ""
}

func rounded(n float64, digits int, how string) float64 {
	k := math.Pow10(digits)
	n *= k
	switch how {
	case "up":
		n = math.Ceil(n)
	case "down":
		n = math.Floor(n)
	case "towards-zero":
		n = math.Trunc(n)
	case "nearest":
		n = math.Round(n)
	default:
		if n = math.Ceil(math.Abs(n)) * math.Copysign(1, n); digits > 0 && math.Abs(n) > 1e15 {
			n = math.Round(n)
		}
	}
	return n / k
}

func inUnits(n float64, to, how string, prec int) string {
	k := 1000.0
	if to != "si" {
		k = 1024
	}
	i := 0
	for math.Abs(n) >= k && i < 10 {
		n /= k
		i++
	}
	digits := 0
	if i > 0 && math.Abs(n) < 10 {
		digits = 1
	}
	if prec >= 0 {
		digits = prec
	}
	if n = rounded(n, digits, how); math.Abs(n) >= k && i < 10 {
		n /= k
		i++
		if digits = 1; prec >= 0 {
			digits = prec
		}
	} else if prec < 0 && digits == 1 && math.Abs(n) >= 10 {
		digits = 0
	}
	s := strconv.FormatFloat(n, 'f', digits, 64)
	if i > 0 {
		s += "KMGTPEZYRQ"[i-1 : i]
		if to == "iec-i" {
			s += "i"
		}
	}
	return s
}

func grouped(s string) string {
	whole, rest, dot := strings.Cut(s, ".")
	for i := len(whole) - 3; i > 0 && whole[i-1] != '-'; i -= 3 {
		whole = whole[:i] + "," + whole[i:]
	}
	if dot {
		return whole + "." + rest
	}
	return whole
}

func tsort(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	if !operands(p, f, 0, 1) {
		return 1
	}
	name := append(f.args, "-")[0]
	b, err := slurpFile(ctx, p, name)
	if err != nil {
		return errf(p, "%s: %s", quoteName(name), errno(err))
	}
	w := strings.Fields(string(b))
	if len(w)%2 != 0 {
		return errf(p, "%s: input contains an odd number of tokens", quoteName(name))
	}
	if len(w) > 200_000 {
		return errf(p, "memory exhausted")
	}
	before, after := map[string]int{}, map[string][]string{}
	var names []string
	for i := 0; i < len(w); i += 2 {
		for _, x := range w[i : i+2] {
			if _, ok := before[x]; !ok {
				before[x] = 0
				names = append(names, x)
			}
		}
		if w[i] != w[i+1] {
			before[w[i+1]]++
			after[w[i]] = append(after[w[i]], w[i+1])
		}
	}
	slices.Sort(names)
	o := stdout(p)
	defer o.flush()
	var ready []string
	for _, n := range names {
		if before[n] == 0 {
			ready = append(ready, n)
		}
	}
	done := map[string]bool{}
	status := 0
	for len(done) < len(names) && ctx.Err() == nil {
		if len(ready) == 0 { // a loop: name it, and break it at its first member
			status = 1
			var on string
			for _, n := range names {
				if !done[n] {
					on = n
					break
				}
			}
			var loop []string
			seen := map[string]int{}
			for on != "" {
				if i, ok := seen[on]; ok {
					loop = loop[i:]
					break
				}
				seen[on] = len(loop)
				loop = append(loop, on)
				next := ""
				for _, a := range after[on] {
					if !done[a] {
						next = a
						break
					}
				}
				on = next
			}
			o.flush()
			errf(p, "%s: input contains a loop:", quoteName(name))
			for _, n := range loop {
				errf(p, "%s", n)
			}
			ready = append(ready, loop[0])
		}
		n := ready[0]
		if ready = ready[1:]; done[n] {
			continue
		}
		done[n] = true
		o.s(n, "\n")
		for _, a := range slices.Backward(after[n]) {
			if before[a]--; before[a] == 0 && !done[a] {
				ready = append(ready, a)
			}
		}
	}
	return status
}

// pr lays text out in pages.
func pr(ctx context.Context, p *shell.Proc) int {
	args := slices.Clone(p.Args)
	cols := 1
	for i, a := range args {
		if n, err := strconv.Atoi(strings.TrimPrefix(a, "-")); err == nil && len(a) > 1 && a[0] == '-' && n > 0 {
			cols = min(n, 200)
			args = slices.Delete(args, i, i+1)
			break
		}
	}
	f, st := parseArgs(p, "a,across c,show-control-chars D:,date-format d,double-space e?,expand-tabs F,form-feed f h:,header i?,output-tabs J,join-lines l:,length m,merge n?,number-lines N:,first-line-number o:,indent r,no-file-warnings s?,separator S?,sep-string t,omit-header T,omit-pagination v,show-nonprinting w:,width W:,page-width ,columns: ,pages:", 1, args)
	if f == nil {
		return st
	}
	num := func(k string, def int) int {
		if n, err := strconv.Atoi(f.get(k, "")); err == nil && n >= 0 {
			return min(n, 1<<14)
		}
		return def
	}
	cols = max(1, min(num("columns", cols), 200))
	length, width, margin := num("l", 66), num("w", 72), num("o", 0)
	if f.has("W") {
		width = num("W", 72)
	}
	bare := f.has("t", "T") || length <= 10
	body := length - 10
	if bare {
		body = max(length, 1)
	}
	if f.has("d") {
		body = max(body/2, 1)
	}
	names := f.args
	if len(names) == 0 {
		names = []string{"-"}
	}
	o := stdout(p)
	defer o.flush()
	status := 0
	number := num("N", 1)
	read := func(n string) ([]string, bool) {
		b, err := slurpFile(ctx, p, n)
		if err != nil {
			o.flush()
			if !f.has("r") {
				errf(p, "%s: %s", quoteName(n), errno(err))
			}
			status = 1
			return nil, false
		}
		var l []string
		for _, s := range splitKeep(b) {
			s = bytes.TrimSuffix(s, []byte("\n"))
			t := string(s)
			if cols > 1 || f.has("m", "e") {
				t = tabsOut(t)
			}
			if f.has("n") {
				t = fmt.Sprintf("%5d\t%s", number, t)
				number++
			}
			l = append(l, t)
		}
		return l, true
	}
	title := func(n string, page int) {
		date := now(p)
		name := f.get("h", n)
		if n == "-" && !f.has("h") {
			name = ""
		} else if i, err := p.FS.Stat(loc(p, n)); err == nil {
			date = i.MTime.UTC()
		}
		d, right := date.Format("2006-01-02 15:04"), fmt.Sprintf("Page %d", page)
		gap := max(2, width-len(d)-len(right)-textWidth(name))
		o.s("\n\n", strings.Repeat(" ", margin), d, strings.Repeat(" ", gap/2), name, strings.Repeat(" ", gap-gap/2), right, "\n\n\n")
	}
	pages := func(n string, rows []string) {
		for page := 1; len(rows) > 0 && o.ok && ctx.Err() == nil; page++ {
			k := min(body, len(rows))
			if !bare {
				title(n, page)
			}
			for _, r := range rows[:k] {
				if r != "" {
					o.s(strings.Repeat(" ", margin), r)
				}
				if o.s("\n"); f.has("d") {
					o.s("\n")
				}
			}
			rows = rows[k:]
			if !bare {
				used := k
				if f.has("d") {
					used *= 2
				}
				if f.has("F", "f") {
					o.s("\f")
				} else {
					o.s(strings.Repeat("\n", max(0, length-10-used)+5))
				}
			}
		}
	}
	sep, own := f.get("s", "\t"), f.has("s", "S")
	if f.has("S") {
		sep = f.get("S", "")
	}
	merge := func(parts [][]string) []string {
		most := 0
		for _, c := range parts {
			most = max(most, len(c))
		}
		room := (width - (len(parts) - 1)) / len(parts)
		var rows []string
		for i := range most {
			row, at := "", 0
			for c, l := range parts {
				if i >= len(l) {
					continue
				}
				s := l[i]
				if own {
					if c > 0 {
						row += sep
					}
					row += s
					continue
				}
				if start := c * (room + 1); start > at {
					row += tabbed(at, start)
					at = start
				}
				if r := []rune(s); len(r) > room && room > 0 {
					s = string(r[:room])
				}
				row += s
				at += textWidth(s)
			}
			rows = append(rows, row)
		}
		return rows
	}
	if f.has("m") {
		var parts [][]string
		for _, n := range names {
			if l, ok := read(n); ok {
				parts = append(parts, l)
			}
		}
		if len(parts) > 0 {
			pages("", merge(parts))
		}
		return status
	}
	for _, n := range names {
		l, ok := read(n)
		if !ok {
			continue
		}
		if cols > 1 {
			var rows []string
			for len(l) > 0 && ctx.Err() == nil {
				k := min(len(l), body*cols)
				page := l[:k]
				l = l[k:]
				parts := make([][]string, cols)
				if f.has("a") {
					for i, s := range page {
						parts[i%cols] = append(parts[i%cols], s)
					}
				} else {
					each, more := len(page)/cols, len(page)%cols
					for c := range parts {
						k := each
						if c < more {
							k++
						}
						parts[c], page = page[:k], page[k:]
					}
				}
				rows = append(rows, merge(parts)...)
			}
			l = rows
		}
		pages(n, l)
	}
	return status
}

func tabsOut(s string) string {
	if !strings.Contains(s, "\t") {
		return s
	}
	var b strings.Builder
	n := 0
	for _, r := range s {
		if r == '\t' {
			k := 8 - n%8
			b.WriteString(strings.Repeat(" ", k))
			n += k
			continue
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

// tabbed is the blanks from one column to another, with as many tabs as there can be.
func tabbed(from, to int) string {
	s := ""
	for next := (from/8 + 1) * 8; next <= to; next += 8 {
		if next-from == 1 {
			s += " "
		} else {
			s += "\t"
		}
		from = next
	}
	return s + strings.Repeat(" ", max(0, to-from))
}

func pathchk(_ context.Context, p *shell.Proc) int {
	f, st := parse(p, "p P ,portability", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "missing operand")
		return mistake(p, 1)
	}
	posix, extra := f.has("p", "portability"), f.has("P", "portability")
	status := 0
	for _, n := range f.args {
		most, part := 4096, 255
		if posix {
			most, part = 256, 14
		}
		bad := func() string {
			if extra {
				if n == "" {
					return "empty file name"
				}
				for _, c := range strings.Split(n, "/") {
					if strings.HasPrefix(c, "-") {
						return "leading '-' in a component of file name " + quote(n)
					}
				}
			}
			if posix {
				if n == "" {
					return "empty file name"
				}
				for _, r := range n {
					if r >= 0x80 || !isAlnum(byte(r)) && !strings.ContainsRune("._-/", r) {
						return "non-portable character " + curly(string(r)) + " in file name " + quoteName(n)
					}
				}
			}
			if n == "" {
				return "'': No such file or directory"
			}
			if !posix {
				if len(n) >= most || slices.ContainsFunc(strings.Split(n, "/"), func(c string) bool { return len(c) > part }) {
					return quoteName(n) + ": File name too long"
				}
				return ""
			}
			if len(n) >= most {
				return fmt.Sprintf("limit %d exceeded by length %d of file name %s", most-1, len(n), quoteName(n))
			}
			for _, c := range strings.Split(n, "/") {
				if len(c) > part {
					return fmt.Sprintf("limit %d exceeded by length %d of file name component %s", part, len(c), curly(c))
				}
			}
			return ""
		}()
		if bad != "" {
			status = errf(p, "%s", bad)
		}
	}
	return status
}

func csplit(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b:,suffix-format f:,prefix k,keep-files n:,digits s,silent q,quiet z,elide-empty-files ,suppress-matched", 1)
	if f == nil {
		return st
	}
	if len(f.args) < 2 {
		if len(f.args) == 0 {
			errf(p, "missing operand")
		} else {
			errf(p, "missing operand after %s", curly(f.args[0]))
		}
		return mistake(p, 1)
	}
	digits, _ := strconv.Atoi(f.get("n", "2"))
	digits = max(1, min(digits, 200))
	type cut struct {
		line, offset, times int
		re                  *rx.Regexp
		text                string
		skip                bool
	}
	var cuts []cut
	last := 0
	for _, a := range f.args[1:] {
		if times, ok := strings.CutPrefix(a, "{"); ok && len(cuts) > 0 && strings.HasSuffix(times, "}") {
			c := &cuts[len(cuts)-1]
			if times = times[:len(times)-1]; times == "*" {
				c.times = -1
			} else if n, err := strconv.Atoi(times); err == nil && n >= 0 {
				c.times = n
			} else {
				return errf(p, "%s: integer required between '{' and '}'", curly("{"+times)+"}")
			}
			continue
		}
		c := cut{text: a}
		if a != "" && (a[0] == '/' || a[0] == '%') {
			j := strings.LastIndexByte(a, a[0])
			if j == 0 {
				return errf(p, "%s: closing delimiter '%c' missing", a, a[0])
			}
			re, err := rx.Compile(a[1:j], rx.Basic, rx.Options{})
			if err != nil {
				return errf(p, "%s: invalid regular expression: Invalid regular expression", curly(a))
			}
			if c.re, c.skip = re, a[0] == '%'; a[j+1:] != "" {
				n, err := strconv.Atoi(a[j+1:])
				if err != nil {
					return errf(p, "%s: integer expected after delimiter", curly(a))
				}
				c.offset = n
			}
		} else {
			n, err := strconv.Atoi(a)
			if err != nil {
				return errf(p, "%s: invalid pattern", curly(a))
			}
			if n <= 0 {
				return errf(p, "%s: line number must be greater than zero", a)
			}
			if n < last {
				return errf(p, "line number %s is smaller than preceding line number, %d", curly(a), last)
			}
			if n == last {
				errf(p, "warning: line number %s is the same as preceding line number", curly(a))
			}
			c.line, last = n, n
		}
		cuts = append(cuts, c)
	}
	b, err := slurpFile(ctx, p, f.args[0])
	if err != nil {
		return errf(p, "cannot open %s for reading: %s", quote(f.args[0]), errno(err))
	}
	lines := splitKeep(b)
	if n := len(lines); n > 0 && len(lines[n-1]) == 0 {
		lines = lines[:n-1]
	}
	o := stdout(p)
	defer o.flush()
	var made []string
	write := func(l [][]byte) {
		data := bytes.Join(l, nil)
		if len(data) == 0 && f.has("z") || len(made) > 10_000 {
			return
		}
		n := f.get("f", "xx")
		if s := f.get("b", ""); s != "" {
			n += strings.Replace(strings.Replace(s, "%d", strconv.Itoa(len(made)), 1), "%02d", fmt.Sprintf("%02d", len(made)), 1)
		} else {
			n += fmt.Sprintf("%0*d", digits, len(made))
		}
		if err := save(p, n, data, umasked, false); err != nil {
			errf(p, "%s: %s", n, errno(err))
			return
		}
		made = append(made, n)
		if !f.has("s", "q") {
			o.f("%d\n", len(data))
		}
	}
	at := 0
	fail := func(format string, a ...any) int {
		errf(p, format, a...)
		write(lines[at:])
		if !f.has("k") {
			for _, n := range made {
				_ = p.FS.Remove(loc(p, n))
			}
		}
		return 1
	}
	from := 0 // where the next search starts
	for _, c := range cuts {
		for i := 0; c.times < 0 || i <= c.times; i++ {
			if ctx.Err() != nil {
				return 130
			}
			end := 0
			if c.re == nil {
				if end = c.line*(i+1) - 1; end >= len(lines) {
					if c.times < 0 {
						break
					}
					on := ""
					if i > 0 {
						on = fmt.Sprintf(" on repetition %d", i)
					}
					return fail("%s: line number out of range%s", curly(c.text), on)
				}
				if end < at {
					end = at
				}
			} else {
				k := from
				for k < len(lines) && !c.re.Match(bytes.TrimSuffix(lines[k], []byte("\n"))) {
					k++
				}
				if k == len(lines) {
					if c.times < 0 {
						break
					}
					on := ""
					if i > 0 {
						on = fmt.Sprintf(" on repetition %d", i)
					}
					if c.skip {
						at = len(lines)
					}
					return fail("%s: match not found%s", curly(c.text), on)
				}
				if end = k + c.offset; end < at || end > len(lines) {
					return fail("%s: line number out of range", curly(c.text))
				}
				from = k + 1
			}
			if !c.skip {
				write(lines[at:end])
			}
			if at = end; from <= at && c.re == nil {
				from = at + 1
			}
			if f.has("suppress-matched") && at < len(lines) {
				at++
			}
		}
	}
	write(lines[at:])
	return 0
}

// col takes reverse line feeds and backspaces out.
func col(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "b,no-backspaces f,fine h,tabs p,pass x,spaces l:,lines", 1)
	if f == nil {
		return st
	}
	if len(f.args) > 0 {
		errf(p, "bad usage")
		return mistake(p, 1)
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, nil, o, func(s string) string {
		var line []string
		at := 0
		put := func(r string) {
			for len(line) <= at && at < 1<<16 {
				line = append(line, "")
			}
			if at < len(line) {
				if line[at] == "" || f.has("b") {
					line[at] = r
				} else if line[at] != r {
					line[at] += "\b" + r
				}
			}
			at++
		}
		for _, r := range s {
			switch {
			case r == '\b':
				at = max(0, at-1)
			case r == '\r':
				at = 0
			case r == '\t':
				at = at/8*8 + 8
			case r == ' ':
				at++
			case r > ' ' && r != 0x7f:
				put(string(r))
			}
		}
		var b strings.Builder
		was := 0
		for i, c := range line {
			if c == "" {
				continue
			}
			if f.has("x") {
				b.WriteString(strings.Repeat(" ", i-was))
			} else {
				b.WriteString(tabbed(was, i))
			}
			b.WriteString(c)
			was = i + 1
		}
		return b.String()
	})
}

func colrm(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "", 1)
	if f == nil {
		return st
	}
	at := []int{0, 0}
	for i, a := range f.args[:min(2, len(f.args))] {
		n, err := strconv.Atoi(a)
		if err != nil || n < 0 {
			return errf(p, "%s argument", []string{"first", "second"}[i])
		}
		at[i] = n
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, nil, o, func(s string) string {
		if at[0] == 0 {
			return s
		}
		r := []rune(tabsOut(s))
		out := string(r[:min(at[0]-1, len(r))])
		if at[1] > 0 && at[1] < len(r) {
			out += string(r[at[1]:])
		}
		return out
	})
}

func look(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "a,alternative d,alphanum f,ignore-case t:,terminate", 1)
	if f == nil {
		return st
	}
	if len(f.args) == 0 {
		errf(p, "bad usage")
		return mistake(p, 1)
	}
	name := "/usr/share/dict/words"
	if len(f.args) > 1 {
		name = f.args[1]
	}
	b, err := slurpFile(ctx, p, name)
	if err != nil {
		return errf(p, "%s: %s", name, errno(err))
	}
	if len(b) == 0 { // it maps the file, which nothing cannot be
		return errf(p, "%s: Invalid argument", name)
	}
	key := func(s string) string {
		if f.has("d") || len(f.args) == 1 {
			s = strings.Map(func(r rune) rune {
				if r < 0x80 && isAlnum(byte(r)) || r == ' ' || r == '\t' {
					return r
				}
				return -1
			}, s)
		}
		if f.has("f") || len(f.args) == 1 {
			s = strings.ToLower(s)
		}
		return s
	}
	o := stdout(p)
	defer o.flush()
	want, found := key(f.args[0]), 1
	for _, l := range strings.Split(strings.TrimSuffix(string(b), "\n"), "\n") {
		if strings.HasPrefix(key(l), want) {
			o.s(l, "\n")
			found = 0
		}
	}
	return found
}

// ul turns overstruck underlining into the terminal's, and colcrt drops it.
func ul(ctx context.Context, p *shell.Proc) int {
	f, st := parse(p, "t:,terminal T: i,indicated ,no-underlining 2,half-lines", 1)
	if f == nil {
		return st
	}
	if base(p) == "ul" && !knownTerm(p, f.get("t", f.get("T", p.Getenv("TERM")))) {
		errf(p, "trouble reading terminfo")
	}
	o := stdout(p)
	defer o.flush()
	return mapLines(ctx, p, f.args, o, func(s string) string {
		for {
			i := strings.IndexByte(s, '\b')
			if i < 1 || i+1 >= len(s) {
				return s
			}
			a, n := utf8.DecodeLastRuneInString(s[:i])
			b, m := utf8.DecodeRuneInString(s[i+1:])
			if b == '_' {
				b = a
			}
			s = s[:i-n] + string(b) + s[i+1+m:]
		}
	})
}

func funzip(ctx context.Context, p *shell.Proc) int {
	pass := ""
	args := p.Args
	if len(args) > 0 && strings.HasPrefix(args[0], "-") && args[0] != "-" {
		pass, args = args[0][1:], args[1:]
	}
	b, err := slurpFile(ctx, p, append(args, "-")[0])
	if err != nil {
		return errf(p, "%s: %s", append(args, "-")[0], errno(err))
	}
	if packed(b) == "gzip" {
		return with(p, bytes.NewReader(b), nil, nil).Exec(ctx, "gzip", "-dc")
	}
	r, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil || len(r.File) == 0 {
		return errf2(p, 3, "input not a zip or gzip file")
	}
	m, err := openMember(ctx, r.File[0], pass)
	if err != nil {
		return errf2(p, 3, "incorrect password")
	}
	_, _ = io.Copy(p.Stdout, &quit{ctx, io.LimitReader(m, maxSlurp)})
	return 0
}

func errf2(p *shell.Proc, status int, format string, a ...any) int {
	warn(p, "%s error: "+format, append([]any{base(p)}, a...)...)
	return status
}

func tempfile(_ context.Context, p *shell.Proc) int {
	warn(p, "WARNING: tempfile is deprecated; consider using mktemp instead.")
	f, st := parse(p, "d:,directory m:,mode n:,name p:,prefix s:,suffix", 1)
	if f == nil {
		return st
	}
	name := f.get("n", or(f.get("d", p.Getenv("TMPDIR")), "/tmp")+"/"+f.get("p", "file")+randomName(6)+f.get("s", ""))
	if exists(p, name) {
		return errf(p, "open: File exists")
	}
	if err := save(p, name, nil, 0o600, false); err != nil {
		return errf(p, "open: %s", errno(err))
	}
	_, _ = io.WriteString(p.Stdout, name+"\n")
	return 0
}

// family is what a wrapper around grep, diff or a pager unpacks with.
func family(name string) string {
	switch {
	case strings.HasPrefix(name, "bz"):
		return "bzip2"
	case strings.HasPrefix(name, "z"):
		return "gzip"
	}
	return "xz"
}

func unpackFor(ctx context.Context, p *shell.Proc, name string) ([]byte, error) {
	b, err := slurpFile(ctx, p, name)
	if err != nil || packed(b) == "" {
		return b, err
	}
	var out bytes.Buffer
	with(p, bytes.NewReader(b), &transcript{&out}, io.Discard).Exec(ctx, packed(b), "-dc")
	return out.Bytes(), nil
}

// packedAbout answers --help and --version for them.
func packedAbout(p *shell.Proc) (int, bool) {
	name := base(p)
	what := ""
	for _, a := range p.Args {
		if a == "--help" || a == "--version" {
			what = a
			break
		}
		if a == "--" || !strings.HasPrefix(a, "-") {
			return 0, false
		}
	}
	if what == "" {
		return 0, false
	}
	if st, ok := helptext.Show(p, what); ok {
		return st, true
	}
	from, as, more := "XZ Utils) 5.4.5", name, ""
	if s := strings.Replace(name, "lz", "xz", 1); what == "--version" {
		name = s
	}
	switch family(name) {
	case "bzip2":
		if strings.HasSuffix(name, "diff") || strings.HasSuffix(name, "cmp") {
			_, _ = io.WriteString(p.Stdout, "Usage: "+name+" ["+name[2:]+"_options] file [file]\n")
			return 0, true
		}
		return 0, false
	case "gzip":
		if what == "--version" && strings.HasSuffix(name, "grep") {
			name = "zgrep"
		}
		from, as = "gzip) 1.12", "/usr/bin/"+name
		more = "Copyright (C) " + map[string]string{"zcmp": "2010", "zdiff": "2009, 2011-2018", "zless": "2007, 2011-2018"}[name]
		if strings.HasSuffix(more, " ") {
			more += "2010-2018"
		}
		more += " Free Software Foundation, Inc.\n" + gzipTerms + map[bool]string{true: "Paul Eggert.\n", false: "Jean-loup Gailly.\n"}[name == "zcmp" || name == "zless"]
	}
	s := name + " (" + from + "\n" + more
	if what == "--help" {
		s = "Usage: " + as + " [OPTION]... " + map[bool]string{true: "[-e] PATTERN [FILE]...", false: "FILE1 [FILE2]"}[strings.HasSuffix(name, "grep")] +
			"\nUnpacks what is packed and hands it on.\n"
		if strings.HasSuffix(name, "less") || strings.HasSuffix(name, "more") {
			s = "Usage: " + as + " [OPTION]... [FILE]...\nShows files a page at a time, and unpacks what is packed.\n"
		}
	}
	_, _ = io.WriteString(p.Stdout, s)
	return 0, true
}

func packedGrep(ctx context.Context, p *shell.Proc) int {
	if st, ok := packedAbout(p); ok {
		return st
	}
	name := base(p)
	var opts, files []string
	pattern, given, names := "", false, true
	for i := 0; i < len(p.Args); i++ {
		a := p.Args[i]
		switch {
		case given && (a == "-" || !strings.HasPrefix(a, "-")):
			files = append(files, a)
		case strings.HasPrefix(a, "-") && len(a) > 1:
			if a == "-h" || a == "--no-filename" {
				names = false
			}
			if opts = append(opts, a); a == "-e" || a == "-f" || a == "-m" || a == "-A" || a == "-B" || a == "-C" {
				if i++; i < len(p.Args) {
					opts = append(opts, p.Args[i])
				}
				given = given || a == "-e" || a == "-f"
			}
		default:
			pattern, given = a, true
			opts = append(opts, "-e", pattern)
		}
	}
	if !given {
		switch family(name) {
		case "bzip2":
			_, _ = io.WriteString(p.Stdout, "grep through bzip2 files\nusage: "+name+" [grep_options] pattern [files]\n")
			return 0
		case "gzip":
			warn(p, "/usr/bin/zgrep: 188: 1: missing pattern; try `/usr/bin/zgrep --help' for help")
		default:
			warn(p, "/usr/bin/%s: 159: 1: Missing pattern; try `%s --help' for help", name, name)
		}
		return 2
	}
	if strings.HasSuffix(name, "egrep") {
		opts = append([]string{"-E"}, opts...)
	} else if strings.HasSuffix(name, "fgrep") {
		opts = append([]string{"-F"}, opts...)
	}
	if len(files) == 0 {
		files = []string{"-"}
	}
	status := 1
	for _, n := range files {
		args := opts
		if len(files) > 1 && names {
			args = append([]string{"-H", "--label=" + n}, opts...)
		}
		ran := func(st int) {
			if st == 0 && status == 1 {
				status = 0
			} else if st > 1 {
				status = st
			}
		}
		if i, err := p.FS.Stat(loc(p, n)); err == nil && i.Len() > tooBig && family(name) == "gzip" { // as the script does it
			line := "gzip -cdf -- " + shellQuote(n, true, false, true) + " | grep"
			for _, a := range append(args, "-") {
				line += " " + shellQuote(a, true, false, true)
			}
			ran(with(p, nil, nil, nil).Script(ctx, line))
			continue
		}
		b, err := unpackFor(ctx, p, n)
		if err != nil {
			switch family(name) {
			case "gzip":
				warn(p, "gzip: %s: %s", n, errno(err))
			case "bzip2":
				warn(p, "bzip2: Can't open input file %s: %s.", n, errno(err))
			default:
				warn(p, "xz: %s: %s", n, errno(err))
			}
			status = 2
			continue
		}
		ran(with(p, bytes.NewReader(b), nil, nil).Exec(ctx, "grep", append(args, "-")...))
	}
	return status
}

func packedDiff(ctx context.Context, p *shell.Proc) int {
	if st, ok := packedAbout(p); ok {
		return st
	}
	name := base(p)
	tool := "diff"
	if strings.HasSuffix(name, "cmp") {
		tool = "cmp"
	}
	var opts, files []string
	for _, a := range p.Args {
		if strings.HasPrefix(a, "-") && a != "-" {
			opts = append(opts, a)
		} else {
			files = append(files, a)
		}
	}
	switch len(files) {
	case 0:
		switch family(name) {
		case "gzip":
			warn(p, "/usr/bin/zdiff: missing operand")
		case "bzip2":
			warn(p, "Usage: %s [%s_options] file [file]", name, name[2:])
			return 1
		default:
			warn(p, "/usr/bin/%s: Invalid number of operands; try `%s --help' for help", name, name)
		}
		return 2
	case 1: // against the file it was made from
		files = append(files, strings.TrimSuffix(files[0], path.Ext(files[0])))
	}
	var names [2]string
	for i, n := range files[:2] {
		b, err := unpackFor(ctx, p, n)
		if err != nil {
			warn(p, "%s: %s: %s", map[bool]string{true: "gzip", false: tool}[family(name) == "gzip" && strings.HasSuffix(n, ".gz")], n, errno(err))
			return 2
		}
		tmp := "/tmp/." + randomName(10)
		if save(p, tmp, b, 0o600, false) != nil {
			return 2
		}
		names[i] = tmp
		defer func() { _ = p.FS.Remove(tmp) }()
	}
	var out bytes.Buffer
	st := with(p, nil, &transcript{&out}, nil).Exec(ctx, tool, append(opts, names[0], names[1])...)
	_, _ = io.WriteString(p.Stdout, strings.NewReplacer(names[0], "-", names[1], files[1]).Replace(out.String()))
	return st
}

func packedPager(ctx context.Context, p *shell.Proc) int {
	if st, ok := packedAbout(p); ok {
		return st
	}
	pager := "less"
	if strings.HasSuffix(base(p), "more") {
		pager = "more"
	}
	if len(p.Args) == 0 {
		if p.IsTTY(0) {
			warn(p, "Missing filename (\"%s --help\" for help)", pager)
			return 1
		}
		return child(p).Exec(ctx, pager)
	}
	status := 0
	for _, n := range p.Args {
		if strings.HasPrefix(n, "-") {
			continue
		}
		b, err := unpackFor(ctx, p, n)
		if err != nil {
			warn(p, "%s: %s", n, errno(err))
			status = 1
			continue
		}
		status = max(status, with(p, bytes.NewReader(b), nil, nil).Exec(ctx, pager))
	}
	return status
}
