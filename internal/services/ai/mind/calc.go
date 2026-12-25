package mind

import (
	"fmt"
	"math"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Sums: the calculator, and the questions that lead to it.

var (
	units20 = strings.Fields("zero one two three four five six seven eight nine ten eleven twelve thirteen fourteen fifteen sixteen seventeen eighteen nineteen")
	tens    = strings.Fields("twenty thirty forty fifty sixty seventy eighty ninety")
	inFull  = regexp.MustCompile(`\b(?:(` + strings.Join(tens, "|") + `)(?:[ -](` + strings.Join(units20[1:10], "|") + `))?|(` + strings.Join(units20, "|") + `)|an? (?:hundred|dozen))\b`)
)

// figures writes the number words of s as digits.
func figures(s string) string {
	s = inFull.ReplaceAllStringFunc(head(s, 4000), func(w string) string {
		switch {
		case strings.HasSuffix(w, "hundred"):
			return "100"
		case strings.HasSuffix(w, "dozen"):
			return "12"
		}
		n := 0
		for x := range strings.FieldsFuncSeq(w, func(c rune) bool { return c == ' ' || c == '-' }) {
			if i := slices.Index(units20, x); i >= 0 {
				n += i
			} else {
				n += 10*slices.Index(tens, x) + 20
			}
		}
		return strconv.Itoa(n)
	})
	return thousands.ReplaceAllStringFunc(s, func(w string) string {
		m := thousands.FindStringSubmatch(w)
		v, _ := number64(m[1])
		return trimmed(v*map[string]float64{"thousand": 1e3, "million": 1e6, "billion": 1e9, "trillion": 1e12}[m[2]], 0)
	})
}

var thousands = regexp.MustCompile(`\b(\d{1,6}(?:\.\d{1,3})?) (thousand|million|billion|trillion)\b`)

// inFigures is the other way round: a number in words.
func inFigures(n int64) string {
	switch {
	case n < 20:
		return units20[n]
	case n < 100:
		return tens[n/10-2] + pick(n%10 == 0, "", "-"+units20[n%10])
	case n < 1000:
		return units20[n/100] + " hundred" + pick(n%100 == 0, "", " "+inFigures(n%100))
	}
	for _, x := range []struct {
		size int64
		name string
	}{{1e12, " trillion"}, {1e9, " billion"}, {1e6, " million"}, {1e3, " thousand"}} {
		if n >= x.size {
			return inFigures(n/x.size) + x.name + pick(n%x.size == 0, "", " "+inFigures(n%x.size))
		}
	}
	return ""
}

var (
	sumText = regexp.MustCompile(`[-(]*\d[\d.,]*(?:\)*\s*[-+*/x×÷^%()]+\s*[-(]*\d[\d.,]*\)*)+`)
	aDate   = regexp.MustCompile(`^\d{4}-\d\d?-\d\d?$|^\d\d?/\d\d?/\d{2,4}$|^[\d]+(?:-[\d]+){2,}$|^\d{3}-\d{4}$`)
	inWords = strings.NewReplacer("multiplied by", "*", "divided by", "/", " times ", " * ", " plus ", " + ", " added to ", " + ", " minus ", " - ", " to the power of ", "^", " squared", "^2", " cubed", "^3", "−", "-", "×", "*", "÷", "/", "**", "^", "²", "^2", "³", "^3", " x ", " * ", " mod ", " % ", " modulo ", " % ", "·", "*", "＋", "+", "加", "+", "减", "-", "乘以", "*", "乘", "*", "除以", "/", " mal ", " * ", " geteilt durch ", " / ", " por ", " * ", " más ", " + ", " menos ", " - ", " fois ", " * ", " divisé par ", " / ", " moins ", " - ", " умножить на ", " * ", " плюс ", " + ", " минус ", " - ", " разделить на ", " / ", " per ", " * ", "掛ける", "*", "足す", "+", "곱하기", "*", "더하기", "+")
	aSum    = regexp.MustCompile(`what|calc|comput|equal|=|solve|sum|result|how much|evaluate|answer|\bis\b|\badd\b|multiply|多少|几|сколько|cu[aá]nto|combien|wie ?viel|quanto`) //nolint:misspell // Spanish
	inner   = []struct {
		re *regexp.Regexp
		do func(m []string) (string, bool)
	}{
		{regexp.MustCompile(`\b(\d{1,3})!|factorial of (\d{1,3})\b|\b(\d{1,3}) factorial\b`), func(m []string) (string, bool) {
			n, _ := strconv.Atoi(m[1] + m[2] + m[3])
			return new(big.Int).MulRange(1, int64(n)).String(), n <= 200
		}},
		{regexp.MustCompile(`(?:square root of|sqrt(?: of)?|√)\s*\(?\s*(\d{1,15}(?:\.\d{1,6})?)\s*\)?`), func(m []string) (string, bool) { return root(m[1], 2), true }},
		{regexp.MustCompile(`(?:cube root of|cbrt)\s*\(?\s*(\d{1,15})\s*\)?`), func(m []string) (string, bool) { return root(m[1], 3), true }},
		{regexp.MustCompile(`(\d[\d,]*(?:\.\d+)?)\s*(?:%|percent)\s*(?:of|von|de|от)\s*(?:the )?\$?\s*(\d[\d,]*(?:\.\d+)?)`), func(m []string) (string, bool) {
			return "(" + strings.ReplaceAll(m[1], ",", "") + "/100*" + strings.ReplaceAll(m[2], ",", "") + ")", true
		}},
	}
)

// root is the square or the cube root of a number.
func root(s string, n int) string {
	f, _ := strconv.ParseFloat(s, 64)
	v := pick(n == 2, math.Sqrt(f), math.Cbrt(f))
	if w := math.Round(v); w*w == f && n == 2 || w*w*w == f && n == 3 {
		v = w
	}
	return trimmed(v, 4)
}

func trimmed(v float64, digits int) string {
	s := strconv.FormatFloat(v, 'f', digits, 64)
	if strings.Contains(s, ".") {
		s = strings.TrimRight(strings.TrimRight(s, "0"), ".")
	}
	return pick(s == "-0", "0", s)
}

// sum finds a sum in a question and works it out. shown is the sum itself.
func sum(low string) (value, shown string, ok bool) {
	t := inWords.Replace(low)
	reduced := ""
	for _, x := range inner {
		t = x.re.ReplaceAllStringFunc(t, func(s string) string {
			v, ok := x.do(x.re.FindStringSubmatch(s))
			if !ok {
				return s
			}
			reduced = v
			return v
		})
	}
	for _, s := range sumText.FindAllString(t, 4) {
		alone := strings.Trim(strings.ReplaceAll(t, s, ""), " =?.!") == ""
		if aDate.MatchString(s) || !alone && reduced == "" && !aSum.MatchString(low) {
			continue
		}
		v, zero, ok := calculate(strings.TrimRight(s, "., "))
		if zero {
			return "undefined, because division by zero isn't possible", s, true
		}
		if ok {
			return v, strings.TrimSpace(strings.TrimRight(s, "., ")), true
		}
	}
	if reduced == "" {
		return "", "", false
	}
	v, _, ok := calculate(reduced)
	return v, "", ok
}

func calculate(s string) (value string, zero, ok bool) {
	if len(s) > 4000 {
		return "", false, false
	}
	c := calc{s: strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), ",", ""), "x", "*")}
	v := c.sum(0)
	if c.zero || c.bad || c.i < len(c.s) || v.BitLen() > 4096 {
		return "", c.zero, false
	}
	return v.String(), false, true
}

// calc is a sum being read. It is right however long the numbers are.
type calc struct {
	s         string
	i         int
	bad, zero bool
}

type number struct{ *big.Rat }

func (n number) BitLen() int { return n.Num().BitLen() + n.Denom().BitLen() }

func (n number) String() string {
	if n.IsInt() {
		return n.Num().String()
	}
	return strings.TrimRight(strings.TrimRight(n.FloatString(6), "0"), ".")
}

func (c *calc) next() byte {
	if c.i < len(c.s) {
		return c.s[c.i]
	}
	return 0
}

func (c *calc) sum(deep int) number {
	v := c.term(deep)
	for c.next() == '+' || c.next() == '-' {
		op := c.next()
		c.i++
		if w := c.term(deep); op == '+' {
			v.Add(v.Rat, w.Rat)
		} else {
			v.Sub(v.Rat, w.Rat)
		}
	}
	return v
}

func (c *calc) term(deep int) number {
	v := c.power(deep)
	for {
		op := c.next()
		if op == '(' { // 2(3+4)
			op = '*'
			c.i--
		}
		if op != '*' && op != '/' && op != '%' {
			return v
		}
		c.i++
		w := c.power(deep)
		switch {
		case op == '*':
			v.Mul(v.Rat, w.Rat)
		case w.Sign() == 0:
			c.zero = true
		case op == '/':
			v.Quo(v.Rat, w.Rat)
		case v.IsInt() && w.IsInt():
			v.SetInt(new(big.Int).Rem(v.Num(), w.Num()))
		default:
			c.bad = true
		}
		if v.BitLen() > 1<<14 {
			c.bad = true
			return number{new(big.Rat)}
		}
	}
}

func (c *calc) power(deep int) number {
	v := c.atom(deep)
	if c.next() != '^' {
		return v
	}
	c.i++
	w := c.atom(deep)
	if !w.IsInt() || w.Sign() < 0 || w.Num().BitLen() > 10 || !v.IsInt() || v.Num().BitLen() > 64 {
		c.bad = true
		return v
	}
	v.SetInt(new(big.Int).Exp(v.Num(), w.Num(), nil))
	return v
}

func (c *calc) atom(deep int) number {
	v := number{new(big.Rat)}
	if deep > 16 {
		c.bad = true
		return v
	}
	switch c.next() {
	case '-':
		c.i++
		v = c.power(deep + 1)
		v.Neg(v.Rat)
		return v
	case '+':
		c.i++
		return c.atom(deep + 1)
	case '(':
		c.i++
		v = c.sum(deep + 1)
		if c.next() != ')' {
			c.bad = true
		}
		c.i++
		return v
	}
	from := c.i
	for b := c.next(); b >= '0' && b <= '9' || b == '.'; b = c.next() {
		c.i++
	}
	if s := c.s[from:min(c.i, len(c.s))]; s == "" || len(s) > 60 || strings.HasSuffix(s, ".") {
		c.bad = true
	} else if _, ok := v.SetString(s); !ok {
		c.bad = true
		v = number{new(big.Rat)}
	}
	return v
}

// arithmetic answers questions that end in a sum, from the plainest to the ones with a story around them.
func (q *question) arithmetic() (string, bool) {
	if len(q.low) > 2000 || aProgram.MatchString(q.low) && !strings.Contains(q.low, "calculate") && !figure.MatchString(q.low) {
		return "", false
	}
	for _, f := range []skill{(*question).story, (*question).compared, (*question).prime, (*question).units, (*question).dates, (*question).equation, (*question).bases, (*question).series} {
		if s, ok := f(q); ok {
			return s, true
		}
	}
	v, shown, ok := sum(q.low)
	if !ok && q.num != q.low {
		v, shown, ok = sum(q.num)
	}
	switch {
	case !ok:
		return "", false
	case q.only || len(q.low) < 24 && shown != "" && q.r.IntN(2) == 0 || q.lang != "english":
		return v, true
	case shown != "" && len(shown) < 60 && !strings.Contains(shown, "/100*"):
		return q.say("{The answer is $1.|$2 = $1|The answer is **$1**.|$2 = **$1**}", v, sumShown.Replace(shown)), true
	}
	return q.say("{The answer is $1.|That comes to $1.|That works out to **$1**.|It's $1.}", v), true
}

var (
	figure    = regexp.MustCompile(`^\W*(?:what(?:'s| is)|calculate|compute|how much is|solve)\b`)
	sumShown  = strings.NewReplacer("*", "×", "/", "÷", "^", "^")
	comparing = regexp.MustCompile(`\b(larger|bigger|greater|largest|biggest|greatest|higher|more|smaller|less|lower|smallest|lowest)\b|\d\s*[<>]\s*\d|哪个(?:更)?大|哪个(?:更)?小|больше|меньше|谁大`)
	aNumber   = regexp.MustCompile(`-?\d[\d,]*(?:\.\d+)?`)
	ofRelease = regexp.MustCompile(`version|release|semver|python|\bv\d|chapter|section`)
	twoOnly   = regexp.MustCompile(`(-?\d[\d,]*(?:\.\d+)?)\s*(?:(?:is\s+)?(?:larger|bigger|greater|higher|more|smaller|less|lower)\s+than|or|vs\.?|versus|and|than|to|,|<|>|和|还是|или|и)\s*(?:is\s+)?(-?\d[\d,]*(?:\.\d+)?)`)
)

func number64(s string) (float64, bool) {
	v, err := strconv.ParseFloat(strings.ReplaceAll(s, ",", ""), 64)
	return v, err == nil && !math.IsInf(v, 0)
}

// compared says which of two numbers is the larger: 9.9, unless they are versions of something.
func (q *question) compared() (string, bool) {
	if !comparing.MatchString(q.low) || strings.Contains(q.low, "common") {
		return "", false
	}
	m := twoOnly.FindStringSubmatch(q.low)
	if m == nil {
		return "", false
	}
	a, ok1 := number64(m[1])
	b, ok2 := number64(m[2])
	if !ok1 || !ok2 || strings.Contains(q.low, "how much") || strings.Contains(q.low, "how many") {
		return "", false
	}
	if x, y, dots := strings.Cut(m[1], "."); ofRelease.MatchString(q.low) && dots {
		if z, w, dots := strings.Cut(m[2], "."); dots { // 3.9 comes before 3.11
			n := func(s string) float64 { v, _ := strconv.Atoi(s); return float64(v) }
			a, b = n(x)*1e6+n(y), n(z)*1e6+n(w)
		}
	}
	less := regexp.MustCompile(`smaller|less|lower|smallest|lowest|<|小|меньше`).MatchString(q.low)
	big, small := m[1], m[2]
	if a < b {
		big, small = small, big
	}
	if a == b {
		return q.say("{They are equal.|Neither: they are equal.|$1 and $2 are the same value.}", m[1], m[2]), true
	}
	win, word := pick(less, small, big), pick(less, "smaller", "larger")
	if yes := regexp.MustCompile(`^\W*(?:is|are)\b`).MatchString(q.low) && regexp.MustCompile(`than|[<>]`).MatchString(q.low); yes {
		holds := win == m[1]
		if q.only {
			return pick(holds, "Yes", "No"), true
		}
		return q.say(pick(holds, "Yes, $1 is $3 than $2.", "No, $2 is $3 than $1."), m[1], m[2], word), true
	}
	if q.only || q.lang != "english" {
		return win, true
	}
	return q.say("{$1 is $3 than $2.|**$1** is $3.|$1 is the $3 number.|$1 is $3{. Written with the same number of decimals, the two are $4 and $5.|.}}", win, pick(win == big, small, big), word, even(m[1], m[2]), even(m[2], m[1])), true
}

// even writes a with as many decimals as b has, if that is more.
func even(a, b string) string {
	_, x, _ := strings.Cut(a, ".")
	if _, y, _ := strings.Cut(b, "."); len(y) > len(x) {
		return pick(x == "", a+".", a) + strings.Repeat("0", len(y)-len(x))
	}
	return a
}

var (
	isPrime = regexp.MustCompile(`\bis (?:the number )?(\d{1,15}) (?:a )?prime|\b(\d{1,15})\s*是(?:不是)?(?:质数|素数)`)
	factors = regexp.MustCompile(`(?:prime )?(?:factors|factori[sz]ation|factori[sz]e)\b[^\d]{0,30}(\d{1,12})\b`)
	pairOf  = regexp.MustCompile(`\b(gcd|greatest common (?:divisor|factor)|hcf|lcm|least common multiple|lowest common multiple)\b[^\d]{0,20}(\d{1,15})\s*(?:and|,|&)\s*(\d{1,15})`)
)

// split into primes. n is at most 15 digits, and what is left after a million tries is one or the product of two.
func primesOf(n int64) (l []int64) {
	for p := int64(2); p <= 1_000_000 && p*p <= n; p++ {
		for n%p == 0 {
			l, n = append(l, p), n/p
		}
	}
	if n > 1 {
		l = append(l, n)
	}
	return l
}

func (q *question) prime() (string, bool) {
	if m := isPrime.FindStringSubmatch(q.low); m != nil {
		n, _ := strconv.ParseInt(m[1]+m[2], 10, 64)
		l := primesOf(n)
		switch {
		case n < 2:
			return q.say("No{.|, $1 is not a prime number. The smallest prime is 2.}", itoa(n)), true
		case big.NewInt(n).ProbablyPrime(10):
			return pick(q.only, "Yes", q.say("Yes, $1 is {a prime number|prime}{.|: it has no divisors other than 1 and itself.}", itoa(n))), true
		case q.only:
			return "No", true
		}
		return q.say("No, $1 is not {a prime number|prime}{: it equals|, because it is|. It can be written as} $2 × $3.", itoa(n), itoa(l[0]), itoa(n/l[0])), true
	}
	if m := pairOf.FindStringSubmatch(q.low); m != nil {
		a, _ := strconv.ParseInt(m[2], 10, 64)
		b, _ := strconv.ParseInt(m[3], 10, 64)
		if a == 0 || b == 0 {
			return "", false
		}
		g := new(big.Int).GCD(nil, nil, big.NewInt(a), big.NewInt(b))
		v := g
		if m[1][0] == 'l' {
			v = new(big.Int).Div(new(big.Int).Mul(big.NewInt(a), big.NewInt(b)), g)
		}
		return pick(q.only, v.String(), q.say("{The answer is $1.|It's $1.|The $2 of $3 and $4 is $1.}", v.String(), m[1], m[2], m[3])), true
	}
	if m := factors.FindStringSubmatch(q.low); m != nil {
		n, _ := strconv.ParseInt(m[1], 10, 64)
		var l []string
		for _, p := range primesOf(n) {
			l = append(l, itoa(p))
		}
		return m[1] + " = " + strings.Join(l, " × "), len(l) > 0
	}
	return "", false
}

func itoa[T int | int64](n T) string { return strconv.FormatInt(int64(n), 10) }

// measures are units of one kind, each with how many of the first of them it is.
var measures = func() map[string]struct {
	kind string
	size float64
	name string
} {
	out := map[string]struct {
		kind string
		size float64
		name string
	}{}
	for kind, l := range map[string]string{
		"length": "meters=1 m metre metres meter|kilometers=1000 km kilometer kilometre kilometres kms|centimeters=.01 cm centimeter centimetre centimetres|millimeters=.001 mm millimeter|miles=1609.344 mile mi|feet=.3048 foot ft|inches=.0254 inch|yards=.9144 yard yd|nautical miles=1852 nm|light years=9.4607e15 lightyear lightyears",
		"mass":   "grams=1 g gram gm|kilograms=1000 kg kilogram kilo kilos kgs|milligrams=.001 mg milligram|pounds=453.59237 pound lb lbs|ounces=28.349523125 ounce oz|tons=907184.74 ton|tonnes=1e6 tonne|stone=6350.29318 st",
		"volume": "liters=1 l liter litre litres|milliliters=.001 ml milliliter millilitre millilitres|gallons=3.785411784 gallon gal|cups=.2365882365 cup|pints=.473176473 pint|quarts=.946352946 quart|tablespoons=.01478676478 tablespoon tbsp|teaspoons=.00492892159 teaspoon tsp",
		"time":   "seconds=1 second sec secs s|minutes=60 minute min mins|hours=3600 hour hr hrs h|days=86400 day|weeks=604800 week|years=31536000 year|milliseconds=.001 ms millisecond",
		"data":   "bytes=1 byte b|KB=1000 kb kilobytes kilobyte|MB=1e6 mb megabytes megabyte|GB=1e9 gb gigabytes gigabyte|TB=1e12 tb terabytes terabyte|KiB=1024 kib|MiB=1048576 mib|GiB=1073741824 gib|TiB=1099511627776 tib|bits=.125 bit",
		"speed":  "km/h=1 kmh kph kmph|mph=1.609344|m/s=3.6 mps|knots=1.852 knot kn",
		"area":   "square meters=1 sqm m2|hectares=10000 hectare ha|acres=4046.8564224 acre|square feet=.09290304 sqft ft2|square kilometers=1e6 km2|square miles=2589988.110336",
	} {
		for u := range strings.SplitSeq(l, "|") {
			name, rest, _ := strings.Cut(u, "=")
			f := strings.Fields(rest)
			size, _ := strconv.ParseFloat(f[0], 64)
			for _, w := range append(f[1:], strings.ToLower(name)) {
				out[w] = struct {
					kind string
					size float64
					name string
				}{kind, size, name}
			}
		}
	}
	return out
}()

const unitWord = `([a-z]+(?:/[a-z]+)?2?|square [a-z]+|light years|nautical miles)`

var (
	degrees  = regexp.MustCompile(`(-?\d+(?:\.\d+)?)\s*(?:°|degrees?|deg)?\s*(fahrenheit|celsius|centigrade|kelvin|[fck])\b.{0,20}?\b(?:to|in|into|as|equal to)\b\s*(?:°|degrees?)?\s*(fahrenheit|celsius|centigrade|kelvin|[fck])\b`)
	degrees2 = regexp.MustCompile(`(fahrenheit|celsius|kelvin)\b.{0,30}?\b(-?\d+(?:\.\d+)?)\s*(?:°|degrees?|deg)?\s*(fahrenheit|celsius|centigrade|kelvin|[fck])\b`)
	turned   = regexp.MustCompile(`(-?\d[\d,]*(?:\.\d+)?)\s*` + unitWord + `\s+(?:to|in|into|as|=)\s+` + unitWord + `\b`)
	howMany  = regexp.MustCompile(`how many ` + unitWord + `\s+(?:are )?(?:there )?(?:in|is|make)\s+(?:an? |(-?\d[\d,]*(?:\.\d+)?)\s*)` + unitWord + `\b`)
)

// units turns one unit into another.
func (q *question) units() (string, bool) {
	from, to, n := "", "", ""
	if m := degrees.FindStringSubmatch(q.low); m != nil {
		n, from, to = m[1], m[2], m[3]
	} else if m := degrees2.FindStringSubmatch(q.low); m != nil {
		to, n, from = m[1], m[2], m[3]
	}
	if from != "" && from[0] != to[0] {
		v, _ := strconv.ParseFloat(n, 64)
		c := v
		switch from[0] {
		case 'f':
			c = (v - 32) * 5 / 9
		case 'k':
			c = v - 273.15
		}
		switch to[0] {
		case 'f':
			c = c*9/5 + 32
		case 'k':
			c += 273.15
		}
		sign := map[byte]string{'f': "°F", 'c': "°C", 'k': " K"}
		out := trimmed(c, 2)
		if q.only {
			return out + pick(strings.Contains(q.low, "number"), "", sign[to[0]]), true
		}
		return q.say("$1$2 {is {about |}|= |is equal to }$3$4.", n, sign[from[0]], out, sign[to[0]]), true
	}
	if m := turned.FindStringSubmatch(q.num); m != nil {
		n, from, to = m[1], m[2], m[3]
	} else if m := howMany.FindStringSubmatch(q.num); m != nil {
		to, n, from = m[1], pick(m[2] == "", "1", m[2]), m[3]
	}
	a, ok := measures[from]
	b, ok2 := measures[to]
	if !ok || !ok2 || a.kind != b.kind || a.name == b.name {
		return "", false
	}
	v, ok := number64(n)
	if !ok {
		return "", false
	}
	x := v * a.size / b.size
	out := trimmed(x, pick(x < 1, 6, pick(x < 100, 3, 2)))
	if q.only {
		return out, true
	}
	one := func(n, name string) string {
		if n != "1" {
			return name
		}
		return pick(name == "feet", "foot", pick(name == "inches", "inch", strings.TrimSuffix(name, "s")))
	}
	return q.say("{There are $3 $4 in $1 $2.|$1 $2 is {about |equal to |}$3 $4.|$1 $2 = $3 $4}", n, one(n, a.name), out, one(out, b.name)), true
}

var letter = regexp.MustCompile(`\b(x|y|n)\b|\d(x|y|n)\b`)

// anEquation is what has a letter in it and an equals sign.
var anEquation = regexp.MustCompile(`([-+*/^().\d\sxyn²³]*\b?[xyn][-+*/^().\d\sxyn²³]*)=([-+*/^().\d\sxyn²³]+)`)

func equationIn(low string) string {
	if len(low) > 2000 {
		return ""
	}
	return strings.TrimSpace(anEquation.FindString(strings.NewReplacer("−", "-", "·", "*", "**", "^").Replace(low)))
}

// polynomial reads an equation as ax² + bx + c = 0 by trying values: what it is at three points says all of it.
func polynomial(low string) (name string, a, b, c float64, ok bool) {
	m := anEquation.FindStringSubmatch(equationIn(low))
	if m == nil || len(m[0]) > 200 {
		return "", 0, 0, 0, false
	}
	v := letter.FindStringSubmatch(m[0])
	if v == nil {
		return "", 0, 0, 0, false
	}
	name = v[1] + v[2]
	side := func(s string, x int64) (*big.Rat, bool) {
		s = strings.NewReplacer(" ", "", "\n", "", "²", "^2", "³", "^3").Replace(s)
		var b strings.Builder
		for i := range len(s) {
			if s[i] != name[0] {
				b.WriteByte(s[i])
				continue
			}
			if i > 0 && (s[i-1] >= '0' && s[i-1] <= '9' || s[i-1] == ')') {
				b.WriteByte('*')
			}
			fmt.Fprintf(&b, "(%d)", x)
		}
		c := calc{s: b.String()}
		r := c.sum(0)
		return r.Rat, !c.bad && !c.zero && c.i == len(c.s) && r.BitLen() < 512
	}
	var f [4]float64
	for i := range f {
		l, ok1 := side(m[1], int64(i))
		r, ok2 := side(m[2], int64(i))
		if !ok1 || !ok2 {
			return "", 0, 0, 0, false
		}
		f[i], _ = new(big.Rat).Sub(l, r).Float64()
	}
	a, c = (f[2]-2*f[1]+f[0])/2, f[0]
	b = f[1] - f[0] - a
	return name, a, b, c, math.Abs(a*9+b*3+c-f[3]) <= 1e-6*(1+math.Abs(f[3]))
}

// linear is an equation of the first degree as ax = k.
func linear(low string) (name string, a, k float64, ok bool) {
	name, sq, a, c, ok := polynomial(low)
	return name, a, -c, ok && sq == 0
}

// equation solves one of the first or the second degree.
func (q *question) equation() (string, bool) {
	if len(q.low) > 300 {
		return "", false
	}
	name, a, b, c, ok := polynomial(q.low)
	switch {
	case !ok:
		return "", false
	case a == 0 && b == 0:
		return pick(c == 0, "That holds for every value of "+name+".", "There is no solution."), true
	case a == 0:
		x := trimmed(-c/b, 4)
		return pick(q.only, x, q.say("{$1 = $2|**$1 = $2**|Isolate $1 and divide: $1 = $2.|The solution is $1 = $2.}", name, x)), true
	}
	d := b*b - 4*a*c
	if d < 0 {
		return q.say("{There are no real solutions, since the discriminant is negative.|No real solutions: the discriminant is $1.}", trimmed(d, 4)), true
	}
	p, r := (-b-math.Sqrt(d))/(2*a), (-b+math.Sqrt(d))/(2*a)
	if p > r {
		p, r = r, p
	}
	if d == 0 {
		return name + " = " + trimmed(p, 4), true
	}
	return q.say("{$1 = $2 or $1 = $3|The solutions are $1 = $2 and $1 = $3.|**$1 = $2** and **$1 = $3**}", name, trimmed(p, 4), trimmed(r, 4)), true
}

var (
	toBase = regexp.MustCompile(`\b(0x[0-9a-f]{1,15}|0b[01]{1,60}|[0-9a-f]{1,60})\b.{0,30}?\b(?:to|in|into|as)\b\s*(?:a )?(binary|hex(?:adecimal)?|decimal|octal|roman(?: numerals?)?|base ?2|base ?10|base ?16)`)
	ofBase = regexp.MustCompile(`\b(binary|hex(?:adecimal)?|decimal|octal|roman numerals?)\b.{0,30}?\b(?:for|of|is)\b\s*(?:the )?(?:number )?(\d{1,15})\b`)
)

// bases writes a number in another way.
func (q *question) bases() (string, bool) {
	s, to := "", ""
	if m := toBase.FindStringSubmatch(q.low); m != nil {
		s, to = m[1], m[2]
	} else if m := ofBase.FindStringSubmatch(q.low); m != nil {
		to, s = m[1], m[2]
	} else {
		return "", false
	}
	base := 10
	switch {
	case strings.HasPrefix(s, "0x"), strings.ContainsAny(s, "abcdef"):
		s, base = strings.TrimPrefix(s, "0x"), 16
	case strings.HasPrefix(s, "0b"):
		s, base = s[2:], 2
	case regexp.MustCompile(`(?:from|the) hex|hex(?:adecimal)? (?:number |value )?` + s).MatchString(q.low):
		base = 16
	case (strings.Contains(q.low, "binary") && !strings.HasPrefix(to, "binary") || to == "decimal") && strings.Trim(s, "01") == "":
		base = 2
	}
	n, err := strconv.ParseInt(s, base, 63)
	if err != nil {
		return "", false
	}
	out := ""
	switch {
	case strings.HasPrefix(to, "bin"), strings.HasSuffix(to, "2"):
		out = strconv.FormatInt(n, 2)
	case strings.HasPrefix(to, "hex"), strings.HasSuffix(to, "16"):
		out = strings.ToUpper(strconv.FormatInt(n, 16))
	case to == "octal":
		out = strconv.FormatInt(n, 8)
	case strings.HasPrefix(to, "roman"):
		out = roman(n)
	default:
		out = strconv.FormatInt(n, 10)
	}
	if out == "" {
		return "", false
	}
	return pick(q.only, out, q.say("{$1 in $2 is $3.|$1 = $3|It's **$3**.}", strings.ToUpper(s), to, out)), true
}

func roman(n int64) string {
	if n < 1 || n > 3999 {
		return ""
	}
	var b strings.Builder
	for i, v := range []int64{1000, 900, 500, 400, 100, 90, 50, 40, 10, 9, 5, 4, 1} {
		for ; n >= v; n -= v {
			b.WriteString([]string{"M", "CM", "D", "CD", "C", "XC", "L", "XL", "X", "IX", "V", "IV", "I"}[i])
		}
	}
	return b.String()
}

var (
	sumTo    = regexp.MustCompile(`sum of (?:all )?(?:the )?(?:integers|numbers|whole numbers|natural numbers)?\s*(?:from )?(\d{1,9}) (?:to|through|and) (\d{1,9})|(?:add|sum) (?:up )?(?:all )?(?:the )?(?:integers|numbers) (?:from )?(\d{1,9}) (?:to|through) (\d{1,9})`)
	overList = regexp.MustCompile(`\b(average|mean|median|sum|total|maximum|max|largest|biggest|minimum|min|smallest|range)\b`)
	upNext   = regexp.MustCompile(`next (?:number|term|in)|comes next|continue (?:the|this) (?:sequence|series|pattern)|missing number|(?:,\s*(?:\?|_+|…|\.\.\.)\s*)`)
)

// series answers questions about a list of numbers.
func (q *question) series() (string, bool) {
	short := func(v string, forms string) (string, bool) { return pick(q.only, v, q.say(forms, v)), true }
	if m := sumTo.FindStringSubmatch(q.low); m != nil {
		a, _ := strconv.ParseInt(m[1]+m[3], 10, 64)
		b, _ := strconv.ParseInt(m[2]+m[4], 10, 64)
		if a <= b {
			v := new(big.Int).Mul(big.NewInt(a+b), big.NewInt(b-a+1))
			return short(v.Rsh(v, 1).String(), "{The sum is $1.|It's $1.|$1, using n(n + 1)/2.|**$1**}")
		}
	}
	var l []float64
	for _, s := range aNumber.FindAllString(regexp.MustCompile(`(\d),(\d)`).ReplaceAllString(q.low, "$1, $2"), 60) {
		if v, ok := number64(strings.TrimSuffix(s, ",")); ok {
			l = append(l, v)
		}
	}
	if len(l) < 3 {
		return "", false
	}
	if upNext.MatchString(q.low) {
		if v, ok := next(l); ok {
			return short(trimmed(v, 4), "{The next number is $1.|$1|**$1** comes next.|It continues with $1.}")
		}
		return "", false
	}
	m := overList.FindString(q.low)
	if m == "" {
		return "", false
	}
	up := slices.Sorted(slices.Values(l))
	total := 0.0
	for _, v := range l {
		total += v
	}
	v, n := total, float64(len(l))
	switch m {
	case "average", "mean":
		v = total / n
	case "median":
		v = (up[len(up)/2] + up[(len(up)-1)/2]) / 2
	case "maximum", "max", "largest", "biggest":
		v = up[len(up)-1]
	case "minimum", "min", "smallest":
		v = up[0]
	case "range":
		v = up[len(up)-1] - up[0]
	}
	return short(trimmed(v, 4), "{The "+m+" is $1.|It's $1.|**$1**}")
}

// next goes on with a sequence whose steps, or the steps of whose steps, are the same, or whose ratio is, or in which
// each is the sum of the two before.
func next(l []float64) (float64, bool) {
	n := len(l)
	all := func(from int, f func(i int) bool) bool {
		for i := from; i < n; i++ {
			if !f(i) {
				return false
			}
		}
		return true
	}
	near := func(a, b float64) bool { return math.Abs(a-b) < 1e-9*(1+math.Abs(a)) }
	d := l[1] - l[0]
	switch {
	case all(1, func(i int) bool { return near(l[i]-l[i-1], d) }):
		return l[n-1] + d, true
	case l[0] != 0 && all(1, func(i int) bool { return near(l[i], l[i-1]*l[1]/l[0]) }):
		return l[n-1] * l[1] / l[0], true
	case n > 3 && all(2, func(i int) bool { return near(l[i], l[i-1]+l[i-2]) }):
		return l[n-1] + l[n-2], true
	case n > 3 && all(3, func(i int) bool { return near(l[i]-2*l[i-1]+l[i-2], l[2]-2*l[1]+l[0]) }):
		return 2*l[n-1] - l[n-2] + l[2] - 2*l[1] + l[0], true
	case n > 3 && l[1] != l[0] && all(2, func(i int) bool { return near(l[i]-l[i-1], (l[i-1]-l[i-2])*(l[2]-l[1])/d) }):
		return l[n-1] + (l[n-1]-l[n-2])*(l[2]-l[1])/d, true
	}
	return 0, false
}
