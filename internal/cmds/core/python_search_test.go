package core

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// A search leaves out the places where a glance says that no match begins. Pattern.match looks at one place only and
// leaves none out, so the two have to agree.
func TestASearchMissesNothing(t *testing.T) {
	const script = `
import re, random
random.seed(SEED)
parts = ['a', 'b', 'ab', 'A', '[ab]', '[^a]', '.', r'\d', r'\w', r'\b', '^', '$', 'é', '(?:ab|b1)', '(a|1b|)', '(?=a)', '(?!b)', '(?<=a)', '(?<!1)', '(a)?', '(?:a?b?)', '(?>a+)', '(b)(?(1)a|1)', r'(1)\1', 'a(?i:B)', '[a-é]']
ends = ['', '', '', '*', '+', '?', '{2}', '{1,3}', '*?', '+?', '*+', '{0}']
seen = 0
for n in range(ROUNDS):
    p = '|'.join(''.join(random.choice(parts) + '' if e == '' else '(?:' + random.choice(parts) + ')' + e for e in random.choices(ends, k=random.randint(1, 4))) for _ in range(random.randint(1, 3)))
    try:
        c = re.compile(p, random.choice([0, 0, re.I, re.S, re.M]))
        d = re.compile(p.replace('é', '\xe9').encode('latin-1'), c.flags & ~re.U)
    except re.error:
        continue
    for _ in range(6):
        s = ''.join(random.choices('ab1\nA ' + random.choice(['', 'é', 'éĀ']), k=random.randint(0, 24)))
        for x, s in [(c, s), (d, s.encode('latin-1', 'replace'))]:
            want = None
            for i in range(len(s) + 1):
                if m := x.match(s, i):
                    want = m.span(), m.groups()
                    break
            m = x.search(s)
            if (m and (m.span(), m.groups())) != want:
                print(repr(x.pattern), x.flags, repr(s), m, want)
            seen += want is not None
print(seen > 3 * ROUNDS)
`
	rounds := 500
	if raced.On { // a program has five seconds
		rounds = 40
	}
	for seed := range 3 {
		if out, errs, _ := testkit.Run("python3", "", "-c", strings.NewReplacer("SEED", fmt.Sprint(seed), "ROUNDS", fmt.Sprint(rounds)).Replace(script)); out != "True\n" {
			t.Errorf("%d: %s%s", seed, out, errs)
		}
	}
}

// A map of a file is searched a piece at a time, so what lies across the edge of two has to be found too, also in a file
// that is larger than any one value may be.
func TestASearchInAMap(t *testing.T) {
	const script = `
import mmap, random
random.seed(3)
size = 17 << 20
places = [0, 4095, 4096, 4097, 12287, 12288, 28670, 28672, (1 << 20) - 1, 1 << 20, size - 5, size - 4097, size - 4099, size - 12290]
places += [random.randrange(size - 5) for _ in range(10)]
places = places[::EACH]
with open('/tmp/map', 'wb') as f:
    for _ in range(17):
        f.write(b'.' * (1 << 20))
with open('/tmp/map', 'r+b') as f:
    for at in places:
        f.seek(at)
        f.write(b'here!')
        f.flush()
        with mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
            got = m.find(b'here!'), m.rfind(b'here!'), m.find(b'here!', at), m.find(b'here!', at + 1), m.rfind(b'here!', 0, at + 5), m.rfind(b'here!', 0, at + 4), m[at], m[at:at + 5], m[at - size]
        if got != (at, at, at, -1, at, -1, 104, b'here!', 104):
            print(at, got)
        f.seek(at)
        f.write(b'.....')
    for n in 0, 5000:
        f.flush()
        with mmap.mmap(f.fileno(), n, access=mmap.ACCESS_READ) as m:
            size = len(m)
            print(m.find(b'') == 0, m.rfind(b'') == size, m.find(b'', 7), m.find(b'here!'), m.rfind(b'here!'), m.find(b'.', size), m[5:2], m[:3], m[-3:])
    with mmap.mmap(f.fileno(), 5000) as m:
        m[4094:4099] = b'here!'
        print(m.find(b'here!'), m.rfind(b'here!'), m[4094:4099:2], m[4098:4093:-1], m[4094])
`
	const line = "True True 7 -1 -1 -1 b'' b'...' b'...'\n"
	const want = line + line + "4094 4094 b'hr!' b'!ereh' 104\n"
	each := "1"
	if raced.On {
		each = "12"
	}
	if out, errs, _ := testkit.Run("python3", "", "-c", strings.Replace(script, "EACH", each, 1)); out != want {
		t.Errorf("%s%s", out, errs)
	}
}

// bytes and bytearray are looked at where they are, and give what str does.
func TestASearchInBytes(t *testing.T) {
	const script = `
import random
random.seed(5)
def said(f, *a):
    try:
        return f(*a)
    except ValueError:
        return 'none'
for _ in range(3000):
    s = ''.join(random.choices('ab', k=random.randint(0, 12)))
    x = ''.join(random.choices('ab', k=random.randint(0, 3)))
    a = [random.choice([None, *range(-14, 15)]) for _ in range(random.randint(0, 2))]
    for how in 'find', 'rfind', 'index', 'rindex', 'count':
        want = said(getattr(s, how), x, *a)
        for made in bytes, bytearray:
            b = made(s.encode())
            got = [said(getattr(b, how), x.encode(), *a)]
            if len(x) == 1:
                got.append(said(getattr(b, how), ord(x), *a))
            if got != [want] * len(got):
                print(how, b, x, a, got, want)
print('done')
`
	if out, errs, _ := testkit.Run("python3", "", "-c", script); out != "done\n" {
		t.Errorf("%s%s", out, errs)
	}
}

// An object that loses a name while others have it is not at its end, and it is once the last is gone.
func TestTheLastNameOfAnObject(t *testing.T) {
	const script = `
import time, weakref
class Thing:
    def __init__(self, n): self.n = n
    def __del__(self): print('end of', self.n)
def f(x):
    y = x
    del y
    print('f has it')
a = Thing(1)
b = a
del b
print('a has it')
f(a)
w = weakref.ref(a)
del a
print(w())
l = [Thing(2)]
c = l[0]
del c
print('the list has it')
c = l.pop()
del c
print('all gone')

class Node: pass
kept = []
for i in range(NODES):
    n = Node()
    n.other = [i]
    kept.append(n)
x = Node()
w = weakref.ref(x)
at = time.process_time()
for _ in range(3000):
    y = x
    del y
took = time.process_time() - at
print(took < LIMIT or took)
`
	want := "a has it\nf has it\nend of 1\nNone\nthe list has it\nend of 2\nall gone\nTrue\n"
	nodes := 60000
	if raced.On {
		nodes = 5000
	}
	if out, errs, _ := testkit.Run("python3", "", "-c", strings.NewReplacer("LIMIT", fmt.Sprint(raced.Limit(1500*time.Millisecond).Seconds()), "NODES", fmt.Sprint(nodes)).Replace(script)); out != want {
		t.Errorf("%s%s", out, errs)
	}
}
