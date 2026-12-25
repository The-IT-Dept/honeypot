package redis

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/svc"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// client is a connection without a socket.
func direct(t testing.TB) *conn {
	d, _, stop := testkit.Deps()
	t.Cleanup(stop)
	s, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	src := netip.MustParseAddrPort("127.0.0.1:50000")
	nc, _ := net.Pipe()
	c := &svc.Conn{Conn: nc, Sess: svc.NewSession(event.NewBus(""), "redis", src, 6379)}
	x := &conn{service: s.(*service), c: c, o: &out{}, id: 11, grown: map[string]bool{}, user: "default"}
	x.st = x.sources.For(src.Addr())
	x.st.clients = append(x.st.clients, x)
	return x
}

func (x *conn) say(t testing.TB, line string) string {
	a, err := words(line)
	if err != nil {
		t.Fatal(err)
	}
	x.do(context.Background(), a)
	if x.o.Buffer == nil {
		return ""
	}
	defer x.o.Reset()
	return x.o.String()
}

// own are the commands whose answer depends on the time or the machine, or in which Debian's build differs.
var own = map[string]bool{}

func init() {
	for _, l := range strings.Split(strings.TrimSpace(`
CONFIG GET dir*
CONFIG GET *
CONFIG REWRITE
CONFIG SET dir /root
CONFIG SET maxclients 99999999
ACL LOG
ACL GENPASS 4
MEMORY STATS
SLOWLOG LEN
OBJECT IDLETIME str
HELLO 3
CONFIG GET *priority
ACL SETUSER u10 +@admin +@connection -client
CLIENT LIST
CLIENT LIST TYPE normal
HELLO 2 SETNAME foo
XPENDING s5 g
XACK s5 g 5-5
XREADGROUP GROUP nog c STREAMS s5 >
OBJECT ENCODING n
EVAL "return redis.call('time')" 0
EVAL "local l=package.loadlib('/no/such.so','luaopen_io') return l" 0
EVAL "local a,b,c=package.loadlib('/no/such.so','luaopen_io') return {b,c}" 0
EVAL "return cjson.decode('{')" 0
EVAL "return #cmsgpack.pack({1,2,3})" 0
EVAL "return struct.pack('>I2',1)" 0
`), "\n") {
		own[l] = true
	}
}

// oneByOne is a command taken away with its subcommands, which the real one then lists.
var oneByOne = regexp.MustCompile(`-client\|[a-z-]+( -client\|[a-z-]+)+`)

func tidy(s string) string {
	l := strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '\r' || r == '\n' })
	l = slices.DeleteFunc(l, func(s string) bool { return s[0] == '$' }) // lengths
	slices.Sort(l)
	return strings.Join(l, " ")
}

// golden.txt has what the Redis 7.0.15 of Ubuntu 24.04 answered to each line.
func TestLikeTheRealOne(t *testing.T) {
	t.Parallel()
	b, err := os.ReadFile("testdata/golden.txt")
	if err != nil {
		t.Fatal(err)
	}
	x := direct(t)
	x.say(t, "ACL SETUSER hax on >pw ~* +@all")
	x.say(t, "CONFIG SET dir /data")
	if got := x.say(t, "DEBUG OBJECT x"); !strings.HasPrefix(got, "-ERR DEBUG command not allowed. If the enable-debug-command option is set to \"local\", you can run it") {
		t.Errorf("CONFIG GET says that DEBUG is off, and it answers %q", got)
	}
	x.st.config["enable-debug-command"] = "yes" // as it was when these were taken
	l := strings.Split(string(b), "\n")
	for i := 0; i+1 < len(l); i++ {
		if !strings.HasPrefix(l[i], ">") { // a new connection
			x.o.v3, x.topics, x.name = false, nil, ""
			x.st.lock("")
			continue
		}
		line := l[i][1:]
		var want string
		if err := json.Unmarshal([]byte(l[i+1]), &want); err != nil {
			t.Fatal(err)
		}
		b := make([]byte, 0, len(want)) // a byte is written as the letter with its number
		for _, r := range want {
			b = append(b, byte(r))
		}
		want = strings.ReplaceAll(string(b), "7.0.15", version)
		got := x.say(t, line)
		if own[line] {
			i++
			continue
		}
		if strings.HasPrefix(line, "ACL ") { // in the order of a hash table, which is another in every process
			got, want = tidy(got), tidy(oneByOne.ReplaceAllString(want, "-client"))
		}
		if got != want {
			t.Errorf("%s\n got %.900q\nwant %.900q", line, got, want)
		}
		i++
	}
}
