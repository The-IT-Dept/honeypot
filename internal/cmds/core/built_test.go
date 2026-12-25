package core

import (
	_ "embed"
	"regexp"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
)

//go:embed testdata/gcc.txt
var gccSays string

// What differs from one run to the next, or with what started the program.
var varies = regexp.MustCompile(`(?m)/tmp/cc\w{6}\.o|(text|ro)\+0x[0-9a-f]+|^(?:bash: line \d+: +\d+ )?(Aborted|Segmentation fault) +\(core dumped\).*$`)

// TestCompiledProgramsAgree has the messages that gcc 13.3.0 on x86-64 had for each source, and what the program did.
func TestCompiledProgramsAgree(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	for _, c := range strings.Split(gccSays, "=== ")[1:] {
		src, want, _ := strings.Cut(c, "\n--- gcc\n")
		head, src, _ := strings.Cut(src, "\n")
		name, opts, _ := strings.Cut(head, " ")
		run := " -lm -lpthread && ./a.out"
		if name == "x.c" { // which is wrong
			run = ""
		}
		out, _ := b.as("root", "export LC_ALL=C.UTF-8; rm -rf /tmp/w; mkdir /tmp/w; cd /tmp/w; cat > "+name+" <<'EOFX'\n"+src+"\nEOFX\ngcc "+opts+" "+name+" -o a.out"+run+" 2>&1; echo \"=> $?\"")
		if got := varies.ReplaceAllString(out, "$1$2"); got != varies.ReplaceAllString(want, "$1$2") {
			t.Errorf("%s\n%s\n got %s\nwant %s", head, src, got, want)
		}
	}
}

// The address that a compiled program calls is kept, whether or not anybody waits for the answer.
func TestACompiledProgramsCallIsKept(t *testing.T) {
	b := newBox(t)
	b.session(`cat > /tmp/a.c <<'E'
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <netinet/in.h>
int main(){struct sockaddr_in a;memset(&a,0,sizeof a);a.sin_family=AF_INET;a.sin_port=htons(4444);a.sin_addr.s_addr=inet_addr("198.51.100.63");
return connect(socket(AF_INET,SOCK_STREAM,0),(struct sockaddr*)&a,sizeof a)?1:0;}
E
gcc -o /tmp/a /tmp/a.c && timeout 1 /tmp/a`)
	if l := b.events(event.Forward); len(l) != 1 || l[0].Data["target"] != "198.51.100.63:4444" {
		t.Errorf("%+v", l)
	}
}
