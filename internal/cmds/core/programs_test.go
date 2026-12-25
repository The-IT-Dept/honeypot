package core

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// lacking are the notes that something was not there for a program.
func (b *box) lacking() (l []string) {
	time.Sleep(50 * time.Millisecond)
	for _, e := range b.mem.Events() {
		if s, ok := e.Data["unsupported"].(string); ok && e.Kind != event.Internal {
			l = append(l, s)
		}
	}
	return l
}

// TestNothingEndsSilently has what the interpreters lack fail in a way that the program and its author believe, and be
// written down. None may end with status 0 and nothing said.
func TestNothingEndsSilently(t *testing.T) {
	for _, c := range []struct{ run, says, note string }{
		{`python3 -c 'print("a"); import sqlite3; print("b")'`, "ModuleNotFoundError: No module named '_sqlite3'", "_sqlite3"},
		{`python3 -c 'import dis; dis.dis(compile("a", "", "eval")); print("b")'`, "MemoryError", ""},
		{`python3 -c 'import numpy as np; np.fft.fft([1, 2]); print("b")'`, "ArrayMemoryError", "fft"},
		{`python3 -c 'import numpy as np; np.no_such_thing'`, "AttributeError: module 'numpy' has no attribute 'no_such_thing'", "no_such_thing"},
		{`printf '#include <iostream>\nint main(){std::cout<<1;}\n' > a.cpp; g++ a.cpp && ./a.out`, "g++: fatal error: Killed signal terminated program cc1plus", ""},
		{`printf 'int main(void){return 0;}\n' > a.c; gcc -S a.c`, "gcc: fatal error: Killed signal terminated program cc1", ""},
		{`printf 'x' > a.cu; nvcc a.cu`, "nvcc", ""},
		{`perl -e 'print "a\n"; format STDOUT =
@<<
$x
.
write; print "b\n"'`, "syntax error at -e line 1", ""},
	} {
		b := newBox(t)
		out, _ := b.as("root", "cd /tmp; "+c.run+` 2>&1; echo "=> $?"`)
		if !strings.Contains(out, c.says) && c.says != "nvcc" || strings.Contains(out, "=> 0") || strings.Contains(out, "\nb\n") {
			t.Errorf("%s says %q", c.run, out)
		}
		if l := b.lacking(); c.says != "nvcc" && (len(l) == 0 || !strings.Contains(strings.Join(l, "\n"), c.note)) {
			t.Errorf("%s is noted as %q", c.run, l)
		}
		b.stop()
	}
}

// TestTerminalOfItsOwn has the shell that python3 makes of a reverse shell prompt, edit lines and take Ctrl-C.
func TestTerminalOfItsOwn(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	w := func() io.Reader { w := wait(raced.Limit(300 * time.Millisecond)); return &w }
	s := strings.NewReader
	out := b.keyed(io.MultiReader(s("python3 -c 'import pty; pty.spawn(\"/bin/bash\")'\r"), w(), s("tty; echo $((6*7))x; sleep 60\r"), w(), s("\x03"), w(),
		s("stty -a | head -1; echo $?\rexit\r"), w(), s("echo back; exit\r")))
	last := 0
	for _, want := range []string{"pty.spawn(\"/bin/bash\")'\r\n", "# ", "tty; echo", "/dev/pts/1\r\n42x\r\n", "^C", "# ", "rows 24", "0\r\n", "exit\r\n", "back\r\n"} {
		i := strings.Index(out[last:], want)
		if i < 0 {
			t.Fatalf("no %q in %q", want, out[last:])
		}
		last += i + len(want)
	}
	if strings.Contains(out, "\r\r\n") && strings.Contains(out[strings.Index(out, "pty.spawn"):], "42x\r\r\n") {
		t.Errorf("two carriage returns in %q", out)
	}
	out, _ = b.as("root", `cd /tmp; cat > p.c <<'E'
#include <pty.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/wait.h>
int main(void){int m,r,st;char n[64],b[256];pid_t p=forkpty(&m,n,NULL,NULL);
if(!p){execl("/bin/sh","sh","-c","tty; read x; echo got $x",NULL);_exit(9);}
write(m,"hello\n",6);while((r=read(m,b,sizeof b))>0)fwrite(b,1,r,stdout);
waitpid(p,&st,0);printf("%d\n",WEXITSTATUS(st));return 0;}
E
gcc p.c -lutil && ./a.out | sort`)
	if out != "/dev/pts/1\r\n0\ngot hello\r\nhello\r\n" {
		t.Errorf("forkpty gives %q", out)
	}
}

// TestOtherNames has the other commands see the names and groups that processes give themselves.
func TestOtherNames(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`cd /tmp; cat > n.c <<'E'
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/prctl.h>
int main(int c,char**v){prctl(PR_SET_NAME,"kworker/0:1");strcpy(v[0],"[kw]");memset(v[1],0,strlen(v[1]));fprintf(stderr,"%d",v[1]==v[0]+11);sleep(2);return 0;}
E
gcc n.c -o longname; ./longname --secret 2>&1 & sleep .4; cat /proc/$!/comm; tr '\0' '|' < /proc/$!/cmdline`, "1kworker/0:1\n[kw]|gname||||||||||")
	b.want(`cd /tmp; printf '#!/bin/sh\ncat /proc/$$/comm; exec python3 -c "print(open(\\"/proc/self/comm\\").read(), end=\\"\\")"\n' > a-script; chmod +x a-script; ./a-script; sh -c 'cat /proc/$$/comm; :'`, "a-script\npython3\nsh\n")
	b.want(`python3 -c 'import ctypes; ctypes.CDLL(None).prctl(15, b"sshd", 0, 0, 0); print(open("/proc/self/comm").read())'`, "sshd\n\n")
	b.want(`python3 - <<'E'
import os, subprocess
a = subprocess.Popen(["sleep", "9"]); b = subprocess.Popen(["sleep", "9"], preexec_fn=os.setsid); c = subprocess.Popen(["sh", "-c", "sleep 9 & sleep 9"], start_new_session=True)
print(os.getpgid(a.pid) == os.getpgrp(), os.getpgid(b.pid) == b.pid); os.killpg(os.getpgid(c.pid), 9); print(c.wait()); a.kill(); b.kill()
try: os.getpgid(4999999)
except ProcessLookupError as e: print(e)
E`, "True True\n-9\n[Errno 3] No such process\n")
}

// TestTorchAgrees has torch say of the cards what nvidia-smi says, and show its values.
func TestTorchAgrees(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`python3 -c 'import torch; print(torch.arange(6), torch.ones(3,3).sum().item()); a = torch.ones(2, 2); print(a @ a, a.shape, (a * 2).tolist())'`,
		"tensor([0, 1, 2, 3, 4, 5]) 9.0\ntensor([[2., 2.],\n        [2., 2.]]) torch.Size([2, 2]) [[2.0, 2.0], [2.0, 2.0]]\n")
	out, _ := b.as("root", `python3 -c 'import torch; f, t = torch.cuda.mem_get_info(0); print(0 < f <= t, t == torch.cuda.get_device_properties(0).total_memory, torch.cuda.is_available(), torch.ones(1).cuda())'`)
	if out != "True True True tensor([1.], device='cuda:0')\n" {
		t.Errorf("torch says %q", out)
	}
}

// TestManyOpenThings has a program that lets go of what it opened without closing it go on, as reference counts would.
func TestManyOpenThings(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	b.want(`python3 - <<'E'
import socket, threading
for i in range(3000): open("/etc/hostname").read(3)
for i in range(1200): socket.socket()
for i in range(700): threading.Thread(target=int).start()
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(200); l = [socket.create_connection(s.getsockname()) for i in range(150)]
print(len(l), "all")
E`, "150 all\n")
}
