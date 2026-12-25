package core

import (
	_ "embed"
	"fmt"
	"io"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/testkit"
)

//go:embed py/testdata/golden.txt
var pythonSays string

// TestPythonAgrees runs programs whose output a real Python gave, with -c and from a file.
func TestPythonAgrees(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	for _, c := range strings.Split(pythonSays, "=== ")[1:] {
		src, want, _ := strings.Cut(c, "\n--- c\n")
		asFile := want
		if a, f, ok := strings.Cut(want, "--- file\n"); ok {
			want, asFile = a, f
		}
		for _, how := range [][2]string{{`python3 -c "$(cat t.py)"`, want}, {"python3 t.py", asFile}} {
			out, _ := b.as("root", "cd /root; cat > t.py <<'EOFX'\n"+src+"\nEOFX\n"+how[0]+" 2>&1; echo \"=> $?\"")
			if strings.TrimSpace(out) != strings.TrimSpace(how[1]) {
				t.Errorf("%s of\n%s\n got %s\nwant %s", how[0], src, out, how[1])
			}
		}
	}
}

//go:embed py/testdata/scripts.txt
var scriptsSay string

// TestScriptsAgree runs scripts of the kinds that intruders and their agents write, whose output a real Python gave:
// py/testdata/record.py has how. A line "…" is another each time.
func TestScriptsAgree(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	for _, c := range strings.Split(scriptsSay, "=== ")[1:] {
		name, rest, _ := strings.Cut(c, "\n")
		src, want, _ := strings.Cut(rest, "\n--- prints\n")
		out, _ := b.as("root", "rm -rf /w; mkdir /w; cd /w; cat > "+name+" <<'EOFX'\n"+src+"\nEOFX\nLANG=C.UTF-8 python3 "+name+" 2>&1; echo \"=> $?\"")
		got, is := strings.Split(strings.TrimRight(out, "\n"), "\n"), strings.Split(strings.TrimRight(want, "\n"), "\n")
		for i, l := range is {
			if i >= len(got) || got[i] != l && l != "…" {
				t.Errorf("%s, line %d:\n got %q\nwant %q", name, i+1, strings.Join(got[min(i, len(got)):min(i+2, len(got))], "\n"), l)
				break
			}
		}
		if len(got) > len(is) {
			t.Errorf("%s says %d lines instead of %d", name, len(got), len(is))
		}
	}
}

func TestPythonPrompt(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	out := b.typed("python3", "1+1\rfor i in range(2):\r    print('n', i)\r\r'a' 'b'\rNone\rfoo\rdef f(a):\r    return a*2\r\rf(21)\rprint(\r7)\rimport sys; sys.stdin.isatty(), sys.stdout.isatty()\rexit\rexit()\r")
	last := 0
	for _, want := range []string{"Python 3.12.3 (main, ", "[GCC 13.3.0] on linux\r\n", ">>> ", "2\r\n", "... ", "n 0\r\nn 1\r\n", "'ab'\r\n>>> ", "Traceback (most recent call last):\r\n  File \"<stdin>\", line 1, in <module>\r\nNameError: name 'foo' is not defined\r\n",
		"42\r\n", "... ", "7\r\n", "(True, True)\r\n", "Use exit() or Ctrl-D (i.e. EOF) to exit\r\n"} {
		i := strings.Index(out[last:], want)
		if i < 0 {
			t.Fatalf("no %q in what came after %q of %q", want, out[max(0, last-40):last], out)
		}
		last += i + len(want)
	}
	if out := b.typed(`python3 -c 'import pty; pty.spawn("/bin/bash")'`, "echo $((6*7)); exit\r"); !strings.Contains(out, "42\r\n") {
		t.Errorf("no shell from pty.spawn: %q", out)
	}
	w := wait(300 * time.Millisecond)
	if out := b.keyed(io.MultiReader(strings.NewReader("python3 -c 'import time; time.sleep(100)'\r"), &w, strings.NewReader("\x03exit\r"))); !strings.Contains(out, "^C") {
		t.Errorf("Ctrl-C gave %q", out)
	}
}

// TestPythonAndTheMachine has Python agree with the other commands about where it runs.
func TestPythonAndTheMachine(t *testing.T) {
	b := newBox(t)
	defer b.stop()
	m := b.d.Machine
	b.want(`cd /tmp; python3 -c "import torch; print(torch.cuda.is_available(), torch.cuda.device_count(), torch.cuda.get_device_name(0))"`, "True 8 "+m.GPUName+"\n")
	b.want(`cd /tmp; python3 -c 'import os; print(os.uname().release, os.uname().nodename, os.cpu_count(), os.getcwd())'`, fmt.Sprintln(m.Versions.Kernel, m.Hostname, m.CPUs, "/tmp"))
	b.want(`python3 -c 'open("x", "w").write("hi\n"); print(open("x").read())'; cat x`, "hi\n\nhi\n")
	b.want(`echo in | python3 -c 'import sys; print([l for l in sys.stdin], input.__name__)'`, "['in\\n'] input\n")
	b.want(`python3 -c 'import os; print("lost"); os.execl("/bin/echo", "echo", "hi")'`, "hi\n")
	b.want(`python3 -c 'import os; print("late"); os.system("echo early")'`, "early\nlate\n")
	b.want(`python3 --nosuch 2>&1 | head -1; python3 -V`, "unknown option --nosuch\nPython 3.12.3\n")
	b.want(`python3 -c 'import zlib, base64; exec(zlib.decompress(base64.b64decode(b"eJwrKMrMK9FQSlTSBAAUTgMk")))'`, "a\n")
}

var slowPython = regexp.MustCompile(`sleep|connect|url|requests|accept|join|input`)

func FuzzPython(f *testing.F) {
	for _, c := range strings.Split(pythonSays, "=== ")[1:] {
		src, _, _ := strings.Cut(c, "\n--- c\n")
		f.Add(src)
	}
	f.Add("a, *a = [0]")
	f.Add("exec('exec(\"print(1)\")')\nl=[1]\nl=[l,l]\nprint('%s' % 5)")
	d, _, stop := testkit.Deps()
	f.Cleanup(stop)
	f.Fuzz(func(_ *testing.T, src string) {
		if !slowPython.MatchString(src) {
			testkit.RunWith(d, "root", "python3", "", "-c", src)
		}
	})
}

// A name that people try leads somewhere, as it does for ping and dig.
func TestNamesFromScripts(t *testing.T) {
	b := newBox(t)
	out, _ := b.as("root", `getent hosts google.com; echo $?; getent ahosts github.com | head -n 1; getent hosts nosuchname.example; echo $?; python3 -c 'import socket; print(socket.gethostbyname("github.com")); socket.gethostbyname("nosuchname.example")' 2>&1 | grep -v '^  '`)
	for _, w := range []string{" google.com\n0\n", "STREAM github.com\n2\n", "\nTraceback", "socket.gaierror: [Errno -"} {
		if !strings.Contains(out, w) {
			t.Errorf("no %q in %q", w, out)
		}
	}
}
