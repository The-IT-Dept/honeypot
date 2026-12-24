package core

import (
	"strings"
	"testing"
)

// People compile a few lines to see what a machine is worth. Those must print.
func TestCompiledProgramsPrint(t *testing.T) {
	b := newBox(t)
	b.want(`cd /tmp; echo 'int main(){puts("x");}' > a.c; gcc -w a.c -o a && ./a; echo $?; cp a b; /tmp/b | tr x y`, "x\n0\ny\n")
	b.want(`cd /tmp; printf '#include <stdio.h>\nint sq(int n) { return n * n; }\n' > sq.c; printf '#include <stdio.h>\n#include <stdlib.h>\nint sq(int n);\nint main(int c, char **v) { for (int i = 0; i < 3; i++) printf("%%s %%d\\n", v[1], sq(i)); system("whoami"); return 7; }\n' > m.c; gcc -c sq.c m.c && gcc sq.o m.o -o two && ./two k; echo $?`,
		"k 0\nk 1\nk 4\nroot\n7\n")
	b.want(`cd /tmp; strings a | grep -c '^x$'; file a | cut -d, -f1`, "0\na: ELF 64-bit LSB pie executable\n")
	if out, _ := b.as("root", `cd /tmp; echo 'struct s { int a; }; int main() { struct s x; printf("no"); }' > s.c; gcc s.c -o s; ./s; echo $?`); !strings.HasSuffix(out, "Segmentation fault (core dumped)\n139\n") {
		t.Errorf("a program that is not understood gave %q", out)
	}
	unsupported := 0
	for _, e := range b.mem.Events() {
		if e.Kind == ScriptRun && e.Data["unsupported"] == "source" {
			unsupported++
		}
	}
	if unsupported != 1 {
		t.Errorf("%d events tell of the program that was not understood", unsupported)
	}
}
