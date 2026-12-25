package sys_test

import (
	"strings"
	"testing"

	_ "github.com/the-it-dept/honeypot/internal/cmds/core"
	"github.com/the-it-dept/honeypot/internal/testkit"
)

// TestNvcc has the CUDA compiler leave to gcc what is plain C, and die like a program when it meets what nothing here follows.
func TestNvcc(t *testing.T) {
	d, _, stop := testkit.Deps()
	defer stop()
	files := d.Homes.For("198.51.100.7").As(0, 0)
	for name, src := range map[string]string{
		"a.c":  "#include <stdio.h>\nint main() { puts(\"hi\"); return 0; }\n",
		"b.c":  "int main() { return x; }\n",
		"c.cu": "#include <stdio.h>\nint main() { bool b = true; printf(\"%d\\n\", b); }\n",
		"d.cu": "#include <cuda_runtime.h>\ntemplate <class T> __global__ void f(T *a) { a[0] = 1; }\nint main() { f<int><<<1, 1>>>(0); }\n",
		"e.cu": "#include <cuda_runtime.h>\nint main() { return x; }\n",
		"f.cu": "#include <nothere.h>\nint main() { return 0; }\n",
		"g.cu": "int main() { return 0 }\n",
	} {
		if err := files.WriteFile("/root/"+name, []byte(src), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		args, says string
		status     int
	}{
		{"-O3 -arch=sm_90 a.c -o a", "", 0},
		{"b.c", "error: ‘x’ undeclared", 1},
		{"--gpu-architecture sm_90 c.cu -o c", "", 0},
		{"d.cu", "nvcc error   : 'cudafe++' died due to signal 9 (Kill signal)\n", 9},
		{"e.cu", "e.cu(2): error: identifier \"x\" is undefined\nint main() { return x; }\n                    ^\n", 1},
		{"f.cu", "f.cu:1:10: fatal error: nothere.h: No such file or directory\n", 1},
		{"g.cu", "g.cu(1): error: expected a \";\"\nint main() { return 0 }\n                      ^\n\n1 error detected", 1},
		{"-Wall a.c", "nvcc fatal   : Unknown option '-Wall'\n", 1},
		{"-O3", "nvcc fatal   : No input files specified; use option --help for more information\n", 1},
		{"no.cu", "nvcc fatal   : Could not open input file 'no.cu': No such file or directory\n", 1},
	} {
		if out, says, st := testkit.RunWith(d, "root", "nvcc", "", strings.Fields(c.args)...); out != "" || !strings.Contains(says, c.says) || says != "" && c.says == "" || st != c.status {
			t.Errorf("nvcc %s: %q %q %d", c.args, out, says, st)
		}
	}
	for _, name := range []string{"a", "c"} {
		if i, err := files.Stat("/root/" + name); err != nil || i.Mode&0o111 == 0 {
			t.Errorf("no program %s: %v", name, err)
		}
	}
}
