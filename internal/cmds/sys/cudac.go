package sys

import (
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Programs for a GPU are C++ with a little more. What people write to try one is nearly always C with that little more,
// and of this kernels makes C, which the compiler here understands: a launch becomes a loop over the threads.

var (
	cudaTokens = regexp.MustCompile(`(?s)//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|(?m:^)[ \t]*#(?:\\\n|[^\n])*|[A-Za-z_]\w*|\d[\w.]*|<<<|>>>|<<|>>|::|->|[ \t\r]+|\n|.`)
	cudaWord   = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	cudaFixed  = regexp.MustCompile(`(?m)\b(?:(?:static|constexpr|const)\s+)+(?:const\s+)?(?:unsigned(?:\s+int)?|int|size_t|long)\s+(\w+)\s*=\s*([\w\s*+()/-]+);`)
	cudaCasts  = regexp.MustCompile(`\b(?:static|reinterpret|const)_cast\s*<([\w\s*]+)>\s*\(`)
	cudaArrays = regexp.MustCompile(`\bnew\s+(\w+)\s*\[([^\]\n]+)\]`)
	cudaStruct = regexp.MustCompile(`(?m)^(\s*)struct\s+(\w+)\s*\{`)
	cudaHeader = regexp.MustCompile(`^\s*#\s*include\s*[<"]([^>"]+)[>"]`)
)

const mostKernels = 256 << 10

// kernels makes C of the text of a .cu file. ok is false when it has something that C has no word for.
func kernels(src string) (out string, ok bool) {
	if len(src) > mostKernels {
		return "", false
	}
	src = cudaFixed.ReplaceAllStringFunc(src, func(s string) string {
		m := cudaFixed.FindStringSubmatch(s)
		if strings.Contains(m[2], "sizeof") || strings.Contains(m[2], "(") && regexp.MustCompile(`\w\s*\(`).MatchString(m[2]) || regexp.MustCompile(`[a-z]`).MatchString(m[2]) {
			return s
		}
		return "enum { " + m[1] + " = " + m[2] + " };"
	})
	src = cudaCasts.ReplaceAllString(src, "($1)(")
	src = cudaArrays.ReplaceAllString(src, "($1 *)malloc(sizeof($1) * ($2))")
	src = cudaStruct.ReplaceAllString(src, "${1}typedef struct $2 $2; struct $2 {")
	l := cudaTokens.FindAllString(src, -1)
	sizes := map[string]bool{} // the names of a dim3
	// next is the first of l from i that is not space or a comment.
	space := func(s string) bool {
		return strings.TrimSpace(s) == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, "/*")
	}
	next := func(i int) int {
		for i < len(l) && space(l[i]) {
			i++
		}
		return i
	}
	at := func(i int) string {
		if i = next(i); i < len(l) {
			return l[i]
		}
		return ""
	}
	// until is where the list that begins at i has one of ends, outside of brackets, and the places of sep before it.
	until := func(i int, sep string, ends ...string) (int, []int) {
		var cuts []int
		for depth := 0; i < len(l); i++ {
			switch {
			case depth == 0 && slices.Contains(ends, l[i]):
				return i, cuts
			case depth == 0 && l[i] == sep:
				cuts = append(cuts, i)
			case l[i] == "(" || l[i] == "[" || l[i] == "{":
				depth++
			case l[i] == ")" || l[i] == "]" || l[i] == "}":
				if depth--; depth < 0 {
					return -1, nil
				}
			}
		}
		return -1, nil
	}
	size := func(from, to int) string {
		s := strings.TrimSpace(strings.Join(l[from:to], ""))
		if sizes[s] {
			return s
		}
		if strings.HasPrefix(s, "dim3") {
			return "__" + s
		}
		return "__dim3((unsigned)(" + s + "))"
	}
	var b strings.Builder
	for i := 0; i < len(l); i++ {
		t := l[i]
		switch {
		case strings.HasPrefix(strings.TrimSpace(t), "#"):
			if m := cudaHeader.FindStringSubmatch(t); m != nil {
				switch h := m[1]; {
				case strings.HasPrefix(h, "cuda") || h == "iostream" || h == "iomanip":
					t = ""
				case slices.Contains([]string{"cstdio", "cstdlib", "cstring", "cmath", "cstdint", "cassert", "ctime", "climits", "cfloat", "cstddef", "csignal"}, h):
					t = "#include <" + h[1:] + ".h>"
				case !strings.HasSuffix(h, ".h"):
					return "", false
				}
			}
			b.WriteString(t)
		case t == "__global__" || t == "__device__" || t == "__host__" || t == "__constant__" || t == "__managed__":
		case t == "__forceinline__":
			b.WriteString("static inline")
		case t == "nullptr":
			b.WriteString("NULL")
		case t == "auto":
			b.WriteString("__auto_type")
		case t == "using":
			if end, _ := until(i, "", ";"); end > 0 {
				i = end
			}
		case t == "extern" && at(i+1) == `"C"`:
			if i = next(i + 1); at(i+1) == "{" {
				return "", false
			}
		case t == "std" && at(i+1) == "::":
			i = next(i + 1)
		case t == "template" || t == "class" || t == "namespace" || t == "operator" || t == "__syncthreads" || t == "__shared__" || t == "vector" || t == "new" || t == "texture":
			return "", false
		case t == "delete":
			if at(i+1) == "[" {
				i = next(next(i+1) + 1)
			}
			end, _ := until(i+1, "", ";")
			if end < 0 {
				return "", false
			}
			b.WriteString("free(" + strings.Join(l[i+1:end], "") + ");")
			i = end
		case (t == "cout" || t == "cerr") && at(i+1) == "<<":
			end, cuts := until(i, "<<", ";")
			if end < 0 {
				return "", false
			}
			b.WriteString("do { ")
			for k, c := range cuts {
				to := end
				if k+1 < len(cuts) {
					to = cuts[k+1]
				}
				x := strings.TrimSpace(strings.ReplaceAll(strings.Join(l[c+1:to], ""), "std::", ""))
				if x == "endl" {
					x = `"\n"`
				} else if x == "flush" || x == "" {
					continue
				}
				b.WriteString("__out(" + pick(t == "cout", "stdout", "stderr") + ", (" + x + ")); ")
			}
			b.WriteString("} while (0);" + strings.Repeat("\n", strings.Count(strings.Join(l[i:end], ""), "\n")))
			i = end
		case t == "dim3":
			n := next(i + 1)
			if n < len(l) && l[n] == "(" { // one without a name
				b.WriteString("__dim3")
				continue
			}
			if n >= len(l) || !cudaWord.MatchString(l[n]) || !slices.Contains([]string{"(", ";", ","}, at(n+1)) {
				b.WriteString(t)
				if n < len(l) {
					sizes[l[n]] = true
				}
				continue
			}
			end, cuts := until(n, ",", ";", ")")
			if end < 0 || l[end] == ")" { // of a function
				b.WriteString(t)
				sizes[l[n]] = true
				continue
			}
			for from, k := n, 0; ; k++ {
				to := end
				if k < len(cuts) {
					to = cuts[k]
				}
				name, args, has := strings.Cut(strings.TrimSpace(strings.Join(l[from:to], "")), "(")
				if strings.Contains(name, "=") {
					return "", false
				}
				if !has {
					args = "1)"
				}
				sizes[strings.TrimSpace(name)] = true
				b.WriteString("dim3 " + name + " = __dim3(" + args + ";")
				if from = to + 1; k == len(cuts) {
					break
				}
			}
			i = end
		case cudaWord.MatchString(t) && at(i+1) == "<<<":
			from := next(i+1) + 1
			end, cuts := until(from, ",", ">>>")
			if end < 0 || len(cuts) == 0 {
				return "", false
			}
			to := end
			if len(cuts) > 1 { // how much memory the threads share, and the stream
				to = cuts[1]
			}
			b.WriteString("__CUDA_LAUNCH(" + size(from, cuts[0]) + ", " + size(cuts[0]+1, to) + ") " + t)
			i = end
		default:
			b.WriteString(t)
		}
	}
	return b.String(), true
}

var (
	cudaUnknown = regexp.MustCompile(`(?m)^[^:\n]+:(\d+):\d+: error: [‘'](\w+)[’'] undeclared`)
	cudaMissing = regexp.MustCompile("undefined reference to `(\\w+)'")
	cudaHeading = regexp.MustCompile(`(?s)[^:\n]+:\d+:\d+: fatal error: [^\n]+: No such file or directory\n.*?compilation terminated\.\n`)
	cudaWrong   = regexp.MustCompile(`(?m)^[^:\n]+:(\d+):(\d+): error: (.*)$`)
	// cudaWrongs are the mistakes that are ones in C++ too, as the front end names them.
	cudaWrongs = []struct{ says, is string }{{"expected ‘;’ before ‘}’ token", `expected a ";"`}, {"expected expression before ‘;’ token", "expected an expression"}, {"expected expression before ‘)’ token", "expected an expression"}, {"expected declaration or statement at end of input", `expected a "}"`}}
)

// front is what the front end of nvcc says where the compiler here found a header that is not there, a name that nobody
// declared, or a plain slip.
func front(says, file, src string) string {
	if s := cudaHeading.FindString(says); s != "" {
		return s
	}
	l := strings.Split(src, "\n")
	if m := cudaWrong.FindStringSubmatch(says); m != nil {
		for _, x := range cudaWrongs {
			line, _ := strconv.Atoi(m[1])
			col, _ := strconv.Atoi(m[2])
			if m[3] != x.says || line < 1 || line > len(l) {
				continue
			}
			text := strings.TrimRight(l[line-1], "\r")
			if col = min(max(col-1, 0), len(text)); strings.Contains(x.is, ";") {
				col += max(0, strings.Index(text[col:], "}"))
			}
			return slip(file, line, col, x.is, text)
		}
	}
	line, name := 0, ""
	if m := cudaUnknown.FindStringSubmatch(says); m != nil {
		line, _ = strconv.Atoi(m[1])
		name = m[2]
	} else if m := cudaMissing.FindStringSubmatch(says); m != nil {
		name = m[1]
		line = 1 + slices.IndexFunc(l, func(s string) bool { return strings.Contains(s, name+"(") })
	}
	if line < 1 || line > len(l) {
		return ""
	}
	text := strings.TrimRight(l[line-1], "\r")
	col := max(0, strings.Index(text, name))
	return slip(file, line, col, `identifier "`+name+`" is undefined`, text)
}

func slip(file string, line, col int, what, text string) string {
	return fmt.Sprintf("%s(%d): error: %s\n%s\n%s^\n\n1 error detected in the compilation of \"%[1]s\".\n", file, line, what, clip(text, 400), strings.Repeat(" ", min(col, 400)))
}
