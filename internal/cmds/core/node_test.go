package core

import (
	_ "embed"
	"regexp"
	"strings"
	"testing"
)

//go:embed testdata/node.txt
var nodeSays string

// What node prints of its own below what a program has in a trace.
var nodeBelow = map[string][]string{
	"22": {
		"    at runScriptInThisContext (node:internal/vm:209:10)",
		"    at node:internal/process/execution:446:12",
		"    at [eval]-wrapper:6:24",
		"    at runScriptInContext (node:internal/process/execution:444:60)",
		"    at evalFunction (node:internal/process/execution:279:30)",
		"    at evalTypeScript (node:internal/process/execution:291:3)",
		"    at node:internal/main/eval_string:74:3",
	},
	"18": {
		"    at Script.runInThisContext (node:vm:122:12)",
		"    at Object.runInThisContext (node:vm:298:38)",
		"    at node:internal/process/execution:82:21",
		"    at [eval]-wrapper:6:24",
		"    at runScript (node:internal/process/execution:81:62)",
		"    at evalScript (node:internal/process/execution:103:10)",
		"    at node:internal/main/eval_string:30:3",
	},
}

func TestNodeAnswersAsNodeDoes(t *testing.T) {
	was := nodeVersion
	defer func() { nodeVersion = was }()
	pid := regexp.MustCompile(`\(node:\d+\)`)
	_, all, _ := strings.Cut(nodeSays, "=====\n")
	for v, full := range map[string]string{"22": "v22.21.1", "18": "v18.19.1"} {
		nodeVersion = func() string { return full }
		b := newBox(t)
		bad := 0
		for c := range strings.SplitSeq(all, "=====\n") {
			src, want, _ := strings.Cut(c, "\n----- 22\n")
			want, old, other := strings.Cut(want, "----- 18\n")
			if other && v == "18" {
				want = old
			}
			for n, l := 4, nodeBelow[v]; n <= len(l); n++ {
				want = strings.ReplaceAll(want, "    @"+string(rune('0'+n)), strings.Join(l[:n], "\n"))
			}
			run := "cat > /tmp/c.js <<'JSEOF'\n" + src + "\nJSEOF\ncd /tmp; node -e \"$(cat c.js)\" 2>&1 </dev/null; echo \"[$?]\""
			if sh, ok := strings.CutPrefix(src, "//sh "); ok {
				run = "rm -rf /tmp/w; mkdir -p /tmp/w; cd /tmp/w; { " + sh + "\n} 2>&1 </dev/null; echo \"[$?]\""
			}
			got, _ := b.as("root", run)
			if got = pid.ReplaceAllString(got, "(node:1)"); got != want {
				if bad++; bad < 6 {
					t.Errorf("node %s with %s\n got %s\nwant %s", full, src, got, want)
				}
			}
		}
		if bad > 0 {
			t.Errorf("node %s: %d programs gave something else", full, bad)
		}
	}
}

// Input from a client is there, or over, also for a program that waits until there is some instead of reading.
func TestInputIsWaitedFor(t *testing.T) {
	b := newBox(t)
	b.want(`node -e 'let s="";process.stdin.on("data",c=>s+=c).on("end",()=>console.log("over",s.length))'`, "over 0\n")
	b.want(`node -e 'require("readline").createInterface({input:process.stdin}).on("close",()=>console.log("closed"))'`, "closed\n")
	b.want(`python3 -c 'import select,sys;print(len(select.select([sys.stdin],[],[],5)[0]))'`, "1\n")
}
