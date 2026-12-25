package sys

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/shell"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

var loopback = netip.AddrFrom4([4]byte{127, 0, 0, 1})

// gpuTool is what people run on GPUs that somebody else keeps full: it fails the way it would, in the numbers that
// nvidia-smi shows.
func gpuTool(ctx context.Context, p *shell.Proc, n string, lost func(int) int) int {
	verb := append(slices.Clone(p.Args), "")[0]
	switch n {
	case "torchrun":
		return p.Exec(ctx, "python3", append([]string{"-m", "torch.distributed.run"}, p.Args...)...)
	case "ollama":
		return ollama(ctx, p, verb, lost)
	case "hashcat":
		return hashcat(ctx, p, lost)
	}
	if verb == "-v" || verb == "--version" {
		put(p, p.Deps.Machine.Versions.VLLM+"\n")
		return 0
	}
	if verb != "serve" {
		return lost(pick(verb == "", 1, 2))
	}
	o, _ := getopt("gpu-memory-utilization: port: host: model: tensor-parallel-size: max-model-len: served-model-name: api-key: dtype: quantization: trust-remote-code tokenizer: download-dir: enforce-eager swap-space: max-num-seqs: kv-cache-dtype: seed: uds:", p.Args[1:])
	model := o.get("model", append(slices.Clone(o.args), "Qwen/Qwen3-0.6B")[0])
	port := o.num("port", 8000, 1, 65535)
	at := func() string { return p.Now().UTC().Format("01-02 15:04:05") }
	if !pause(ctx, p, 6*time.Second) {
		return 130
	}
	warn(p, "(APIServer pid=%d) INFO %s [api_server.py:1351] vLLM API server version %s\n(APIServer pid=%[1]d) INFO %[2]s [utils.py:253] non-default args: {'model_tag': '%[4]s', 'model': '%[4]s'}", p.PID, at(), p.Deps.Machine.Versions.VLLM, clip(model, 200))
	if _, busy := socketAt(p, loopback, port, false); busy {
		warn(p, "Traceback (most recent call last):\n  File \"/usr/local/bin/vllm\", line 8, in <module>\n    sys.exit(main())\nOSError: [Errno 98] Address already in use")
		return 1
	}
	record(p, event.Event{Kind: event.Download, URL: "https://huggingface.co/" + clip(strings.TrimPrefix(model, "/"), 300), Data: map[string]any{"tool": "vllm", "outcome": "pretended"}})
	if !pause(ctx, p, 9*time.Second) {
		return 130
	}
	g := gpus(p)[0]
	share, err := strconv.ParseFloat(o.get("gpu-memory-utilization", "0.9"), 64)
	if err != nil || !(share > 0 && share <= 1) {
		share = 0.9
	}
	total := float64(p.Deps.Machine.GPUMemMiB) / 1024
	free := total - float64(g.MemUsedMiB)/1024
	warn(p, "(EngineCore_DP0 pid=%d) INFO %s [core.py:93] Initializing a V1 LLM engine (v%s) with config: model='%s'", p.PID+211, at(), p.Deps.Machine.Versions.VLLM, clip(model, 200))
	if want := total * share; free < want {
		warn(p, "(EngineCore_DP0 pid=%d) ERROR %s [core.py:866] EngineCore failed to start.\n(EngineCore_DP0 pid=%[1]d) ValueError: Free memory on device (%.2[3]f/%.2[4]f GiB) on startup is less than desired GPU memory utilization (%[5]g, %.2[6]f GiB). Decrease GPU memory utilization or reduce GPU memory used by other processes.", p.PID+211, at(), free, total, share, want)
	} else if g.PID == 0 { // nobody uses them any more: the weights are on their way
		warn(p, "(EngineCore_DP0 pid=%d) INFO %s [weight_utils.py:392] Using model weights format ['*.safetensors']", p.PID+211, at())
		<-ctx.Done()
		return 130
	} else {
		warn(p, "(EngineCore_DP0 pid=%d) ERROR %s [core.py:866] EngineCore failed to start.\n(EngineCore_DP0 pid=%[1]d) %[3]s", p.PID+211, at(), outOfMemory(p, g, int(free*1024)+1024+p.Deps.Machine.Seed.Int("oom", 900)))
	}
	warn(p, "(APIServer pid=%d) RuntimeError: Engine core initialization failed. See root cause above. Failed core proc(s): {}", p.PID)
	return 1
}

// ollamaSize is a size as ollama writes it: "4.9 GB", "43 GB".
func ollamaSize(n int64) string {
	unit, v := "B", float64(n)
	for _, u := range []string{"KB", "MB", "GB", "TB"} {
		if v < 1000 {
			break
		}
		v, unit = v/1000, u
	}
	if v < 10 && v != math.Trunc(v) {
		return fmt.Sprintf("%.1f %s", v, unit)
	}
	return fmt.Sprintf("%d %s", int(v), unit)
}

// ollama talks to the server on this machine, if there is one.
func ollama(ctx context.Context, p *shell.Proc, verb string, lost func(int) int) int {
	const port = 11434
	own := p.Deps.Machine.Story.Release("ollama").Version
	call := func(method, path string, body, into any) (int, bool) {
		b, _ := json.Marshal(body)
		if body == nil {
			b = nil
		}
		c, e := join(ctx, p, loopback, port)
		if e != fine {
			return 0, false
		}
		u := &url.URL{Scheme: "http", Host: "127.0.0.1:11434", Path: path}
		a, e := ask(ctx, p, c, request{u: u, host: "127.0.0.1", port: port, method: method, body: string(b), lines: []string{"Host: 127.0.0.1:11434", "User-Agent: ollama/" + own + " (amd64 linux) Go/go1.24.1", "Accept: application/json", "Content-Length: " + strconv.Itoa(len(b)), "Content-Type: application/json"}})
		if e != fine {
			return 0, false
		}
		_ = json.Unmarshal(a.body, into)
		return a.code, true
	}
	var version struct{ Version string }
	_, up := call("GET", "/api/version", nil, &version)
	if verb == "-v" || verb == "--version" {
		if !up {
			put(p, "Warning: could not connect to a running Ollama instance\nWarning: client version is "+own+"\n")
			return 0
		}
		put(p, "ollama version is "+clip(version.Version, 40)+"\n")
		return 0
	}
	switch verb {
	case "serve":
		if up {
			warn(p, "Error: listen tcp 127.0.0.1:11434: bind: address already in use")
			return 1
		}
		warn(p, "time=%s level=INFO source=routes.go:1554 msg=\"Listening on 127.0.0.1:11434 (version %s)\"", p.Now().UTC().Format("2006-01-02T15:04:05.000Z"), own)
		<-ctx.Done()
		return 130
	case "list", "ls", "ps", "run", "pull", "show", "rm", "create", "cp", "stop", "push":
	case "":
		return lost(0)
	default:
		warn(p, "Error: unknown command \"%s\" for \"ollama\"", clip(verb, 100))
		return 1
	}
	if !up {
		warn(p, "Error: ollama server not responding - could not connect to ollama server, run 'ollama serve' to start it")
		return 1
	}
	model := append(slices.DeleteFunc(slices.Clone(p.Args[1:]), func(a string) bool { return strings.HasPrefix(a, "-") }), "")
	switch verb {
	case "list", "ls", "ps":
		var l struct {
			Models []struct {
				Name, Digest string
				Size         int64
				Modified     time.Time `json:"modified_at"`
				Expires      time.Time `json:"expires_at"`
				Context      int       `json:"context_length"`
			}
		}
		call("GET", pick(verb == "ps", "/api/ps", "/api/tags"), nil, &l)
		rows := [][]string{{"NAME", "ID", "SIZE", "MODIFIED"}}
		if verb == "ps" {
			rows[0] = []string{"NAME", "ID", "SIZE", "PROCESSOR", "CONTEXT", "UNTIL"}
		}
		for _, m := range l.Models {
			r := []string{clip(m.Name, 100), clip(m.Digest, 12), ollamaSize(m.Size), box.Ago(p.Now().Sub(m.Modified)) + " ago"}
			if verb == "ps" {
				r = append(r[:3], "100% GPU", strconv.Itoa(m.Context), box.Ago(m.Expires.Sub(p.Now()))+" from now")
			}
			rows = append(rows, r)
		}
		put(p, table(rows, strings.Repeat("l", len(rows[0])), "    "))
		return 0
	case "run":
		if model[0] == "" {
			warn(p, "Error: requires at least 1 arg(s), only received 0")
			return 1
		}
		answer := func(prompt string) int {
			var a struct{ Response, Error string }
			call("POST", "/api/generate", map[string]any{"model": model[0], "prompt": clip(prompt, 32<<10), "stream": false}, &a)
			if a.Error != "" {
				warn(p, "pulling manifest \nError: pull model manifest: file does not exist")
				return 1
			}
			put(p, a.Response+"\n\n")
			return 0
		}
		if q := strings.TrimSpace(strings.Join(model[1:], " ")); q != "" {
			return answer(q)
		}
		if !p.IsTTY(0) {
			b, _ := io.ReadAll(io.LimitReader(p.Stdin, 32<<10))
			return answer(string(b))
		}
		for range 200 {
			put(p, ">>> ")
			l, err := p.ReadLine()
			if l = strings.TrimSpace(l); err != nil || l == "/bye" || l == "/exit" {
				return 0
			}
			if l != "" && answer(l) != 0 {
				return 1
			}
		}
		return 0
	}
	record(p, event.Event{Kind: event.Download, URL: "ollama://" + clip(model[0], 300), Data: map[string]any{"tool": "ollama", "action": verb, "outcome": "not fetched"}})
	warn(p, "pulling manifest ")
	pause(ctx, p, 2*time.Second)
	warn(p, "Error: pull model manifest: file does not exist")
	return 1
}

func hashcat(ctx context.Context, p *shell.Proc, lost func(int) int) int {
	m := p.Deps.Machine
	o, bad := getopt("b,benchmark m:,hash-type a:,attack-mode o:,outfile force w:,workload-profile O,optimized-kernel-enable I,backend-info d:,backend-devices D:,opencl-device-types r:,rules-file show status potfile-disable session: benchmark-all username i,increment", p.Args)
	if bad != "" {
		warn(p, "hashcat: %s '%s'", pick(strings.HasPrefix(bad, "--"), "unrecognized option", "invalid option --"), strings.TrimLeft(bad, "-"))
		return 255
	}
	if !o.has("b", "I") && len(o.args) == 0 {
		return lost(255)
	}
	l := cuda(p)
	defer box.Hold(p, nil)
	if o.has("d") {
		var some []device
		for _, i := range strings.Split(o.get("d", ""), ",") {
			if n, err := strconv.Atoi(i); err == nil && n > 0 && n <= len(l) {
				some = append(some, l[n-1])
			}
		}
		l = some
	}
	put(p, "hashcat (v6.2.6) starting"+pick(o.has("b"), " in benchmark mode", pick(o.has("I"), " in backend information mode", ""))+"\n\n")
	if len(l) == 0 {
		warn(p, "clGetPlatformIDs(): CL_PLATFORM_NOT_FOUND_KHR\n\nATTENTION! No OpenCL, HIP or CUDA installation found.")
		return 255
	}
	head := "CUDA API (CUDA " + m.Versions.CUDA + ")"
	put(p, head+"\n"+strings.Repeat("=", len(head))+"\n")
	for _, g := range l {
		say(p, "* Device #%d: %s, %d/%d MB, %dMCU\n", g.Index+1, m.GPUName, g.free, m.GPUMemMiB, world.AcceleratorOf(m).Units)
	}
	put(p, "\n")
	if o.has("I") {
		return 0
	}
	if !pause(ctx, p, 4*time.Second) {
		return 130
	}
	if o.has("b") {
		for _, h := range []struct {
			mode, name string
			ghs        float64
		}{{"0", "MD5", 148}, {"100", "SHA1", 47.2}, {"1400", "SHA2-256", 19.6}, {"1000", "NTLM", 262}, {"3200", "bcrypt $2*$, Blowfish (Unix)", 0.000171}} {
			if v := o.get("m", h.mode); v != h.mode {
				continue
			}
			t := "* Hash-Mode " + h.mode + " (" + h.name + ")"
			put(p, strings.Repeat("-", len(t))+"\n"+t+"\n"+strings.Repeat("-", len(t))+"\n\n")
			if !toil(ctx, p, l, 3400, 100, 5*time.Second) {
				return 130
			}
			speed := func(v float64) string {
				for _, u := range []string{"GH", "MH", "kH"} {
					if v >= 1 || u == "kH" {
						return fmt.Sprintf("%8.1f %s/s", v, u)
					}
					v *= 1000
				}
				return ""
			}
			sum := 0.0
			for _, g := range l {
				v := h.ghs * g.share() * (1 + float64(m.Seed.Int(fmt.Sprintf("hashcat/%s/%d", h.mode, g.Index), 60)-30)/1000)
				sum += v
				say(p, "Speed.#%d.........: %s (52.63ms) @ Accel:64 Loops:1024 Thr:64 Vec:1\n", g.Index+1, speed(v))
			}
			say(p, "Speed.#*.........: %s\n\n", speed(sum))
		}
		return 0
	}
	if !exists(p, o.args[0]) && !strings.Contains(o.args[0], "$") && len(o.args[0]) < 16 {
		warn(p, "No hashes loaded.\n")
		return 255
	}
	warn(p, "%s: No such file or directory\n", clip(append(o.args, "rockyou.txt")[min(1, len(o.args)-1)], 300))
	return 255
}

// redisCmd is redis-cli.
func redisCmd(ctx context.Context, p *shell.Proc, n string) int {
	o, bad := getopt("+h: p: a:,pass n: s: u: user: r: i: x raw csv eval tls no-auth-warning no-raw json bigkeys stat latency scan pattern: rdb: pipe", p.Args)
	if bad != "" {
		warn(p, "Unrecognized option or bad number of args for: '%s'", bad)
		return 1
	}
	host := o.get("h", "127.0.0.1")
	port := o.num("p", 6379, 1, 65535)
	connectEvent(p, n, host, port)
	a, e := reach(ctx, p, host, port, 0)
	if e != fine {
		warn(p, "Could not connect to Redis at %s:%d: %s", clip(host, 200), port, pick(e == noName, unresolved(p, host), e.String()))
		return 1
	}
	c, e := join(ctx, p, a, port)
	if e != fine {
		warn(p, "Could not connect to Redis at %s:%d: %s", clip(host, 200), port, e)
		return 1
	}
	defer func() { _ = c.Close() }()
	defer context.AfterFunc(ctx, func() { _ = c.Close() })()
	in := bufio.NewReaderSize(c, 4096)
	if v := o.get("a", p.Getenv("REDISCLI_AUTH")); v != "" {
		if o.has("a") && !o.has("no-auth-warning") {
			warn(p, "Warning: Using a password with '-a' or '-u' option on the command line interface may not be safe.")
		}
		if s, err := redis(p, c, in, []string{"AUTH", v}); err == nil && s != "OK" {
			warn(p, "AUTH failed: %s", strings.TrimPrefix(s, "(error) "))
		}
	}
	if o.has("n") {
		_, _ = redis(p, c, in, []string{"SELECT", o.get("n", "0")})
	}
	if o.has("x") { // the last argument comes in through the pipe
		last, _ := io.ReadAll(io.LimitReader(p.Stdin, 16<<20))
		o.args = append(o.args, string(last))
	}
	if len(o.args) > 0 {
		s, err := redis(p, c, in, o.args)
		if err != nil {
			warn(p, "Error: Server closed the connection")
			return 1
		}
		if !p.IsTTY(1) { // plain, for scripts
			s = strings.TrimPrefix(s, "(error) ")
			if len(s) > 1 && s[0] == '"' {
				if v, err := strconv.Unquote(s); err == nil {
					s = v
				}
			}
			s = strings.TrimPrefix(s, "(integer) ")
		}
		put(p, s+"\n")
		return 0
	}
	for range 1000 {
		if p.IsTTY(0) {
			say(p, "%s:%d> ", a, port)
		}
		l, err := p.ReadLine()
		f := strings.Fields(clip(l, 64<<10))
		if err != nil || len(f) > 0 && (f[0] == "quit" || f[0] == "exit") {
			return 0
		}
		if len(f) == 0 {
			continue
		}
		s, err := redis(p, c, in, f)
		if err != nil {
			warn(p, "Error: Server closed the connection")
			return 1
		}
		put(p, s+"\n")
	}
	return 0
}

// redis sends a command and reads the answer as redis-cli shows it.
func redis(p *shell.Proc, c net.Conn, in *bufio.Reader, args []string) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	p.Sess.Go(func() { _, _ = io.WriteString(c, b.String()) })
	left := 4096
	return resp(in, "", 0, &left)
}

// resp reads one value of the RESP protocol. left is how many more there may be.
func resp(in *bufio.Reader, lead string, depth int, left *int) (string, error) {
	if *left--; *left < 0 || depth > 8 {
		return "", io.ErrShortBuffer
	}
	b, err := in.ReadSlice('\n')
	if err != nil || len(b) < 2 {
		return "", io.ErrUnexpectedEOF
	}
	l := strings.TrimRight(string(b), "\r\n")
	if l == "" {
		return "", io.ErrUnexpectedEOF
	}
	n, _ := strconv.Atoi(l[1:])
	switch l[0] {
	case '+':
		return l[1:], nil
	case '-':
		return "(error) " + l[1:], nil
	case ':':
		return "(integer) " + l[1:], nil
	case '$':
		if n < 0 {
			return "(nil)", nil
		}
		v, err := io.ReadAll(io.LimitReader(in, int64(min(n, maxBody))+2))
		if err != nil || len(v) != n+2 {
			return "", io.ErrUnexpectedEOF
		}
		return strconv.Quote(string(v[:n])), nil
	case '*':
		if n <= 0 {
			return pick(n < 0, "(nil)", "(empty array)"), nil
		}
		var out strings.Builder
		for i := 1; i <= n; i++ {
			no := fmt.Sprintf("%*d) ", len(strconv.Itoa(n)), i)
			s, err := resp(in, lead+strings.Repeat(" ", len(no)), depth+1, left)
			if err != nil {
				return "", err
			}
			out.WriteString(pick(i > 1, "\n"+lead, "") + no + s)
			if out.Len() > maxBody {
				return "", io.ErrShortBuffer
			}
		}
		return out.String(), nil
	}
	return l, nil
}
