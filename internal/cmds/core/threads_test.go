package core

import (
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/testkit/raced"
)

// Scanners and guessers of passwords are pools of threads that wait. They get to their end, and what comes after them.
func TestThreadPools(t *testing.T) {
	for name, c := range map[string]struct{ src, want string }{
		"50 threads": {"import concurrent.futures as cf\nex=cf.ThreadPoolExecutor(50)\nprint(sum(ex.map(lambda x:x,range(6000))))", "17997000"},
		"200 threads, 4000 waits": {`import concurrent.futures as cf, time
def f(x):
    time.sleep(0.01); return x
with cf.ThreadPoolExecutor(max_workers=200) as ex: print(sum(ex.map(f, range(4000))))`, "7998000"},
		"100 sleepers": {"import threading,time\nt=[threading.Thread(target=time.sleep,args=(1,)) for _ in range(100)]\n[x.start() for x in t]\nprint(threading.active_count())\n[x.join() for x in t]\nprint(threading.active_count())", "101\n1"},
		"a queue": {`import threading, queue
q=queue.Queue(); done=[]
def w():
    while True:
        x=q.get()
        done.append(x); q.task_done()
for _ in range(100): threading.Thread(target=w,daemon=True).start()
for i in range(3000): q.put(i)
q.join(); print(len(done))`, "3000"},
	} {
		if raced.On && strings.Contains(name, "0 threads") {
			continue // the detector makes thousands of turns take more of the processor than one line may
		}
		t.Run(name, func(t *testing.T) {
			b := newBox(t)
			_ = b.sys().FS.WriteFile("/tmp/x.py", []byte(c.src), 0o644)
			start := time.Now()
			out, _ := b.as("root", "python3 /tmp/x.py; echo after")
			if want := c.want + "\nafter\n"; out != want {
				t.Errorf("%q, want %q", out, want)
			}
			if took := time.Since(start); took > raced.Limit(15*time.Second) {
				t.Errorf("it took %v", took)
			}
			for _, e := range b.events(event.Command) {
				if l, _ := e.Data["limit"].(string); l != "" && strings.Contains(e.Command, "x.py") {
					t.Errorf("a limit was reached: %s", l)
				}
			}
		})
	}
}
