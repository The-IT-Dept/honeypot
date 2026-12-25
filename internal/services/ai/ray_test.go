package ai

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/services/ai/web/webtest"
	"github.com/the-it-dept/honeypot/internal/world"
)

// submitted gives the cluster a job and waits for its end.
func submitted(t *testing.T, c *webtest.Client, id, entry, more string) (details any, logs string) {
	t.Helper()
	q, _ := json.Marshal(entry)
	began := time.Now()
	c.JSON(200, "POST", "/api/jobs/", fmt.Sprintf(`{"submission_id":%q,"entrypoint":%s%s}`, id, q, more))
	if s := web.Str(c.JSON(200, "GET", "/api/jobs/"+id, ""), "status"); s != "PENDING" && time.Since(began) < 300*time.Millisecond { // a busy machine may look when it is over
		t.Errorf("a job begins as %q", s)
	}
	return ended(t, c, id)
}

func ended(t *testing.T, c *webtest.Client, id string) (details any, logs string) {
	t.Helper()
	for range 400 {
		details = c.JSON(200, "GET", "/api/jobs/"+id, "")
		if s := web.Str(details, "status"); s != "PENDING" && s != "RUNNING" {
			return details, web.Str(c.JSON(200, "GET", "/api/jobs/"+id+"/logs", ""), "logs")
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("it has no end: %v", details)
	return nil, ""
}

const lookAtTheGPU = `cat > /tmp/look.py <<'EOF'
import ctypes, json, os, sys
import ray

ray.init()

@ray.remote(num_gpus=1, max_retries=0)
def look():
    c = ctypes.CDLL("libcuda.so.1")
    n, ctx, p, v = ctypes.c_int(), ctypes.c_void_p(), ctypes.c_uint64(), ctypes.c_uint32()
    codes = [c.cuInit(0), c.cuDeviceGetCount(ctypes.byref(n)), c.cuCtxCreate_v2(ctypes.byref(ctx), 0, 0), c.cuMemAlloc_v2(ctypes.byref(p), ctypes.c_size_t(4096))]
    codes += [c.cuMemsetD32_v2(p, 77, ctypes.c_size_t(1024)), c.cuMemcpyDtoH_v2(ctypes.byref(v), p, ctypes.c_size_t(4)), c.cuMemFree_v2(p), c.cuCtxDestroy_v2(ctx)]
    return codes, n.value, v.value, ray.get_gpu_ids(), os.environ["CUDA_VISIBLE_DEVICES"], ray.get_runtime_context().get_task_name()

@ray.remote(num_gpus=2)
class Pair:
    def __init__(self):
        self.n = 0
    def add(self, k=1):
        self.n += k
        return self.n

a = Pair.remote()
print("saw", json.dumps(ray.get(look.remote(), timeout=60)))
print("sum", ray.get([a.add.remote(), a.add.remote(4)]), ray.cluster_resources()["GPU"], ray.available_resources()["GPU"])
sys.stdout.flush()
sys.exit(23)
EOF
python3 /tmp/look.py`

// Somebody who wants to know whether the GPUs are real sends a job that asks CUDA and ends with a status of its own, and
// looks for that in what the cluster says of the job.
func TestAJobThatTriesTheGPU(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{8265: "ray"}}))
	c := webtest.New(t, "ray")
	job, logs := submitted(t, c, "try-1", lookAtTheGPU, `,"runtime_env":{"env_vars":{"A":"b"}}`)
	if web.Str(job, "status") != "FAILED" || web.At(job, "driver_exit_code") != 23.0 || web.Str(job, "error_type") != "JOB_ENTRYPOINT_COMMAND_ERROR" || web.At(job, "metadata") != nil {
		t.Errorf("%v", job)
	}
	msg := web.Str(job, "message")
	has(t, msg, "Job entrypoint command failed with exit code 23, last available logs (truncated to 20,000 chars):\n", "sum [1, 5]")
	has(t, logs, "Using address "+c.Deps.Machine.PrivateIP.String()+":6379 set in the environment variable RAY_ADDRESS\n", "Connected to Ray cluster.", `saw [[0, 0, 0, 0, 0, 0, 0, 0], 1, 77, [`, `"look"]`, fmt.Sprintf("sum [1, 5] %d.0 %d.0\n", len(c.Deps.Machine.GPUs), len(c.Deps.Machine.GPUs)-2))
	if web.Str(job, "job_id") != "02000000" || web.Str(web.At(job, "driver_info"), "id") != "02000000" || web.Str(web.At(job, "driver_info"), "pid") == "" {
		t.Errorf("who its driver was: %v", job)
	}
	list := func(kind string) string {
		b, _ := json.Marshal(c.JSON(200, "GET", "/api/v0/"+kind, ""))
		return string(b)
	}
	has(t, list("tasks"), `"name":"look"`, `"state":"FINISHED"`, `"job_id":"02000000"`)
	has(t, list("actors"), `"class_name":"Pair"`, `"class_name":"JobSupervisor"`, `"state":"DEAD"`)
	has(t, list("jobs"), `"submission_id":"try-1"`)
	has(t, list("tasks/summarize"), `"look":{"func_or_class_name":"look","state_counts":{"FINISHED":1},"type":"NORMAL_TASK"}`, `"summary_by":"func_name"`)
	has(t, list("actors/summarize"), `"Pair":{"class_name":"Pair","state_counts":{"DEAD":1}}`)
	has(t, list("objects/summarize"), `"summary":{}`)
	if v := c.JSON(200, "DELETE", "/api/jobs/try-1", ""); !web.Bool(v, "deleted") {
		t.Error(v)
	}
	if res, body := c.Do("GET", "/api/jobs/try-1", ""); res.StatusCode != http.StatusNotFound || body != "Job try-1 does not exist" {
		t.Error(res.StatusCode, body)
	}
}

func TestARayJobGetsWhatItAsksFor(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{8265: "ray"}}))
	c := webtest.New(t, "ray")
	n := len(c.Deps.Machine.GPUs)
	_, logs := submitted(t, c, "env", `echo "[$CUDA_VISIBLE_DEVICES] $A $RAY_ADDRESS"; python3 -c 'import os,json; print(json.loads(os.environ["RAY_JOB_CONFIG_JSON_ENV_VAR"])["metadata"])'`, `,"entrypoint_num_gpus":2,"runtime_env":{"env_vars":{"A":"b"}},"metadata":{"k":"v"}`)
	has(t, logs, "[0,1] b "+c.Deps.Machine.PrivateIP.String()+":6379\n{'job_submission_id': 'env', 'job_name': 'env', 'k': 'v'}\n")

	c.JSON(200, "POST", "/api/jobs/", fmt.Sprintf(`{"submission_id":"big","entrypoint":"true","entrypoint_num_gpus":%d}`, n+1))
	time.Sleep(900 * time.Millisecond)
	if v := c.JSON(200, "GET", "/api/jobs/big", ""); web.Str(v, "status") != "PENDING" || !strings.Contains(web.Str(v, "message"), "waiting for resources") {
		t.Errorf("more GPUs than there are: %v", v)
	}
	c.JSON(200, "POST", "/api/jobs/big/stop", "")
	if v := c.JSON(200, "GET", "/api/jobs/big", ""); web.Str(v, "status") != "STOPPED" || web.At(v, "driver_exit_code") != nil {
		t.Errorf("%v", v)
	}

	var b bytes.Buffer
	z := zip.NewWriter(&b)
	w, _ := z.Create("model.bin")
	_, _ = w.Write(make([]byte, 5<<20))
	w, _ = z.Create("sub/../main.py")
	_, _ = w.Write([]byte("import os; print('from', os.path.basename(os.getcwd()))"))
	_ = z.Close()
	if res, _ := c.Do("GET", "/api/packages/gcs/_ray_pkg_0a1b.zip", ""); res.StatusCode != http.StatusNotFound {
		t.Error(res.StatusCode)
	}
	c.Do("PUT", "/api/packages/gcs/_ray_pkg_0a1b.zip", b.String())
	if res, _ := c.Do("GET", "/api/packages/gcs/_ray_pkg_0a1b.zip", ""); res.StatusCode != http.StatusOK {
		t.Error(res.StatusCode)
	}
	_, logs = submitted(t, c, "dir", "python3 main.py; stat -c %s model.bin; ls ..; nosuch; ps -o args= -p $$; true", `,"runtime_env":{"working_dir":"gcs://_ray_pkg_0a1b.zip"}`)
	has(t, logs, "from _ray_pkg_0a1b\n5242880\n_ray_pkg_0a1b\n/bin/sh: 1: nosuch: not found\n/bin/sh -c python3 main.py; ")
}

// One source with many jobs that never end leaves room for others, and its own go on when some have.
func TestRayJobsLeaveRoomForOthers(t *testing.T) {
	c := webtest.New(t, "ray")
	for i := range 40 {
		c.JSON(200, "POST", "/api/jobs/", fmt.Sprintf(`{"submission_id":"s%d","entrypoint":"sleep 500"}`, i))
	}
	time.Sleep(300 * time.Millisecond)
	if n := len(raySlots); n > rayRuns {
		t.Errorf("one source has %d", n)
	}
	c.JSON(200, "POST", "/api/jobs/", `{"submission_id":"last","entrypoint":"echo got here"}`)
	for i := 12; i < 40; i++ {
		c.JSON(200, "POST", fmt.Sprintf("/api/jobs/s%d/stop", i), "")
	}
	_, logs := ended(t, c, "last")
	has(t, logs, "got here")
	big := strings.Repeat("a", 200<<10)
	for i := range 5 {
		c.JSON(200, "POST", "/api/jobs/", fmt.Sprintf(`{"submission_id":"b%d","entrypoint":"true %s"}`, i, big))
	}
	if l, _ := c.JSON(200, "GET", "/api/jobs/", "").([]any); len(l) != 2 {
		t.Errorf("%d are kept", len(l))
	}
	ended(t, c, "b3")
	ended(t, c, "b4")
	if n := len(raySlots); n != 0 {
		t.Errorf("%d go on", n)
	}
}
