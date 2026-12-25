package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// The command and the libraries know the same cluster as the dashboard does.
func TestTheRayCommand(t *testing.T) {
	t.Cleanup(world.Expose(world.Ports{TCP: map[uint16]string{8265: "ray"}}))
	b := newSeat(t)
	b.serve(map[int]string{8265: "ray"})
	m := b.d.Machine
	for _, c := range []struct {
		line string
		want []string
	}{
		{"ray --version", []string{"ray, version " + m.Story.Release("ray").Version + "\n"}},
		{"ray status", []string{"Active:\n 1 node_" + world.RayOf(m).Node, ".0 GPU\n", "(no resource demands)"}},
		{`ray job submit --submission-id k2 -- python3 -c "print(5); raise SystemExit(3)"; echo "=> $?"`, []string{"Job 'k2' submitted successfully", "setting up.\n5\n", "Job 'k2' failed", "with exit code 3", "\n=> 1\n"}},
		{"ray list jobs", []string{"SUBMISSION_ID", `k2               python3 -c "print(5); raise SystemExit(3)"  JobType.SUBMISSION  FAILED`}},
		{"ray list jobs -f status=RUNNING", []string{"No resource in the cluster\n"}},
		{"ray list actors --format yaml", []string{"class_name: JobSupervisor\n"}},
		{"ray job delete k2; ray job status k2", []string{"Job 'k2' deleted successfully", "RuntimeError: Request failed with status code 404: Job k2 does not exist."}},
		{"ray job wrong; echo $?", []string{"Error: No such command 'wrong'.\n2\n"}},
		{"ray stop; ray status", []string{"Ray processes.", "Could not find any running Ray instance."}},
		{"ray start --head; ray status", []string{"Ray runtime started.", "Total Usage:"}},
	} {
		out := b.run(c.line + " 2>&1")
		for _, w := range c.want {
			if !strings.Contains(out, w) {
				t.Errorf("%s: no %q in\n%s", c.line, w, out)
			}
		}
	}
}
