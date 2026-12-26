package world

import (
	"fmt"
	"slices"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

// Queued is a job of the cluster's scheduler, as squeue, sacct, scontrol and the portal all tell it.
type Queued struct {
	ID         int
	Name, User string
	Nodes      []string // none while it waits
	Want       int      // how many it wants
	State      string   // RUNNING, PENDING, COMPLETED, FAILED, or NODE_FAIL
	Start, End time.Time
}

// Elapsed is the time a job has run, as Slurm prints it.
func (q Queued) Elapsed(now time.Time) string {
	if q.Start.IsZero() {
		return "0:00"
	}
	if !q.End.IsZero() {
		now = q.End
	}
	d := now.Sub(q.Start)
	days, h, m, s := int(d.Hours())/24, int(d.Hours())%24, int(d.Minutes())%60, int(d.Seconds())%60
	switch {
	case days > 0:
		return fmt.Sprintf("%d-%02d:%02d:%02d", days, h, m, s)
	case h > 0:
		return fmt.Sprintf("%d:%02d:%02d", h, m, s)
	}
	return fmt.Sprintf("%d:%02d", m, s)
}

// jobID grows with the time a job was submitted. Each of the lanes below has one of three numbers.
func jobID(m *identity.Machine, at time.Time, lane int) int {
	return 12000 + m.Seed.Int("slurm/id", 60000) + 3*int(at.Sub(m.First).Hours()) + lane
}

// Jobs is the queue at now, newest first: the model served from this node, a long training run on two neighbours, short
// runs on a third, one that waits for the rest, and what ended in the last day. It depends only on the time.
func Jobs(m *identity.Machine, now time.Time) []Queued {
	m = m.Front()
	p, who, j := Peers(m), Staff(m), telemetry.JobOf(m)
	names := m.Story.Names(story.Experiment, 6)
	since := j.Start
	if m.Again() { // it was put back in the queue, and keeps its number
		since = m.Boot.Add(70 * time.Second)
	}
	l := []Queued{{jobID(m, j.Start, 0), m.Story.Name(story.Job, "models"), who[0], []string{m.Hostname}, 1, "RUNNING", since, time.Time{}}}
	for lane, x := range []struct {
		nodes  []string
		user   string
		period time.Duration
	}{{[]string{p[0].Name, p[1].Name}, who[1], 131 * time.Hour}, {[]string{p[2].Name}, who[2], 9 * time.Hour}} {
		key := fmt.Sprint("slurm/lane/", lane)
		first := m.First.Add(-time.Duration(m.Seed.Int(key, int(x.period/time.Second))) * time.Second)
		for n := int(now.Sub(first) / x.period); n >= 0; n-- {
			run := fmt.Sprint(key, "/", n)
			at := first.Add(time.Duration(n)*x.period + time.Duration(m.Seed.Int(run+"/at", 1500))*time.Second)
			end := at.Add(time.Duration(float64(x.period) * (0.6 + float64(m.Seed.Int(run+"/len", 350))/1000)))
			q := Queued{jobID(m, at, 1+lane), names[(n*2+lane)%5], x.user, x.nodes, len(x.nodes), "RUNNING", at, time.Time{}}
			if at.Before(m.First) {
				break
			}
			if at.After(now) {
				continue
			}
			if !end.After(now) {
				q.End, q.State = end, pick(m.Seed.Int(run+"/bad", 7) == 0, "FAILED", "COMPLETED")
				if now.Sub(end) > 24*time.Hour {
					break
				}
			}
			l = append(l, q)
		}
	}
	l = append(l, Queued{ID: jobID(m, now, 2) + 1 - 3*m.Seed.Int("slurm/wait", 2), Name: names[5], User: who[1], Want: 4, State: "PENDING"})
	slices.SortStableFunc(l, func(a, b Queued) int { return b.ID - a.ID })
	return l
}
