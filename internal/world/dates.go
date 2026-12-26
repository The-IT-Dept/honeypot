package world

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// atWork is so many seconds into the first working day after a moment, where the machine is.
func (b *builder) atWork(after time.Time, second int) time.Time {
	zone, err := time.LoadLocation(b.m.Story.Site.Zone)
	if err != nil {
		zone = time.UTC
	}
	d := after.In(zone).AddDate(0, 0, 1)
	for d.Weekday() == time.Saturday || d.Weekday() == time.Sunday {
		d = d.AddDate(0, 0, 1)
	}
	return time.Date(d.Year(), d.Month(), d.Day(), 9, 0, second, 0, zone).UTC()
}

// setUp are the files of /etc that no package brings as they are: the installer or somebody after it wrote them.
var setUp = regexp.MustCompile(`^/etc/((passwd|group|shadow|gshadow)-?|subuid|subgid|machine-id|fstab|hosts|hostname|timezone|exports|npmrc|pip\.conf|gitconfig|issue\.net|default/(locale|keyboard)|cron\.d/[a-df-z].*|apt/.*|ssh/(ssh_host_.*|sshd_config\.d/.*)|sudoers\.d/90-.*|(netplan|mdadm|munge|slurm|docker|containerd|nvidia-container-runtime|modules-load\.d|systemd/system|iptables|rsyncd.*)(/.*)?)$`)

// dates spreads out what was given the moment of the installation for want of a better one. An installer takes its time,
// packages bring files with dates of their own, and people make theirs when they are at work.
func (b *builder) dates() {
	m, at := b.m, b.m.Installed
	n := func(label string, n int) int { return m.Own().Int("date/"+label, n) }
	days := max(1, int(min(telemetry.JobOf(m).Start.Sub(at), 60*24*time.Hour)/(24*time.Hour))-1)
	work := func(name string) time.Time {
		if d := b.atWork(at.AddDate(0, 0, n(name+"/day", days)), n(name+"/second", 8*3600+1800)); d.After(at) {
			return d
		}
		return at.Add(time.Duration(3600+n(name+"/early", 7200)) * time.Second)
	}
	date := func(p string) time.Time {
		soon := at.Add(time.Duration(n(p, 1500)) * time.Second)
		dir, name := path.Split(p)
		home := strings.HasPrefix(dir, "/root/") || strings.HasPrefix(dir, "/home/") && strings.Count(p, "/") > 2
		switch {
		case home && slices.Contains([]string{".bashrc", ".profile", ".bash_logout"}, name): // as the account was made
			return at.Add(time.Duration(1500+n(dir, 600)) * time.Second)
		case home:
			return work(strings.TrimSuffix(p, ".pub")) // a key has two halves
		case strings.HasPrefix(p, "/etc/") && !strings.HasPrefix(p, "/etc/kubernetes/") && !setUp.MatchString(p) && n(p+"/packed", 5) < 3: // kubeadm writes its own
			return at.Add(-time.Duration(30*24*3600+n(p+"/built", 900*24*3600)) * time.Second)
		}
		return soon
	}
	part := func(p string) time.Duration { return time.Duration(n(p+"/part", 1e9)) }
	var dirs []string
	nodes := map[string]*vfs.Node{}
	b.t.Each(func(p string, x *vfs.Node) {
		nodes[p] = x
		if !x.MTime.Equal(at) || x.Wrote != nil || p == "/" {
			return
		}
		if x.Mode.IsDir() {
			dirs = append(dirs, p)
			return
		}
		x.MTime = date(p)
	})
	// A directory changes when something is put in it.
	newest := map[string]time.Time{}
	b.t.Each(func(p string, x *vfs.Node) {
		if x.MTime.Before(at) && x.BTime.IsZero() && vfs.Mount(p) == "/" { // unpacked with the date that its package has for it
			x.BTime = at.Add(time.Duration(n(p, 1500))*time.Second + part(p))
			x.CTime = x.BTime
		} else if vfs.Mount(p) == "/" && x.Wrote == nil && x.MTime.Nanosecond() == 0 && !strings.Contains(p, "/pretrain/") { // only a package has whole seconds, and git has it in writing
			x.MTime = x.MTime.Add(part(p))
		}
		if d := path.Dir(p); !x.Mode.IsDir() && x.MTime.After(newest[d]) && x.MTime.Before(m.First) {
			newest[d] = x.MTime
		}
	})
	for _, p := range dirs {
		if path.Dir(p) == "/" || path.Dir(p) == "/etc" {
			nodes[p].BTime = at.Add(time.Duration(n(p, 1500))*time.Second + part(p))
		}
		if nodes[p].MTime = newest[p]; !nodes[p].MTime.After(at) {
			nodes[p].MTime = at.Add(time.Duration(n(p, 1500))*time.Second + part(p))
		}
	}
}
