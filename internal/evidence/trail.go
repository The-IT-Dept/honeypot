package evidence

import (
	"cmp"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/source"
)

// Stage is what somebody did over one service on one machine from one address without a long pause. A visit goes from one to the next:
// jobs for Ray, then the API of the cluster, then a shell, then the databases.
type Stage struct {
	Start   time.Time  `json:"start"`
	End     time.Time  `json:"end"`
	From    netip.Addr `json:"from"`
	Service string     `json:"service"`
	Session string     `json:"session"` // one of its sessions, the first that did something
	N       int        `json:"n"`       // events
	What    []string   `json:"what,omitempty"`
	// Machine is where, if not on the first machine: then Through is the machine that they came from, unless that was the
	// first, and As who they logged in as there and with what.
	Machine string `json:"machine,omitempty"`
	Through string `json:"through,omitempty"`
	As      string `json:"as,omitempty"`
}

// Over is the service for people.
func (s Stage) Over() string { return cmp.Or(titles[s.Service], s.Service, "the network") }

const (
	maxStages = 24              // of a visit
	maxWhats  = 10              // of a stage
	maxTrails = 8               // visits of a party whose stages are kept
	stageGap  = 3 * time.Minute // in which it is still the same stage, whatever else goes on
)

// stores are services whose commands are no steps by themselves, since every scanner sends a few.
var stores = []string{"redis", "memcached", "mongodb", "zookeeper", "ldap"}

// stage notes an event in the stage that it belongs to. what is what it was for, as the steps have it.
// The place is at, reached through another machine, and as is who they have just logged in as.
func (s *sitting) stage(e *event.Event, what []string, at, through, as string) {
	if len(what) == 0 && e.Kind == event.Command && slices.Contains(stores, e.Service) {
		what = []string{"looked at what it holds"}
	}
	i := -1
	for k := len(s.hit.stages) - 1; k >= 0 && i < 0; k-- {
		if x := &s.hit.stages[k]; x.Service == e.Service && x.Machine == event.Cut(at, 100) && e.Time.Sub(x.End) < stageGap {
			i = k
		}
	}
	if i < 0 {
		if len(s.hit.stages) >= maxStages {
			return
		}
		i = len(s.hit.stages)
		s.hit.stages = append(s.hit.stages, Stage{Start: e.Time.UTC(), End: e.Time.UTC(), From: e.SrcIP.Unmap(), Service: strings.Clone(event.Cut(e.Service, 64)), Session: strings.Clone(e.Session),
			Machine: strings.Clone(event.Cut(at, 100)), Through: strings.Clone(event.Cut(through, 100))})
		s.size += 300
	}
	x := &s.hit.stages[i]
	if x.N++; len(x.What) == 0 && len(what) > 0 { // the session in which something was done says more than the first
		x.Session = strings.Clone(e.Session)
	}
	if as != "" && !strings.Contains(x.As, as) && len(x.As) < 2*maxItem {
		x.As = strings.TrimPrefix(x.As+", then "+strings.Clone(as), ", then ")
		s.size += len(as)
	}
	x.Start, x.End = first(x.Start, e.Time.UTC()), last(x.End, e.Time.UTC())
	for _, w := range what {
		most := maxWhats
		if strings.HasPrefix(w, turnedOff) || strings.HasPrefix(w, restarted) { // which is not to be missed
			most += 4
		}
		if len(x.What) < most && !slices.Contains(x.What, w) {
			x.What = append(x.What, w)
			s.size += 16
		}
	}
}

// looks are requests that only look, but at something that tells what somebody is after. They are noted for those who
// have done something, and nobody else: every scanner sends a few of them.
var looks = []struct {
	service, path *regexp.Regexp
	what          string
}{
	{regexp.MustCompile(`^kube`), regexp.MustCompile(`/secrets\b`), "asked the cluster for its secrets"},
	{regexp.MustCompile(`^kube`), regexp.MustCompile(`/(?:pods|nodes|namespaces|deployments|services|configmaps)\b|^/pods`), "looked at what runs on the cluster"},
	{regexp.MustCompile(`^kube`), regexp.MustCompile(`selfsubject|/clusterrole|/serviceaccounts`), "looked at what it may do on the cluster"},
	{regexp.MustCompile(`^ray$`), regexp.MustCompile(`^/api/(?:v0/)?jobs`), "looked at the jobs of the cluster"},
	{regexp.MustCompile(`^docker|^portainer`), regexp.MustCompile(`/(?:containers|images|info|volumes)\b`), "looked at the containers"},
	{regexp.MustCompile(`^registry`), regexp.MustCompile(`_catalog|/tags/|/manifests/`), "looked at the images of the registry"},
	{regexp.MustCompile(`^jupyter`), regexp.MustCompile(`^/api/(?:contents|kernels|sessions|terminals)`), "looked at the notebooks"},
	{regexp.MustCompile(`^(?:vllm|ollama|litellm|openwebui|sglang|triton)`), regexp.MustCompile(`/(?:models|tags|ps|show|model/info|get_model_info)\b`), "looked at which models there are"},
	{regexp.MustCompile(`^(?:elasticsearch|opensearch|kibana|clickhouse|couchdb|qdrant|chroma)`), regexp.MustCompile(`_cat|_search|_all_dbs|_mapping|collections|query=`), "read the search indexes"},
	{regexp.MustCompile(`^(?:prometheus|grafana)`), regexp.MustCompile(`/api/`), "looked at the monitoring"},
	{regexp.MustCompile(`^(?:vault|consul|etcd|nomad)`), regexp.MustCompile(`/v[123]/`), "looked at the stores of keys and settings"},
	{regexp.MustCompile(`^minio`), regexp.MustCompile(`^/[^/]*`), "looked at the object store"},
}

// looked is what a request that only looks was after, if it is one of those.
func looked(e *event.Event) string {
	if e.Kind != event.HTTPRequest || e.Method != http.MethodGet && e.Method != http.MethodPost {
		return ""
	}
	p := e.Path[:min(len(e.Path), 500)]
	for _, l := range looks {
		if l.service.MatchString(e.Service) && l.path.MatchString(p) {
			return l.what
		}
	}
	return ""
}

// link notes that a source came with a credential that only another can have made, so that the two are one party. It is
// said of an address and not of a session, and before the login that showed it. A key that another planted, which may be
// anybody's that is public, says nothing of the kind.
func (j *Journal) link(e *event.Event) {
	to, err := netip.ParsePrefix(text(e, "to"))
	if err != nil {
		return
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if len(j.links) >= 20_000 {
		clear(j.links)
	}
	from := source.Of(e.SrcIP)
	j.links[from] = to.Masked()
	if s := j.open[from]; s != nil {
		j.held += s.tie(j.links[from])
	}
}

// tie makes a sitting one of the party of a network, and says how much more it holds.
func (s *sitting) tie(to netip.Prefix) int {
	if to == s.from || len(s.ties) >= 4 || slices.Contains(s.ties, to) {
		return 0
	}
	s.ties = append(s.ties, to)
	s.size += 40
	return 40
}

// tied is the party of a network that a sitting is tied to.
func (j *Journal) tied(s *sitting) (l []*party) {
	for _, n := range s.ties {
		if p := s.party.root(); p != nil && p.nets[n] { // it is there already
			continue
		}
		if o := j.open[n]; o != nil && o != s && o.party.root() != nil {
			l = append(l, o.party.root())
			continue
		}
		var best *party
		for p := range j.parties {
			if p.nets[n] && (best == nil || p.level > best.level || p.level == best.level && (p.last.After(best.last) || p.last.Equal(best.last) && p.id < best.id)) {
				best = p
			}
		}
		if best != nil {
			l = append(l, best)
		}
	}
	return l
}

// tidy lets the stages go of all but the visits that did most.
func (p *party) tidy() {
	var l []*hit
	for _, h := range p.hits {
		if len(h.stages) > 0 {
			l = append(l, h)
		}
	}
	if len(l) <= maxTrails {
		return
	}
	slices.SortStableFunc(l, func(a, b *hit) int {
		if a.level != b.level {
			return b.level - a.level
		}
		return b.end.Compare(a.end)
	})
	for _, h := range l[maxTrails:] {
		h.stages = nil
	}
}

// trail are the stages of a party since a time, in their order, whatever address they came from.
func (p *party) trail(since time.Time) (l []Stage) {
	for _, h := range p.hits {
		if h.end.Before(since) || h.level < Entered && h != p.best.hit && p.level >= Entered && len(p.nets) >= settled {
			continue // of a crowd only those that got in
		}
		for _, x := range h.stages {
			x.What = slices.Clone(x.What)
			l = append(l, x)
		}
	}
	slices.SortStableFunc(l, func(a, b Stage) int { return a.Start.Compare(b.Start) })
	return l
}

// Of is the party that a session belongs to, or nothing.
func (j *Journal) Of(session string) string {
	j.mu.Lock()
	defer j.mu.Unlock()
	if session == "" {
		return ""
	}
	for _, s := range j.sittings() {
		if slices.Contains(s.sessions, session) {
			j.fold(s)
			return s.party.root().id
		}
	}
	for p := range j.parties {
		for _, s := range []*sitting{p.best, p.second} {
			if s != nil && slices.Contains(s.sessions, session) {
				return p.id
			}
		}
		for _, h := range p.hits {
			if slices.ContainsFunc(h.stages, func(x Stage) bool { return x.Session == session }) {
				return p.id
			}
		}
	}
	return ""
}

// One is all that is known of a party.
func (j *Journal) One(id string) (Party, bool) {
	j.mu.Lock()
	defer j.mu.Unlock()
	for _, s := range j.sittings() {
		j.fold(s)
	}
	for p := range j.parties {
		if p.id == id && p.best != nil {
			return p.tell(time.Time{}), true
		}
	}
	return Party{}, false
}
