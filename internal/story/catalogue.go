package story

import (
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Kind is a sort of catalogue. An organisation names the entries of one alike.
type Kind string

// The kinds. The comment is one shape of several.
const (
	Index      Kind = "index"      // prod-clients-v2
	Collection Kind = "collection" // kestrel_passages
	Bucket     Kind = "bucket"     // velmora-weights
	Topic      Kind = "topic"      // hall2/chillers
	Repository Kind = "repository" // retrieval/llm-api
	Module     Kind = "module"     // weights
	Database   Kind = "database"   // invoices
	Table      Kind = "table"      // tenants
	Namespace  Kind = "namespace"  // serving
	Key        Kind = "key"        // prod/settings
	Queue      Kind = "queue"      // sweeps
	Experiment Kind = "experiment" // plover-finetune-3
	Job        Kind = "job"        // rollout-prod
)

// style is what a kind allows.
type style struct {
	seps   string // between words
	joins  string // between the word and what is put before it; the same as seps if empty
	shapes string // letters of shape, below
}

// Shapes: b bare, p project before, o organisation before, e environment before, E environment after, v version after,
// t team before, n number after, d both project and version, h hall before.
var styles = map[Kind]style{
	Index:      {"-_", "-.", "bpoeEvvd"},
	Collection: {"_-", "", "bppoEvvd"},
	Bucket:     {"-", "", "oooeEpd"},
	Topic:      {"_-", "/", "ohhtoh"},
	Repository: {"-", "/", "tpoot"},
	Module:     {"-_", "", "bpoEn"},
	Database:   {"_", "", "bpoE"},
	Table:      {"_", "", "bbpE"},
	Namespace:  {"-", "", "bpeEto"},
	Key:        {"-_", "/", "poet"},
	Queue:      {"-_", ".:", "bpeo"},
	Experiment: {"-_", "", "pdnpt"},
	Job:        {"-_", "", "bpeEt"},
}

// Meanings are what Name knows words for.
func Meanings() []string { return slices.Sorted(maps.Keys(synonyms)) }

// Word is what this organisation calls something: "clients" for customers. A meaning nobody listed is its own word.
func (s *Story) Word(meaning string) string {
	l := synonyms[meaning]
	if l == nil {
		return meaning
	}
	return s.pick("word/"+meaning, l)
}

// Name is the catalogue entry that holds what meaning says, one of Meanings: Name(Index, "customers") may be
// "prod-clients". All the entries of one kind have the same shape, as they do where somebody set a rule, and the word
// for one thing is the same in every kind.
func (s *Story) Name(k Kind, meaning string) string {
	st, l := styles[k], "name/"+string(k)
	sep := string(st.seps[s.n(l+"/sep", len(st.seps))])
	join := sep
	if st.joins != "" {
		join = string(st.joins[s.n(l+"/join", len(st.joins))])
	}
	w := strings.ReplaceAll(s.Word(meaning), "-", sep)
	version := func(w string) string {
		if s.n(l+"/dated", 3) == 0 {
			return fmt.Sprintf("%s%s202%d%s%02d", w, sep, 5+s.n(l+"/y/"+meaning, 2), sep, 1+s.n(l+"/m/"+meaning, 11))
		}
		return fmt.Sprintf("%s%sv%d", w, sep, 1+s.n(l+"/v/"+meaning, 6))
	}
	switch st.shapes[s.n(l+"/shape", len(st.shapes))] {
	case 'p':
		return s.Project + join + w
	case 'o':
		return s.Short + join + w
	case 'e':
		return s.Env + join + w
	case 'E':
		return w + sep + s.Env
	case 't':
		return s.Team + join + w
	case 'v':
		return version(w)
	case 'n':
		return w + fmt.Sprint(1+s.n(l+"/n/"+meaning, 9))
	case 'd':
		return version(s.Project + join + w)
	case 'h':
		return s.Hall() + join + w
	}
	return w
}

// Names are n names of a kind, for a catalogue whose entries nobody asked for by what they hold.
func (s *Story) Names(k Kind, n int) []string {
	var out []string
	l := s.shuffled("names/"+string(k), Meanings())
	for _, m := range l[:min(n, len(l))] {
		out = append(out, s.Name(k, m))
	}
	return out
}

// Hall is what the room with the machine is called.
func (s *Story) Hall() string {
	n := 1 + s.n("hall/n", 9)
	return [...]string{fmt.Sprintf("hall%d", n), fmt.Sprintf("dh%d", n), fmt.Sprintf("room-%c", 'a'+n), fmt.Sprintf("%s-dc%d", s.Site.Code, n), fmt.Sprintf("pod%d", n), fmt.Sprintf("suite-%d", 100*n), fmt.Sprintf("cage%02d", n), fmt.Sprintf("module-%d", n)}[s.n("hall", 8)]
}

// titles are the shapes of page titles. %o is the organisation, %p the project, %t the team, %h the host, %d the domain
// and %w one of the words for what the page is.
var titles = map[string]struct{ shapes, words []string }{
	"portal": {[]string{"%o %w", "%w | %o", "%o - %w", "%w · %h", "Sign in | %o %w", "%w login", "%h", "%o", "Log in to %w - %o", "%P %w", "%d — %w", "%o: %w", "Welcome to %P"},
		[]string{"Compute", "GPU Portal", "Cluster Console", "Job Portal", "ML Platform", "Compute Console", "Research Cluster", "Workbench", "Control Panel", "Launchpad", "Batch", "Training Hub", "AI Platform", "Capacity", "Resource Manager", "Self Service", "Scheduler", "Mission Control", "Lab Cluster", "HPC Access"}},
	"chat": {[]string{"%P", "%P %w", "%o %w", "%w", "Ask %P", "%t %w", "%w (%h)", "%P - %w for %o", "%o | %P"},
		[]string{"Chat", "Assistant", "Playground", "Copilot", "Demo", "Q&A", "Sandbox", "Preview", "Helper", "Bot", "Arena", "Test bench"}},
	"blog": {[]string{"%o %w", "%w", "The %P %w", "%o", "%t %w at %o", "%P: %w", "%w from %o"},
		[]string{"Notes", "Blog", "Engineering", "Journal", "Updates", "Lab notes", "Field notes", "Changelog", "Dispatches", "Research log", "News", "Diary", "Logbook"}},
	"wiki": {[]string{"%o %w", "%w", "%P %w", "%w - %o", "%t %w"},
		[]string{"Wiki", "Handbook", "Docs", "Knowledge Base", "Manual", "Runbook", "Guide", "Intranet", "Notebook"}},
	"api": {[]string{"%P %w", "%o %w", "%w", "%t %w", "%P %w (%h)"},
		[]string{"API", "Gateway", "Inference API", "Service", "Backend", "Platform API", "Model Gateway", "Public API"}},
	"status": {[]string{"%o %w", "%w", "%h %w", "%P %w"},
		[]string{"Status", "Health", "Overview", "Monitoring", "Diagnostics", "Uptime"}},
}

// Title is the title of a page the organisation made itself: portal, chat, blog, wiki, api or status.
func (s *Story) Title(page string) string {
	t, ok := titles[page]
	if !ok {
		return s.Organisation
	}
	return strings.NewReplacer("%o", s.Organisation, "%P", title(s.Project), "%t", title(s.Team), "%h", s.Hostname, "%d", s.Domain, "%w", s.pick("title/word/"+page, t.words)).Replace(s.pick("title/"+page, t.shapes))
}

// Called is the title of a page of something that they run themselves: "CRM" as "Velmora CRM" or "CRM | Velmora".
func (s *Story) Called(what string) string {
	return strings.NewReplacer("%o", s.Organisation, "%P", title(s.Project), "%w", what).Replace(s.pick("title/called", []string{"%o %w", "%w | %o", "%o - %w", "%P %w", "%w · %o", "%o: %w"}))
}
