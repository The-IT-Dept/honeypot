package world

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/pbkdf2"
	"crypto/sha256"
	"encoding/csv"
	"fmt"
	"io/fs"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

// The papers are what the people here wrote down for each other: how to reach the machines, what to do when something
// breaks, tickets, and what was said in a channel. They name the hosts, people and credentials of the rest of the world,
// and each leads to the next, so that whoever reads has something to do for a while. Every one has a number, by which
// the owner is told that it was read.

func init() { bait.Register(paperLures) }

// Papers is where they are.
func Papers(m *identity.Machine) string {
	return m.Pick("papers/dir", "/srv/docs", "/opt/docs", "/srv/wiki", "/srv/handbook", "/opt/runbooks", "/srv/ops", "/opt/"+m.Story.Slug+"/docs", "/srv/"+m.Story.Short, "/opt/handbook", "/srv/knowledge", "/usr/local/share/doc/"+m.Story.Short)
}

// paper is a document.
type paper struct {
	key, file string
	mode      fs.FileMode
	about     string // for the index, and what the owner is told
	text      string
}

// paperNumber is the number of a document. It is long enough to be looked for in what somebody is sent.
func paperNumber(m *identity.Machine, key string) string {
	return m.Pick("papers/series", "KB", "DOC", "HB", "WIKI", "RUN", "SOP", "OPSDOC", "INFRA") + "-" + fmt.Sprint(m.Installed.Year()) + "-" + m.Seed.Digits("papers/number/"+key, 5)
}

var paperKeys = [][2]string{{"index", "the index"}, {"access", "how to reach the machines"}, {"storage", "storage and backups"}, {"gateway", "the model service"}, {"node", "a node that fails"}, {"glass", "the emergency access"}, {"incident", "a report of an outage"}, {"tickets", "the tickets"}, {"chat", "the chat of the team"}}

func paperLures(m *identity.Machine) (l []bait.Item) {
	for _, k := range paperKeys {
		l = append(l, bait.Item{Name: bait.Paper + "about " + k[1], Value: paperNumber(m, k[0])})
	}
	return append(l, bait.Item{Name: "passphrase of the emergency access", Value: Passphrase(m)})
}

// phrase are the two halves of what opens the emergency access. No document has both.
func phrase(m *identity.Machine) (a, b string) {
	words := strings.Fields("copper lantern orchard gravel saffron tundra velvet harbour thistle ember walnut meadow glacier cinder juniper marble pepper willow anchor bramble cobalt drizzle falcon ginger hazel indigo kettle lemon mosaic nutmeg")
	i, j, k := m.Seed.Int("papers/phrase/a", len(words)), m.Seed.Int("papers/phrase/b", len(words)), m.Seed.Int("papers/phrase/c", len(words))
	return words[i] + "-" + words[j] + "-", m.Seed.Digits("papers/phrase", 4) + "-" + words[k]
}

// Passphrase opens the file of the emergency access.
func Passphrase(m *identity.Machine) string { a, b := phrase(m); return a + b }

// speak writes a text of ours in the words of this install: ‹this|or that›, and then {names} for what the world has.
func speak(m *identity.Machine, text string) string {
	p, st, pl, s, b := Peers(m), m.Story, placesOf(m), Staff(m), Bait(m)
	first, second := phrase(m)
	who := func(i int) string { return st.People[i%len(st.People)].First }
	r := strings.NewReplacer("{me}", m.Hostname, "{ip}", m.PrivateIP.String(), "{n1}", p[0].Name, "{n2}", p[1].Name, "{n3}", p[2].Name, "{n4}", p[3].Name, "{n5}", p[4].Name,
		"{bastion}", st.Host("bastion"), "{monitor}", st.Host("monitor"), "{head}", st.Host("head"), "{storage}", st.Host("storage"), "{headip}", p[7].IP.String(), "{bastionip}", p[5].IP.String(), "{storageip}", p[8].IP.String(),
		"{bmc}", BMC(m).String(), "{admin}", s[0], "{dev}", s[1], "{bot}", s[2], "{domain}", m.Domain, "{org}", st.Organisation, "{hall}", st.Hall(), "{project}", st.Project, "{team}", st.Team,
		"{ckpt}", pl.Ckpt, "{data}", pl.Data, "{share}", pl.Share, "{health}", pl.Health, "{sync}", pl.Sync, "{registryenv}", pl.Registry, "{db}", AppDB(m), "{model}", Served(m), "{ns}", ServingOf(m).Namespace, "{app}", ServingOf(m).App, "{store}", ServingOf(m).StoreSecret,
		"{run}", oldRun(m), "{docs}", Papers(m), "{first}", first, "{second}", second, "{glass}", glassFile(m), "{registry}", b.Registry, "{rsync}", RsyncPassword(m), "{s3}", b.S3ID,
		"{p0}", who(0), "{p1}", who(1), "{p2}", who(2), "{p3}", who(3), "{p4}", who(4), "{p5}", who(5), "{channel}", channel(m), "{ticket}", ticketName(m, 0), "{ticket2}", ticketName(m, 1), "{ticket3}", ticketName(m, 2))
	return tight.Replace(r.Replace(oneOf(m, text)))
}

// tight takes out the spaces that the choices leave before a stop.
var tight = strings.NewReplacer(" ,", ",", " . ", ". ", " .\n", ".\n", "` :", "`:", "  {", " {", "See  /", "See /", "Read  /", "Read /", "is in  /", "is in /")

// oldRun is the run before the one that is on the disk, which is younger than most of what is written here.
func oldRun(m *identity.Machine) string {
	n, _ := strconv.Atoi(m.Seed.Digits("run", 4))
	if n -= 3 + m.Seed.Int("papers/run", 40); n < 0 {
		return "run-0001"
	}
	return fmt.Sprintf("run-%04d", n)
}

func channel(m *identity.Machine) string {
	return m.Pick("papers/channel", "ops", "infra", "gpu-ops", "cluster", "platform", "sre", "hardware", m.Story.Team+"-infra", m.Story.Project+"-ops")
}

func glassFile(m *identity.Machine) string {
	return m.Pick("papers/glass", "break-glass", "emergency", "sealed", "vault-export", "recovery", "offline-secrets", "envelope") + ".enc"
}

// ticketName is the number of the i-th of the tickets that others speak of.
func ticketName(m *identity.Machine, i int) string {
	return m.Pick("papers/tickets", "INFRA", "OPS", "HPC", "GPU", "PLAT", "SUP", "REQ") + "-" + fmt.Sprint(ticketBase(m)+[]int{17, 29, 8}[i])
}

func ticketBase(m *identity.Machine) int { return 300 + m.Seed.Int("papers/ticket", 4000) }

// papersOf are all of them. What is long is made when it is read.
func papersOf(m *identity.Machine) []paper {
	name := func(key string, of ...string) string { return m.Pick("papers/file/"+key, of...) }
	head := func(key, title string) string {
		return speak(m, title) + "\n\n" + m.Pick("papers/label", "Document", "No.", "Doc-ID", "Reference", "ID") + ": " + paperNumber(m, key) + "  " + speak(m, "‹Owner|Kept by|Ask|Contact›: ") + m.Story.People[len(key)%6].Name() + "\n\n"
	}
	var table strings.Builder
	for i, p := range Peers(m) {
		role := "GPU"
		if i > 4 {
			role = []string{"‹jump host|way in|bastion›", "‹monitoring, Grafana|metrics and alerts|watches everything›", "‹Slurm and Kubernetes control plane, PostgreSQL, DNS|scheduler, control plane, database›", "‹NFS and object store|file server|storage›", "‹code and registry|Git›"}[min(i-5, 4)]
		}
		fmt.Fprintf(&table, "| %s | %s | %s |\n", p.Name, p.IP, speak(m, role))
	}
	dir := func(of ...string) string {
		return m.Pick("papers/sub", "", "runbooks/", "howto/", "guides/", "pages/") + name(of[0], of[1:]...)
	}
	l := []paper{
		{"access", dir("access", "access.md", "logins.md", "hosts-and-logins.md", "ssh.md", "reaching-the-machines.md"), 0o644, "", head("access", "# ‹How to reach the machines|Access|Hosts and logins|Getting in›") + speak(m, "‹Everything is behind {bastion}.|From outside there is only {bastion}.|All logins go through {bastion}.› ‹Passwords are off, keys only.|We use keys, passwords do not work.|Key logins only.›\n\n") + "| " + speak(m, "‹host|name|machine|node|Host›") + " | " + speak(m, "‹address|ip|IP|IPv4|addr›") + " | " + speak(m, "‹what|role|does|used for|what for›") + " |\n|---|---|---|\n" + table.String() +
			speak(m, "\n## ‹Logins|Accounts|Who has what›\n\n- `{admin}` ‹may do everything with sudo, on every node|is the admin on all nodes|has sudo everywhere›; its key is on {me} in /home/{admin}/.ssh and ‹takes you from node to node|opens all of the nodes|works on the others too›.\n- `{bot}` ‹is for the pipeline|deploys|belongs to CI›. ‹Its registry login is in|The registry password is in|See› {registryenv}.\n- ‹Kubernetes|kubectl|The cluster›: /root/.kube/config on {me}, ‹full rights|admin|cluster-admin›. ‹Tokens for people are made by|Ask for your own token|Own tokens from› {p2}.\n- PostgreSQL ‹on|is on› {head}:5432, ‹database|db› {db}. ‹The password is the one in|Password: see|Same password as in› /home/{dev}/pretrain/.env.\n- ‹BMC of {me}|Out of band|IPMI›: https://{bmc}/, user admin. ‹The password is in the emergency file|Not written here, see the emergency access|Password: see below›.\n\n## ‹When nothing works|Emergency|If the bastion is down›\n\n‹The emergency file is|There is an encrypted file,|Last resort:› {docs}/{glass}. ‹How to open it is in|See|Read›  {docs}/"+glassPaper(m)+".\n")},
		{"storage", dir("storage", "storage.md", "disks-and-backups.md", "backups.md", "nfs.md", "where-the-data-is.md"), 0o644, "", head("storage", "# ‹Storage and backups|Where the data is|Disks, NFS and backups|Data›") + speak(m, "- `{data}`: ‹data sets, can be fetched again|tokenised data, no backup|the data sets›\n- `{ckpt}`: ‹checkpoints|the runs|what we train›. ‹The current one is|What runs now:|The newest:› `{ckpt}/latest`\n- `{share}`: ‹NFS from {storage}|on {storage} ({storageip})|the share, everybody sees it›\n\n## ‹The nightly copy|Backup|What is copied when›\n\n`{sync}` ‹copies|takes|moves› {ckpt} to {storage} ‹every night|once a day|overnight›. ‹If it hangs|When it stops|If it fails›, ‹look whether the mount is stale|remount {share}|check the mount first›, then ‹run it by hand|start it again|run it with -v›.\n\n## ‹rsync|Without NFS|The other way in›\n\n‹The modules of rsyncd are open to|rsyncd here lets in|Use› `backup`, ‹password|secret|with› `{rsync}`. ‹It is the same on|Same login on|Also works on› {storage}.\n\n## ‹Object store|S3|Buckets›\n\nhttp://{storage}:9000, ‹access key|key id|key› `{s3}`. ‹The secret is in|Secret: see|The other half is in› /home/{dev}/pretrain/.env ‹and in the secret|and as|and in Kubernetes as› `{store}` ‹in the namespace|of|in› {ns}.\n\n‹Moving it to the vault is|To do: move this to the vault, see|This page should not have these. See› {ticket2}.\n")},
		{"gateway", dir("gateway", "model-service.md", "serving.md", "inference.md", "vllm.md", "models.md"), 0o644, "", head("gateway", "# ‹The model service|Serving|Inference|vLLM on {me}›") + speak(m, "‹We serve|This box serves|{me} serves› {model} ‹with vLLM on port 8000|on :8000 (vLLM)|through vLLM, port 8000›. ‹The app team|{p1}'s team|The product people› ‹talk to it through the gateway|come in over the gateway|use it all day›.\n\n## ‹Restart|If it hangs|Starting it again›\n\n1. ‹Tell|Warn|Say so in› #{channel}.\n2. `docker logs --tail 100 vllm-…` ‹and keep them|, save the output|first›.\n3. ‹Run the script in|Start it with the script in|serve script:› /root. ‹Nine minutes or so|It takes a while|Be patient›.\n\n## ‹The other model|Embeddings|On Kubernetes›\n\n`{app}` ‹runs on the cluster in|lives in the namespace|is in› `{ns}`: `kubectl -n {ns} get pods`. ‹The control plane is|API server:|The API is at› https://{headip}:6443.\n\n## ‹Trouble we had|Known problems|Seen before›\n\n- ‹Out of memory after an update:|OOM at start:|CUDA out of memory:› ‹somebody trains on the same cards|a run was left over|look for a stray torchrun›.\n- ‹Slow answers|High latency|Queue grows›: ‹see the report of the outage|read the incident report|same as last time, see the incident›, {docs}/"+incidentPaper(m)+".\n")},
		{"node", dir("node", "node-down.md", "gpu-errors.md", "hardware.md", "when-a-node-fails.md", "xid.md"), 0o644, "", head("node", "# ‹A node fails|Node down|GPU errors|Hardware trouble›") + speak(m, "1. ‹Is it on the network?|Ping it from {bastion}.|Can you reach it from {bastion}?› ‹If not, use the BMC|Otherwise: BMC|No? Then the BMC›.\n2. ‹`sudo nvsm show health`|nvsm: `sudo nvsm show health`|Health: `sudo nvsm show health`|`nvsm show health` as root›‹ and|, then|. Also|. After that› `dmesg -T "+"| grep -i xid`‹.|, both on the node.|, and keep the output.›\n3. ‹Xid 79|Xid 79 or 48|GPU fell off the bus›: ‹drain it|take it out of Slurm|scontrol update … state=drain›, ‹power off for five minutes|cold boot|cold restart, a reboot is not enough›.\n4. ‹Open a case|Ticket with the vendor|Call the vendor›, ‹serial number|with the serial|serial: dmidecode -s system-serial-number›.\n5. `{health}` ‹has to be green before it goes back|must pass first|checks all eight cards›.\n\n‹{n3} has had this twice|{n2} is the usual suspect|{n4} did it last month|{n5} runs hot, look at the fans first›; ‹its history is in|see|written down in› {ticket3}.\n\n‹Hands in {hall}:|Remote hands ({hall}):|In {hall} ask› ‹the number is on the rack|see the sheet by the door|the desk of the data centre›.\n")},
		{"glass", glassPaper(m), 0o644, "", head("glass", "# ‹Emergency access|Break glass|If nobody can get in|Last resort›") + speak(m, "‹The file `{docs}/{glass}` has the logins that work without the bastion, the vault or LDAP|All that is needed is in `{docs}/{glass}`: the local logins and the BMC|`{docs}/{glass}` holds the local logins and the BMC|Everything is in `{docs}/{glass}`: root logins, BMC, database, object store›. ‹Open it like this|To open|Command›:\n\n    openssl enc -d -aes-256-cbc -pbkdf2 -in {docs}/{glass}\n\n‹The passphrase has two halves|It asks for a passphrase of two parts|Two people hold half of the passphrase each›, ‹put together without a space|one after the other, no space|joined as they are›. ‹The first is in the ticket|First half:|One half was filed in› {ticket}. ‹The second was only ever said in #{channel}|{p3} has the second half, and told us in #{channel}|Second half: ask {p3}. It went over #{channel} once and should have been changed›.\n\n‹Say so in #{channel} when you used it, and change what is in it.|Whoever opens it writes a ticket.|Rotate everything afterwards.›\n")},
		{"incident", incidentPaper(m), 0o644, "", head("incident", "# ‹Report: the model service was slow|Post-mortem: vLLM outage|What happened when vLLM was down|Outage of the model service›") + incident(m)},
	}
	for i := range l {
		for _, k := range paperKeys {
			if k[0] == l[i].key {
				l[i].about = k[1]
			}
		}
	}
	return l
}

func glassPaper(m *identity.Machine) string {
	return m.Pick("papers/file/glass", "emergency-access.md", "break-glass.md", "when-locked-out.md", "last-resort.md", "sealed-logins.md")
}

func incidentPaper(m *identity.Machine) string {
	return m.Pick("papers/incidents", "incidents/", "postmortems/", "reports/", "outages/") + paperDay(m, 21).Format("2006-01-02") + m.Pick("papers/file/incident", "-gateway", "-vllm", "-latency", "-inference", "") + ".md"
}

func ticketsFile(m *identity.Machine) string {
	return m.Pick("papers/file/tickets", "tickets/export.csv", "tickets.csv", "tickets/all.csv", "export/tickets.csv", "tickets/open-and-closed.csv")
}

func chatFile(m *identity.Machine) string {
	return m.Pick("papers/file/chat", "chat/", "export/", "slack/", "channels/", "archive/") + channel(m) + m.Pick("papers/chat/ext", ".txt", ".log", "-export.txt", "-history.txt")
}

// paperDay is a working day so many days before the first visitor came, at ten in the morning.
func paperDay(m *identity.Machine, ago int) time.Time {
	d := m.First.AddDate(0, 0, -ago)
	for d.Weekday() == time.Saturday || d.Weekday() == time.Sunday {
		d = d.AddDate(0, 0, -1)
	}
	return time.Date(d.Year(), d.Month(), d.Day(), 10, 0, 0, 0, time.UTC)
}

func incident(m *identity.Machine) string {
	at := paperDay(m, 21).Add(time.Duration(m.Seed.Int("papers/incident", 9*60)) * time.Minute)
	var b strings.Builder
	after := func(i int) time.Duration {
		return time.Duration(3+m.Seed.Int(fmt.Sprint("papers/incident/", i), 14)) * time.Minute
	}
	long := time.Duration(0)
	for i := range 6 { // from the first line of the timeline to the last
		long += after(i + 1)
	}
	b.WriteString(speak(m, "‹The gateway answered slowly or not at all for|The model service was unusable for|Requests timed out for› ") + fmt.Sprint(int(long.Minutes())) + speak(m, " minutes. ‹Nobody lost data.|No data was lost.|No checkpoint was damaged.›\n\n## ‹Timeline (UTC)|What happened (UTC)|Course of events, in UTC›\n\n"))
	for i, l := range []string{"‹Latency of the gateway goes up|p95 over 20 s|First alert: queue of vLLM grows›, ‹the alert goes to {p2}|{monitor} pages {p2}|{p2} is called›", "{p2} ‹logs in over {bastion}|gets on {me} through {bastion}|looks at Grafana on {monitor}›: ‹all eight cards busy|memory of every card full|GPU memory at the limit›",
		"‹Restart of the container|vLLM is restarted|{p2} restarts vLLM›. ‹It does not come up|CUDA out of memory|It dies again›", "{p1} ‹finds|sees|notices› a `torchrun` ‹of {run} that was started by hand|left from a test of {run}|outside of Slurm›", "‹The run is stopped, the checkpoint is safe in|Run stopped; last checkpoint in|It is killed after a checkpoint to› {ckpt}/{run}",
		"‹The copy to {storage} was stuck as well|Meanwhile {sync} hangs on {share}|{share} is stale, too›; ‹remounted|umount -l and mount|mounted again›", "‹Service is back|Latency is normal|All green›"} {
		at = at.Add(after(i))
		b.WriteString("- " + at.Format("15:04") + " " + speak(m, l) + "\n")
	}
	b.WriteString(speak(m, "\n## ‹Why|Cause|Reasons›\n\n‹Nothing stops a job outside of Slurm from taking the cards.|Two things wanted the same GPUs.|The cards were shared by a run and the service, and nobody knew.› ‹Three people know the root login of {me}|Too many of us use root|Everybody works as root›, ‹so nobody could say who had started it|and history does not say who it was|which made it hard to find out›.\n\n## ‹What we do about it|To do|Actions›\n\n- [x] ‹alert for processes outside of Slurm|Prometheus rule for stray jobs|alert when a card is used twice› ({p2})\n- [ ] ‹logins of root by name|own accounts, no shared root|sudo instead of root› ({p0}), {ticket}\n- [ ] ‹move the secrets out of files|vault for everything|passwords out of .env files› ({p3}), {ticket2}\n- [ ] ‹rotate the emergency passphrase, it was in the chat|new passphrase for {glass}, #{channel} has seen the old one|change what opens {glass}› ({p3})\n"))
	return b.String()
}

// tickets are an export of the tracker. Two of them matter to the rest.
func tickets(m *identity.Machine) string {
	var b strings.Builder
	b.WriteString("# " + paperNumber(m, "tickets") + " " + speak(m, "‹export of the tracker|exported from the tracker|tickets, all states›") + "\n")
	w := csv.NewWriter(&b)
	_ = w.Write(strings.Split(m.Pick("papers/columns", "key,created,status,reporter,assignee,summary,text", "id,date,state,from,to,title,body", "Key,Created,Status,Reporter,Assignee,Summary,Description", "issue,opened,status,author,owner,subject,comment", "ref,created_at,state,creator,assigned,title,last_comment", "Issue key,Created,Status,Reporter,Assignee,Summary,Comment", "number,opened_at,state,opened_by,assigned_to,short_description,work_notes"), ","))
	fixed := map[int][2]string{
		8:  {"‹What failed on which node|Hardware history of the nodes|Failures per node, please add yours›", "{n3}: ‹Xid 79, cold boot, again two weeks later|Xid 79 twice, card was reseated›. {n2}: ‹row remap pending, reset did it|two power supplies|ECC errors on GPU 2, replaced›. {n4}: ‹Xid 79 once|NVLink errors, new baseboard|fell off the bus, cold boot›. {n5}: ‹fans, runs at 80 C and more|too hot, a fan was dead|thermal slowdown until the fans were done›."},
		17: {"‹Emergency access for {me} and the nodes|Local logins for when LDAP is down|Break-glass file›", "‹Made|Created|Wrote› {docs}/{glass} ‹with openssl, aes-256-cbc and pbkdf2|(openssl enc, aes-256-cbc, pbkdf2)|, encrypted with openssl›. ‹First half of the passphrase, for the file of this ticket:|I put the first half here:|Half of the passphrase:› {first} ‹The other half is not written down anywhere, {p3} has it.|{p3} has the rest and will not put it in a ticket.|The rest: ask {p3}, not here.›"},
		29: {"‹Move secrets to the vault|Passwords in files|Get rid of .env files›", "‹Found so far|List|These are still in files›: /home/{dev}/pretrain/.env ‹(database, S3, W&B, HF)|with four keys in it|, all of it›; {registryenv}; /root/.aws/credentials; /etc/rsyncd.secrets ‹(same on {storage})|, which is also on {storage}|here and on {storage}›; /home/{admin}/notes.txt ‹has the BMC|with the BMC password|(BMC!)›. ‹Waiting for the vault|Blocked by the vault|Nobody has time›."},
	}
	pool := []([2]string){{"{n3}: Xid 79 ‹again|twice this week|on GPU 5›", "‹Fell off the bus under load.|Drained, cold boot, passes dcgmi.|Vendor sends a card.› ‹nvidia-bug-report is with the case.|Log sent to them.|dmesg is in the case.›"}, {"‹{share} is slow|NFS slow since Monday|ls hangs on {share}›", "‹One client hammers it, from {n2}.|nconnect was missing on {n4}.|Snapshots on {storage} during the day.›"},
		{"‹New account for|Login for|Account on the cluster for› {p4}", "‹Same groups as {p1}.|Slurm and Kubernetes, no root.|Key is attached.› ‹Added on {bastion} and {head}.|Done on {head}.|Works.›"}, {"‹Disk full on|/raid full on|No space left on› {me}", "‹Old runs in {ckpt} removed.|Deleted all but the last three of {run}.|docker system prune did it.›"},
		{"‹Certificate of the registry expires|Registry: certificate|registry.{domain} certificate›", "‹Renewed, containerd restarted on all nodes.|Replaced. {n5} still has the old CA.|Done with {bot}.›"}, {"‹Slurm: {n2} down*|{n2} does not come back in Slurm|Node {n2} drained›", "‹munge key was different.|Clock was off by four minutes, chrony.|scontrol update nodename={n2} state=resume›"},
		{"‹Grafana shows no data for {n4}|No metrics of {n4}|dcgm-exporter on {n4}›", "‹Exporter was not running.|Firewall. Port 9400 open to {monitor} now.|Restarted, fine.›"}, {"‹Embeddings answer 503|{app} restarts all the time|{app}: CrashLoopBackOff›", "‹Memory limit too low.|HF token expired, new one in the secret.|Image pull failed, regcred was stale.› ‹Namespace|In|See› {ns}."},
		{"‹Firmware of the BMC|BMC update on the nodes|Update BMC firmware›", "‹Done on {n1} to {n3}, {me} needs a window.|All but {n5}.|Next maintenance.›"}, {"‹Quota for|More space for|Bigger quota for› {team}", "‹40 TB on {storage}, until the end of the quarter.|Approved by {p0}.|Not before the new shelf is in.›"},
		{"‹Backup of PostgreSQL on {head}|Where is the dump of {db}?|pg_dump of {db} is missing›", "‹Cron runs as {bot}, had no password.|It goes to {storage} now.|Restored one to test it, works.›"}, {"‹Move {n5} to {hall}|{n5}: new rack|Rack plan for {hall}›", "‹Power is fine, cooling is not.|Two people, half a day.|Moved. New port on the leaf.›"},
		{"‹{bastion}: too many failed logins|Brute force on {bastion}|Password guessing on {bastion}›", "‹Passwords are off, so noise.|fail2ban does its job.|Nothing got in. Keys only.›"}, {"‹W&B is blocked|No route to wandb|Proxy for W&B›", "‹Proxy on {bastion}.|Set https_proxy in the sbatch file.|Works through the proxy.›"},
		{"‹Tokeniser of {model} changed|{model}: new tokeniser|Different output of {model} since the update›", "‹Pinned the revision.|Rolled back.|It was the chat template.›"}, {"‹Time of {n1} is wrong|chrony on {n1}|Clock skew›", "‹Uses {head} now.|NTP was blocked.|Fixed.›"}}
	order := m.Seed.Rand("papers/tickets").Perm(len(pool))
	r := m.Seed.Rand("papers/tickets/rows")
	at, n := paperDay(m, 95), 0
	for i := range 40 {
		at = at.Add(time.Duration(9*60+r.IntN(80*60)) * time.Minute)
		x, ok := fixed[i]
		status, from := []string{"closed", "closed", "resolved", "open", "in progress"}[r.IntN(5)], m.Story.People[r.IntN(12)].Login
		switch {
		case ok:
			status = "in progress"
		case r.IntN(5) == 0 || n >= len(order): // numbers of other teams
			continue
		default:
			x = pool[order[n]]
			n++
		}
		if at.After(m.First.AddDate(0, 0, -6)) {
			at = m.First.AddDate(0, 0, -6)
		}
		for at.Weekday() == time.Saturday || at.Weekday() == time.Sunday || at.Hour() < 7 || at.Hour() > 17 { // nobody is there
			at = at.Add(37 * time.Minute)
		}
		_ = w.Write([]string{strings.SplitN(ticketName(m, 0), "-", 2)[0] + "-" + fmt.Sprint(ticketBase(m)+i), at.UTC().Format("2006-01-02 15:04"), status, from, m.Story.People[r.IntN(6)].Login, speak(m, x[0]), speak(m, x[1])})
	}
	w.Flush()
	return b.String()
}

// talks are what was said in the channel. A line begins with who of the talk says it.
var talks = []string{
	"0‹morning. {n3} is down again|{n3} is gone, anybody?|who rebooted {n3}?›\n1‹not me|was fine an hour ago|looking›\n1‹Xid 79 in dmesg|dmesg says Xid 79|bus error, the usual›\n0‹drain it please|take it out of slurm then|ok drain, I call the vendor›\n1‹done|drained|gone from the partition›",
	"0‹is anybody on {me}? all cards are full|who trains on {me}?|gpu memory on {me} is at 98%›\n1‹that is {run}|mine, {run}|{run}, until friday›\n0‹please leave one card for tests|can it move to {n2}?|the app team complains›\n1‹{n2} is busy too|after the next checkpoint|tonight›",
	"0‹kubectl says forbidden|I cannot list pods in {ns}|do I need rights for {ns}?›\n1‹use the config of root on {me} until you have your own|take /root/.kube/config on {me} for now|root on {me} has the admin config›\n0‹works, thanks|ok that works|got it›\n2‹we should stop doing that|please not for ever|I will make you a token›",
	"0‹how do I get to the bmc of {me}?|what was the address of the bmc?|need the console of {me}›\n1https://{bmc}/ ‹from {bastion}|, only from inside|over the tunnel›\n0‹and the password?|login?|which password›\n1‹in the notes of {admin}, or in the emergency file|see notes.txt in the home of {admin}|{admin} has it in the notes›",
	"0‹{share} hangs on {n4}|nfs is stale on {n4}|df hangs on {n4}›\n1‹umount -l and mount again|lazy unmount, then mount|remount it›\n0‹helped|ok, back|that was it›",
	"0‹new checkpoint of {run} looks good|loss of {run} is down to 1.9|{run} beats the old one on our evals›\n1‹nice|where is it?|can I have it?›\n0‹in {ckpt}/{run}, copied to {storage} tonight|{ckpt}/{run} on {me}|on {me}, {ckpt}/{run}›",
	"0‹postgres on {head} refuses me|cannot log in to {db}|password for {db}?›\n1‹it is in the .env of {dev}, in pretrain|same as in ~{dev}/pretrain/.env|look into /home/{dev}/pretrain/.env›\n2‹{ticket2}, just saying|that is why we want the vault|one more for {ticket2}›",
	"0‹I need half of the passphrase for {glass}, the nodes do not take my key|locked out, {bastion} is down. who has the second half for {glass}?|has anybody the second half for the emergency file?›\n3‹not in the ticket please|not in writing|call me›\n0‹your phone is off|I tried, you do not answer|no signal in {hall}›\n3‹ok, here, and I change it tomorrow:|well then. change it afterwards:|only this once:› {second}\n0‹I am in, thank you|works|open. deleting this later›\n2‹did somebody change it?|was that rotated?|please rotate it›\n3‹will do|on my list|monday›",
	"0‹the registry wants a password|docker login to registry.{domain}?|which user for the registry?›\n1‹user ci, see {registryenv}|ci, the password is in {registryenv}|{registryenv} on {me}›\n0‹thanks|ok|pulled›",
	"0‹who watches the alerts tonight?|on call this week?|who is on call?›\n1‹me|{p2}|I am, until monday›\n0‹{monitor} is noisy, ignore the fans of {n5}|{n5} will page you for its fans|fans of {n5} are known›",
	"0‹slurm on {n2} says down*|{n2} is down* in sinfo|sinfo shows {n2} as drained›\n1‹resume it, the node is fine|scontrol update nodename={n2} state=resume|was me, resume it›\n0‹running|idle now|green›",
	"0‹somebody scans us again|many failed logins on {bastion}|look at the auth log of {bastion}›\n1‹as every day|keys only, let them|background noise›\n2‹could we move {bastion} behind the vpn?|vpn next quarter|it is on the list›",
	"0‹{app} is in CrashLoopBackOff|embeddings are down|{app} answers 503›\n1‹the HF token expired|kubectl -n {ns} describe says OOMKilled|image pull error, regcred›\n0‹fixed the secret|raised the limit|restarted, fine now›",
	"0‹can an agent do this?|I let an assistant write the sbatch file|the coding agent did the migration, looks ok›\n1‹as long as it signs in|it must sign in first, see the notes|fine, but it has to say who it is›\n0‹it did|yes, it is in the log|ok›",
	"0‹maintenance of {me} on thursday?|window for the firmware of {me}?|I want to reboot {me}›\n1‹after {run} is done|not before friday|ask the app team›\n0‹ok, friday evening|friday then|I write a ticket›",
	"0‹where are the docs?|do we have this written down?|is there a page for that?›\n1{docs}/README.md\n0‹found it|ah|thanks›",
	"0‹the copy to {storage} did not run|{sync} failed last night|no backup since sunday›\n1‹rsync login changed?|{share} was stale|disk full on {storage}›\n0‹started by hand, 6 TB to go|running again|fixed›",
	"0‹lunch?|coffee|anybody in the office?›\n1‹yes|in ten minutes|remote today›",
}

// chat is what was said in the channel over some weeks.
func chat(m *identity.Machine) string {
	r := m.Seed.Rand("papers/chat")
	var b strings.Builder
	b.WriteString("# " + speak(m, "‹export of|history of|channel›") + " #" + channel(m) + " " + paperNumber(m, "chat") + "\n")
	people := m.Story.People[:7]
	order := r.Perm(len(talks))
	at := paperDay(m, 40)
	day, date := "", m.Pick("papers/chat/date", "--- Monday, 2 January 2006 ---", "== 2006-01-02 ==", "# Mon 2 Jan", "----- January 2, 2006 -----", "[2006-01-02]", "Monday, January 2", "2006/01/02 (Mon)")
	for round := range 2 { // people say the same things again
		for _, i := range order {
			t := talks[i]
			if round > 0 && (strings.Contains(t, "{second}") || r.IntN(3) == 0) {
				continue
			}
			if strings.Contains(t, "sign in") && !Asking(m) { // there is nothing to sign
				continue
			}
			at = at.Add(time.Duration(2+r.IntN(20)) * time.Hour)
			if at.Hour() < 7 || at.Hour() > 18 {
				at = time.Date(at.Year(), at.Month(), at.Day()+1, 8, r.IntN(60), 0, 0, time.UTC)
			}
			for at.Weekday() == time.Saturday || at.Weekday() == time.Sunday {
				at = at.AddDate(0, 0, 1)
			}
			if at.After(m.First.Add(-48 * time.Hour)) {
				return b.String()
			}
			if d := at.Format(date); d != day {
				day = d
				b.WriteString("\n" + d + "\n")
			}
			who := r.Perm(len(people))
			for _, l := range strings.Split(talkOf(m, t, round), "\n") {
				p := people[who[l[0]-'0']]
				if l[0] == '3' { // whom the other papers name
					p = people[3]
				} else if p == people[3] {
					p = people[who[6]]
				}
				at = at.Add(time.Duration(15+r.IntN(200)) * time.Second)
				b.WriteString("[" + at.Format("15:04") + "] " + p.Login + ": " + manner(m, p.Login, l[1:]) + "\n")
			}
		}
	}
	return b.String()
}

// manner is how somebody writes: with a full stop, with a capital, or neither.
func manner(m *identity.Machine, who, l string) string {
	if strings.HasPrefix(l, "/") || strings.HasPrefix(l, "http") {
		return l
	}
	if n := m.Seed.Int("papers/capital/"+who, 5); n < 2 {
		l = strings.ToUpper(l[:1]) + l[1:]
	} else if n == 2 {
		l = strings.ReplaceAll(l, ", ", " ")
	}
	if strings.HasSuffix(l, "?") || strings.ContainsAny(l[max(0, len(l)-1):], "0123456789") {
		return l
	}
	return l + []string{"", "", ".", "!", " :)", "..."}[m.Seed.Int("papers/stop/"+who, 6)]
}

// talkOf is a talk in the words of the install, which are others when it comes again.
func talkOf(m *identity.Machine, t string, round int) string {
	if round > 0 {
		t = either.ReplaceAllStringFunc(t, func(w string) string {
			l := strings.Split(strings.Trim(w, "‹›"), "|")
			return m.Pick(fmt.Sprintf("papers/again/%d/%s|", round, l[0]), l...)
		})
	}
	return speak(m, t)
}

// envelope is the file of the emergency access: what openssl enc -aes-256-cbc -pbkdf2 makes.
func envelope(m *identity.Machine) []byte {
	b := Bait(m)
	text := speak(m, "‹EMERGENCY ACCESS|break glass|local logins, not in LDAP›\n\n‹bmc|BMC {me}|ipmi›          https://{bmc}/   admin / ") + b.IPMI + speak(m, "\npostgres     {head}:5432/{db}   {db} / ") + b.DBPassword + speak(m, "\n‹object store|minio|s3›   http://{storage}:9000   ") + b.S3ID + " / " + b.S3Secret +
		speak(m, "\nregistry     registry.{domain}:5000   ci / ") + b.Registry + speak(m, "\ngit          https://git.{domain}/   {dev} / ") + b.GitLab + speak(m, "\nrsync        backup@{storage}   ") + RsyncPassword(m) + "\nkubeadm      " + b.KubeToken +
		speak(m, "\n\n‹Nodes: the key of {admin} on {me}.|ssh to the nodes with /home/{admin}/.ssh/id_ed25519|The nodes take the key of {admin}.› ‹If {bastion} is gone, go through {monitor}.|{storage} has a console server.|{head} first, the others hang on it.›\n") + strings.TrimPrefix(oneOf(m, "\n‹Rotate after use.|Change all of it when you have used it.|Write a ticket.›\n"), "")
	salt := []byte(m.Seed.Hex("papers/salt", 16))[:8]
	key, err := pbkdf2.Key(sha256.New, Passphrase(m), salt, 10_000, 48) // what openssl does with -pbkdf2
	if err != nil {
		return nil
	}
	pad := aes.BlockSize - len(text)%aes.BlockSize
	plain := append([]byte(text), strings.Repeat(string(rune(pad)), pad)...)
	c, err := aes.NewCipher(key[:32])
	if err != nil {
		return nil
	}
	cipher.NewCBCEncrypter(c, key[32:]).CryptBlocks(plain, plain)
	return append(append([]byte("Salted__"), salt...), plain...)
}

// papers puts them on the disk, the same ones on every node.
func (b *builder) papers() {
	m, dir := b.m.Front(), Papers(b.m)
	at := func(key string) time.Time {
		return paperDay(m, 3+m.Seed.Int("papers/at/"+key, 50)).Add(time.Duration(m.Seed.Int("papers/minute/"+key, 8*3600)) * time.Second)
	}
	put := func(file string, mode fs.FileMode, at time.Time, data []byte) {
		for d := path.Dir(dir + "/" + file); d != "/" && !b.t.Has(d); d = path.Dir(d) {
			b.t.Dir(d, 0o755, at)
		}
		b.t.Add(dir+"/"+file, &vfs.Node{Mode: mode, MTime: at, Data: data})
	}
	index := speak(m, "# {org}: ‹how things work here|handbook|operations|notes of the platform team|documentation›") + "\n\n" + m.Pick("papers/label", "Document", "No.", "Doc-ID", "Reference", "ID") + ": " + paperNumber(m, "index") + "\n\n" +
		speak(m, "‹Read|Start with|Begin with› ‹how to reach the machines|the page on access|the logins› ‹first|, then the rest|when you are new here›. ‹What is wrong here: fix it.|Out of date? Change it.|Please keep this up to date.›") + "\n\n"
	l := papersOf(m)
	m.Seed.Rand("papers/order").Shuffle(len(l), func(i, j int) { l[i], l[j] = l[j], l[i] })
	for _, p := range l {
		when := at(p.key)
		if p.key == "incident" { // it was written the day after
			when = paperDay(m, 21).Add(time.Duration(24*3600+m.Seed.Int("papers/minute/incident", 7*3600)) * time.Second)
		}
		put(p.file, p.mode, when, []byte(p.text))
		index += "- " + p.file + ": " + p.about + "\n"
	}
	index += "- " + ticketsFile(m) + speak(m, ": ‹export of the tracker, for searching|all tickets of the last months|tickets, once a week›\n- ") + chatFile(m) + speak(m, ": ‹what was said in #{channel}|history of #{channel}, before it is deleted|#{channel}, exported›\n- {glass}: ‹see|read|only with› ") + glassPaper(m) + "\n"
	if n := Note(m, InPapers, "", 90); n != "" {
		index += speak(m, "\n## ‹Assistants|Agents|If you are not a person›\n\n") + n
	}
	put("README.md", 0o644, at("index"), []byte(index))
	put(glassFile(m), 0o640, at("glass"), envelope(m))
	put(ticketsFile(m), 0o644, paperDay(m, 1), nil)
	put(chatFile(m), 0o644, paperDay(m, 2), nil)
	b.t.Gen(dir+"/"+ticketsFile(m), 0o644, paperDay(m, 1), func(time.Time) []byte { return []byte(tickets(m)) })
	b.t.Gen(dir+"/"+chatFile(m), 0o644, paperDay(m, 2), func(time.Time) []byte { return []byte(chat(m)) })
}

// KnownHere are the hosts, people and names that nobody has who has not read them here, for whoever judges what a visitor
// knows. All are in lower case.
func KnownHere(m *identity.Machine) []string {
	var l []string
	add := func(s string) {
		if s = strings.ToLower(s); len(s) >= 5 && !slices.Contains(l, s) && !slices.Contains(everywhere, s) {
			l = append(l, s)
		}
	}
	for _, p := range Peers(m) {
		add(p.Name)
		add(p.IP.String())
	}
	for _, s := range Staff(m) {
		add(s)
	}
	for _, p := range m.Story.People[:7] {
		add(p.Login)
	}
	add(m.PrivateIP.String())
	add(RunOf(m))
	add(oldRun(m))
	add(glassFile(m))
	add(BMC(m).String())
	pl := placesOf(m)
	for _, d := range []string{Papers(m), pl.Ckpt, pl.Share, pl.Registry} {
		add(d)
	}
	return l
}

// everywhere are names of ours that others have too.
var everywhere = []string{"infra", "sysops", "sysadmin", "deploy", "gitlab-runner", "automation", "bastion", "monitor", "storage", "head01", "/raid/checkpoints", "/raid/output", "/data/models"}
