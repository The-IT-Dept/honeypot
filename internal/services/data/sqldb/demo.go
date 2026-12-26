package sqldb

import (
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/services/net/wire"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/telemetry"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Company returns a function that gives the databases of the made-up company as they are now. They hold what a company's
// databases hold, each server a different part: MySQL the customers and what they pay, PostgreSQL the users of the GPU
// service and its experiments, ClickHouse the log of requests. Rows have fixed times, so that the same ones are there
// the next day, with newer ones after them.
func Company(m *identity.Machine, d Dialect) func() []*DB {
	var mu sync.Mutex
	var made time.Time
	var dbs []*DB
	return func() []*DB {
		mu.Lock()
		defer mu.Unlock()
		if now := time.Now().UTC(); now.Sub(made) > time.Hour {
			dbs, made = (&maker{m, d, now}).all(), now
		}
		return dbs
	}
}

type maker struct {
	m   *identity.Machine
	d   Dialect
	now time.Time
}

// table reads a definition: columns apart by commas, each a name, then a type, then ! for NOT NULL, * for the key, + if
// it counts, and = with a default.
func (g *maker) table(name, def string) *Table {
	t := &Table{Name: name, was: name, Made: g.m.Installed.Add(26 * time.Hour).UTC()}
	s := &Session{D: g.d}
	for c := range strings.SplitSeq(def, ", ") {
		n, ty, _ := strings.Cut(c, " ")
		ty, def, _ := strings.Cut(ty, "=")
		d := Decl{Default: def}
		for ty != "" && strings.ContainsRune("!*+", rune(ty[len(ty)-1])) {
			switch ty[len(ty)-1] {
			case '!':
				d.NotNull = true
			case '*':
				d.Key, d.NotNull = true, true
			case '+':
				if d.Auto = true; g.d == Postgres {
					d.Default = "nextval('" + name + "_" + n + "_seq'::regclass)"
				}
			}
			ty = ty[:len(ty)-1]
		}
		d.Type = ty
		t.Cols, t.Decl = append(t.Cols, Column{n, s.typeOfDecl(ty).kind}), append(t.Decl, d)
	}
	return t
}

// row adds one. Times are written as the column's type has them.
func (g *maker) row(t *Table, vals ...any) {
	row := make([]Value, len(vals))
	for i, v := range vals {
		switch v := v.(type) {
		case int:
			row[i] = integer(v)
		case int64:
			row[i] = integer(v)
		case string:
			row[i] = Value{v, t.Cols[i].Type}
		case float64:
			row[i] = Value{strconv.FormatFloat(v, 'f', -1, 64), Float}
		case time.Time:
			f := "2006-01-02 15:04:05"
			switch {
			case strings.EqualFold(t.Decl[i].Type, "date"):
				f = time.DateOnly
			case g.d == Postgres:
				f = "2006-01-02 15:04:05.000000+00"
			}
			row[i] = Value{v.Format(f), Time}
		}
	}
	t.Rows = append(t.Rows, row)
	if t.Cols[0].Type != Text && len(t.Decl) > 0 && t.Decl[0].Auto {
		t.Next = int64(row[0].num()) + 1
	}
}

// Dice are what one thing is made with: the same for it on every day.
type Dice struct{ *rand.Rand }

func (g *maker) dice(label string, k int) Dice {
	return Dice{g.m.Seed.Rand("sqldb/" + label + "/" + strconv.Itoa(k))}
}

// Pick is one of l.
func (r Dice) Pick(l ...string) string { return l[r.IntN(len(l))] }

// Letters are n of from.
func (r Dice) Letters(n int, from string) string {
	b := make([]byte, n)
	for i := range b {
		b[i] = from[r.IntN(len(from))]
	}
	return string(b)
}

// What Letters may be made of.
const (
	HexDigits = "0123456789abcdef"
	Base62    = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
)

// bcrypt has the shape of a hash. No password makes it.
func (r Dice) bcrypt() string {
	return "$2b$12$" + r.Letters(21, "./"+Base62) + r.Pick("O", "u", "e", ".") + r.Letters(31, "./"+Base62)
}

func (g *maker) each(label string, since time.Time, every time.Duration, most int, f func(k int, at time.Time, r Dice)) {
	Each(g.m, label, since, every, most, g.now, f)
}

// Each calls f for the last of the things that happen about every so often, oldest first, with their number since it
// began, their time and the dice to make them with.
func Each(m *identity.Machine, label string, since time.Time, every time.Duration, most int, now time.Time, f func(k int, at time.Time, r Dice)) {
	g := &maker{m: m}
	n := int(now.Sub(since) / every)
	for k := max(1, n-most+1); k <= n; k++ {
		r := g.dice(label, k)
		// Within its slot, and seldom at night.
		at := since.Add(time.Duration(k-1)*every + time.Duration(r.Float64()*float64(every)*0.9))
		if every > 6*time.Hour {
			at = at.Truncate(24 * time.Hour).Add(time.Duration((7.5 + 10*r.Float64()) * float64(time.Hour)))
		}
		if at.Before(now) {
			f(k, at.Truncate(time.Microsecond), r)
		}
	}
}

var (
	first = strings.Fields("Aaron Aisha Alex Amelia Anders Beatriz Bianca Callum Chen Clara Daria Diego Ebony Elif Emeka Erik Fatima Felix Freya Goran Grace Hana Hugo Imran Ines Ivan Jia Jonas Kavya Kofi Lars Leila Lena Marcus Mateo Mei Nadia Niamh Noah Omar Oscar Priya Quinn Rafael Rosa Ruth Samir Sven Tala Thea Tomas Uma Viktor Wren Xavier Yara Yuki Zane Zofia")
	last  = strings.Fields("Abara Ahmed Almeida Bakker Berg Brennan Castillo Costa Dimitrov Doyle Eriksen Farrell Fujita Gallo Grant Haddad Hughes Ibarra Iversen Jensen Kaur Keller Kowalski Laurent Lindqvist Mbeki Moreau Murray Nakamura Novak Okafor Olsen Park Petrov Quist Rahman Reyes Rossi Sato Schmidt Silva Tanaka Tran Ueda Varga Vaughan Weiss Wu Xu Yilmaz Zhou Zielinski")
	sorts = strings.Fields("Labs Robotics Analytics Health Studios Systems Genomics Imaging Maritime Energy Logistics Media")
	lands = strings.Fields("AU SG JP US DE NL GB CA FR SE")
)

// Person is a name, and what follows from it before the @ of an address.
func (r Dice) Person() (name, login string) {
	f, l := r.Pick(first...), r.Pick(last...)
	return f + " " + l, strings.ToLower(f + "." + l)
}

func (g *maker) all() []*DB {
	switch g.d {
	case Postgres:
		app, out := world.AppDB(g.m), []*DB{}
		all := []*DB{{Name: app, Tables: g.service()}, {Name: "mlflow", Tables: g.mlflow()}}
		if g.m.Role == "head" {
			all = append(all, &DB{Name: "litellm", Tables: g.proxy()})
		}
		for _, d := range all {
			d.Owner = d.Name
			for _, t := range d.Tables {
				if t.Owner = wire.Raw(d.Name); d.Name == app && app != "gateway" && app != "scheduler" { // these work in it too
					t.Rights = wire.Map[wire.Raw]{wire.Raw(app): rights, "gateway": rights, "scheduler": rights}
				}
			}
			out = append(out, d)
		}
		return append(out, &DB{Name: "postgres"})
	case ClickHouse:
		return []*DB{{Name: "default"}, {Name: g.m.Story.Name(story.Database, "logs"), Tables: g.requests()}}
	}
	return []*DB{{Name: g.m.Story.Name(story.Database, "billing"), Tables: g.billing()}, {Name: world.AppDB(g.m), Tables: g.gateway()}}
}

func (g *maker) began() time.Time { return Began(g.m) }

// Began is when the company started to keep records.
func Began(m *identity.Machine) time.Time {
	return m.Installed.UTC().Truncate(24*time.Hour).AddDate(0, 0, -200-m.Seed.Int("sqldb/began", 300))
}

func (g *maker) name(meaning string) string { return g.m.Story.Name(story.Table, meaning) }

func (g *maker) billing() []*Table {
	customers := g.table(g.name("customers"), "id int*+, company varchar(120)!, contact varchar(120), phone varchar(24), country char(2)!, plan varchar(32)!='on-demand', stripe_customer varchar(32), created_at datetime!=CURRENT_TIMESTAMP")
	invoices := g.table("invoices", "id int*+, customer_id int!, number varchar(16)!, amount_usd decimal(12,2)!, gpu_hours decimal(10,1), status varchar(12)!='open', issued_at datetime!, due_at date")
	payments := g.table("payments", "id int*+, invoice_id int!, payment_method varchar(40), card_brand varchar(12), card_last4 char(4), amount_usd decimal(12,2)!, status varchar(12)!, paid_at datetime!")
	start := g.began()
	var hours []float64
	g.each("customer", start, 9*24*time.Hour, 400, func(k int, at time.Time, r Dice) {
		who, _ := r.Person()
		g.row(customers, k, r.Pick(last...)+" "+r.Pick(sorts...), who, "+"+r.Pick("61", "65", "1", "49", "44")+r.Letters(9, "23456789"), r.Pick(lands...), r.Pick("reserved-8x", "on-demand", "on-demand", "enterprise", "batch"), "cus_"+r.Letters(14, Base62), at)
		hours = append(hours, 40+r.ExpFloat64()*900)
	})
	seq := 20000 + g.m.Seed.Int("sqldb/invoice", 60000)
	g.each("invoice", start.AddDate(0, 0, 20), 31*time.Hour, 900, func(k int, at time.Time, r Dice) {
		c := 1 + r.IntN(max(1, min(len(hours), int(at.Sub(start)/(9*24*time.Hour)))))
		used := math.Round(hours[c-1]*(0.6+0.8*r.Float64())*10) / 10
		cents := int(used * float64(210+c*7%160))
		status := "paid"
		if g.now.Sub(at) < 12*24*time.Hour && r.IntN(2) == 0 {
			status = "open"
		}
		g.row(invoices, k, c, "INV-"+strconv.Itoa(seq+k), money(cents), strconv.FormatFloat(used, 'f', 1, 64), status, at, at.AddDate(0, 0, 14))
		if when := at.Add(time.Duration(r.Float64() * 200 * float64(time.Hour))); status == "paid" && when.Before(g.now) {
			card := g.dice("card", c)
			g.row(payments, len(payments.Rows)+1, k, "pm_1"+card.Letters(23, Base62), card.Pick("visa", "visa", "mastercard", "amex"), card.Letters(4, "0123456789"), money(cents), r.Pick("succeeded", "succeeded", "succeeded", "succeeded", "refunded"), when)
		}
	})
	return []*Table{customers, invoices, payments}
}

// people adds the users of the service, who are the company's own.
func (g *maker) people(t *Table) (n int) {
	seen := map[string]bool{}
	staff := g.m.Story.People
	g.each("user", g.began(), 53*time.Hour, 600, func(k int, at time.Time, r Dice) {
		name, login := r.Person()
		role := r.Pick("user", "user", "user", "user", "user", "user", "user", "viewer", "billing")
		if k <= len(staff) {
			name, login = staff[k-1].Name(), staff[k-1].Login
			role = "admin"
		}
		if seen[login] {
			login += strconv.Itoa(2 + r.IntN(80))
		}
		seen[login] = true
		seenAt := g.now.Add(-g.m.Story.Ago("sqldb/login/"+strconv.Itoa(k), time.Duration(4+r.IntN(200))*time.Hour, g.now)).Truncate(time.Second)
		g.row(t, k, login+"@"+g.m.Story.Domain, name, r.bcrypt(), role, at, seenAt)
		n = k
	})
	return n
}

func (g *maker) prefix() string { return g.m.Pick("sqldb/key", "sk", "gw", "key", "inf") + "-" }

func (g *maker) gateway() []*Table {
	users := g.table(g.name("users"), "id int*+, email varchar(190)!, name varchar(120), password_hash char(60), role varchar(16)!='user', created_at datetime!=CURRENT_TIMESTAMP, last_login datetime")
	keys := g.table("api_keys", "id int*+, user_id int!, key_prefix varchar(16)!, key_sha256 char(64)!, scopes varchar(120), created_at datetime!=CURRENT_TIMESTAMP, revoked tinyint(1)!='0'")
	usage := g.table(g.name("usage"), "id bigint*+, day date!, user_id int!, model varchar(80)!, requests int!, prompt_tokens bigint!, completion_tokens bigint!")
	n := g.people(users)
	g.each("key", g.began(), 71*time.Hour, 400, func(k int, at time.Time, r Dice) {
		g.row(keys, k, 1+r.IntN(max(1, n*k/max(1, int(g.now.Sub(g.began())/(71*time.Hour))))), g.prefix()+r.Letters(6, Base62), r.Letters(64, HexDigits), r.Pick("chat", "chat,embeddings", "chat,admin", "embeddings"), at, r.IntN(8)/7)
	})
	g.each("usage", g.began(), 2*time.Hour, 500, func(k int, at time.Time, r Dice) {
		req := 20 + int(r.ExpFloat64()*3000)
		g.row(usage, k, at, 1+r.IntN(max(1, n)), g.m.Story.Model(r.IntN(4)), req, req*(200+r.IntN(1800)), req*(60+r.IntN(500)))
	})
	return []*Table{users, keys, usage}
}

func (g *maker) service() []*Table {
	users := g.table(g.name("users"), "id integer*+, email character varying(255)!, name text, password_hash text, role character varying(16)!, created_at timestamp with time zone!=now(), last_seen timestamp with time zone")
	models := g.table(g.name("models"), "id integer*+, name text!, revision character varying(40), path text!, gpus integer!=1, max_model_len integer, enabled boolean!=true")
	jobs := g.table("jobs", "id bigint*+, user_id integer!, kind text!, model text, state character varying(16)!, gpus integer, submitted_at timestamp with time zone!, finished_at timestamp with time zone, exit_code integer")
	n := g.people(users)
	var names [6]string
	for i := range names {
		r := g.dice("model", i)
		name := g.m.Story.Model(i)
		names[i] = name
		g.row(models, i+1, name, r.Letters(40, HexDigits), telemetry.ModelsDir(g.m)+"/"+name, 1<<r.IntN(4), 8192<<r.IntN(4), r.Pick("t", "t", "t", "f"))
	}
	g.each("job", g.began(), 5*time.Hour, 500, func(k int, at time.Time, r Dice) {
		took := time.Duration(r.ExpFloat64() * float64(5*time.Hour))
		var done, code any
		state := "running"
		if end := at.Add(took); end.Before(g.now) {
			done, code, state = end.Truncate(time.Microsecond), 0, "completed"
			if r.IntN(9) == 0 {
				code, state = []int{1, 137, 143}[r.IntN(3)], "failed"
			}
		}
		g.row(jobs, k, 1+r.IntN(max(1, n)), r.Pick("finetune", "eval", "batch", "embed"), names[r.IntN(6)], state, 1<<r.IntN(4), at, done, code)
	})
	return []*Table{users, models, jobs}
}

// mlflow is the schema MLflow 2.2.0 makes, with a history.
func (g *maker) mlflow() []*Table {
	g = &maker{g.m.Front(), g.d, g.now} // wherever it is asked
	version := g.table("alembic_version", "version_num character varying(32)*")
	g.row(version, "97727af70f4d")
	exps := g.table("experiments", "experiment_id integer*+, name character varying(256)!, artifact_location character varying(256), lifecycle_stage character varying(32), creation_time bigint, last_update_time bigint")
	runs := g.table("runs", "run_uuid character varying(32)*, name character varying(250), source_type character varying(20), source_name character varying(500), entry_point_name character varying(50), user_id character varying(256), status character varying(9), start_time bigint, end_time bigint, source_version character varying(50), lifecycle_stage character varying(20), artifact_uri character varying(200), experiment_id integer, deleted_time bigint")
	params := g.table("params", "key character varying(250)*, value character varying(500)!, run_uuid character varying(32)*")
	metrics := g.table("metrics", "key character varying(250)*, value double precision*, timestamp bigint*, run_uuid character varying(32)*, step bigint*='0'::bigint, is_nan boolean*=false")
	latest := g.table("latest_metrics", "key character varying(250)*, value double precision!, timestamp bigint, step bigint!, is_nan boolean!, run_uuid character varying(32)*")
	tags := g.table("tags", "key character varying(250)*, value character varying(5000), run_uuid character varying(32)*")
	registered := g.table("registered_models", "name character varying(256)*, creation_time bigint, last_updated_time bigint, description character varying(5000)")
	versions := g.table("model_versions", "name character varying(256)*, version integer*, creation_time bigint, last_updated_time bigint, description character varying(5000), user_id character varying(256), current_stage character varying(20), source character varying(500), run_id character varying(32), status character varying(20), status_message character varying(500), run_link character varying(500)")
	st := g.m.Story
	bucket := "s3://" + Artifacts(g.m) + "/"
	start := g.began()
	n := 3 + g.m.Seed.Int("sqldb/experiments", 5)
	g.row(exps, 0, "Default", bucket+"0", "active", start.UnixMilli(), start.UnixMilli())
	t0 := make([]time.Time, n)
	for i := range n {
		t0[i] = start.Add(time.Duration(i+1) * 19 * 24 * time.Hour)
		name := st.Codename(i) + "-" + []string{"sft", "dpo", "pretrain", "distill", "eval", "lora"}[g.m.Seed.Int("sqldb/exp"+strconv.Itoa(i), 6)]
		g.row(exps, i+1, name, bucket+strconv.Itoa(i+1), "active", t0[i].UnixMilli(), t0[i].UnixMilli())
	}
	g.pretraining(n+1, bucket, exps, runs, params, metrics, latest, tags)
	g.tuning(n+1, bucket, runs, params, metrics, latest, tags, registered, versions)
	ver := 0
	g.each("run", t0[n-1], 17*time.Hour, 90, func(k int, at time.Time, r Dice) {
		id := r.Letters(32, HexDigits)
		e := 1 + r.IntN(n)
		who := st.People[r.IntN(len(st.People))].Login
		status, end := "RUNNING", any(nil)
		if fin := at.Add(time.Duration((0.4 + 9*r.Float64()) * float64(time.Hour))); fin.Before(g.now) {
			status, end = r.Pick("FINISHED", "FINISHED", "FINISHED", "FINISHED", "FAILED", "KILLED"), fin.UnixMilli()
		}
		name := r.Pick("abundant", "bold", "calm", "capable", "dapper", "enchanting", "fearless", "gifted", "hilarious", "invincible", "judicious", "luminous", "mercurial", "nebulous", "omniscient", "placid", "rebellious", "sassy", "traveling", "useful", "valuable", "wistful", "youthful", "zealous") + "-" +
			r.Pick("ant", "bass", "bug", "calf", "colt", "crane", "deer", "dove", "elk", "finch", "fowl", "goat", "gull", "hawk", "horse", "kit", "lamb", "loon", "mole", "mouse", "newt", "owl", "perch", "quail", "ram", "roo", "shad", "skunk", "snail", "stork", "toad", "vole", "wolf") + "-" + strconv.Itoa(r.IntN(1000))
		script := "/home/" + who + "/" + st.Project + "/train.py"
		g.row(runs, id, name, "LOCAL", script, "", who, status, at.UnixMilli(), end, r.Letters(40, HexDigits), "active", bucket+strconv.Itoa(e)+"/"+id+"/artifacts", e, nil)
		lr := []float64{1e-5, 2e-5, 3e-5, 5e-5, 1e-4, 3e-4}[r.IntN(6)]
		for _, p := range [][2]string{{"learning_rate", strconv.FormatFloat(lr, 'g', -1, 64)}, {"base_model", st.Model(r.IntN(6))}, {"dataset", st.Dataset(r.IntN(6))}, {"per_device_train_batch_size", strconv.Itoa(1 << r.IntN(5))}, {"world_size", strconv.Itoa(8 << r.IntN(2))}} {
			g.row(params, p[0], p[1], id)
		}
		for _, p := range [][2]string{{"mlflow.user", who}, {"mlflow.source.name", script}, {"mlflow.source.type", "LOCAL"}, {"mlflow.runName", name}} {
			g.row(tags, p[0], p[1], id)
		}
		loss, steps := 1.6+r.Float64(), 5+r.IntN(5)
		var v float64
		for i := range steps {
			v = math.Round((0.42+loss*math.Exp(-float64(i)/2.2)+0.05*r.Float64())*1e6) / 1e6
			g.row(metrics, "train/loss", v, at.UnixMilli()+int64(i+1)*571_000, id, (i+1)*100, "f")
		}
		g.row(latest, "train/loss", v, at.UnixMilli()+int64(steps)*571_000, steps*100, "f", id)
		if status == "FINISHED" && r.IntN(4) == 0 {
			ver++
			model := st.Project + "-" + r.Pick("chat", "instruct", "embed")
			i := slices.IndexFunc(registered.Rows, func(v []Value) bool { return v[0].S == model })
			if i < 0 {
				g.row(registered, model, end, end, "")
			}
			num := 1
			for _, v := range versions.Rows {
				if v[0].S == model {
					num++
				}
			}
			g.row(versions, model, num, end, end, "", who, r.Pick("None", "Staging", "Production", "Archived"), bucket+strconv.Itoa(e)+"/"+id+"/artifacts/model", id, "READY", nil, "")
		}
	})
	return []*Table{version, exps, g.table("experiment_tags", "key character varying(250)*, value character varying(5000), experiment_id integer*"), latest, metrics,
		g.table("model_version_tags", "name character varying(256)*, version integer*, key character varying(250)*, value character varying(5000)"), versions, params,
		g.table("registered_model_tags", "name character varying(256)*, key character varying(250)*, value character varying(5000)"), registered, runs, tags}
}

func (g *maker) requests() []*Table {
	log := g.table(g.name("inference"), "ts DateTime*, request_id UUID, node LowCardinality(String), model LowCardinality(String), api_key String, prompt_tokens UInt32, completion_tokens UInt32, ttft_ms Float32, latency_ms Float32, status UInt16, finish_reason LowCardinality(String)")
	gpus := g.table(g.name("metrics"), "ts DateTime*, node LowCardinality(String), gpu UInt8, util UInt8, mem_used_mib UInt32, power_w Float32, temp_c UInt8")
	keys := make([]string, 14)
	for i := range keys {
		keys[i] = g.prefix() + g.dice("chkey", i).Letters(6, Base62)
	}
	hosts := g.m.Story
	g.each("request", g.began(), 97*time.Second, 900, func(_ int, at time.Time, r Dice) {
		in, out := 30+int(r.ExpFloat64()*1400), 1+int(r.ExpFloat64()*380)
		first := 40 + r.ExpFloat64()*180
		code, why := 200, r.Pick("stop", "stop", "stop", "length")
		if r.IntN(40) == 0 {
			code, why, out = []int{400, 429, 500, 503}[r.IntN(4)], "", 0
		}
		id := r.Letters(32, HexDigits)
		g.row(log, at, id[:8]+"-"+id[8:12]+"-4"+id[13:16]+"-a"+id[17:20]+"-"+id[20:], hosts.Node(r.IntN(3)), hosts.Model(r.IntN(4)), keys[r.IntN(len(keys))], in, out, math.Round(first*10)/10, math.Round((first+float64(out)*(8+6*r.Float64()))*10)/10, code, why)
	})
	g.each("gpu", g.began(), 5*time.Minute, 60, func(_ int, at time.Time, r Dice) {
		for i := range 8 {
			u := 35 + r.IntN(65)
			g.row(gpus, at.Truncate(time.Minute), hosts.Node(0), i, u, 150000+r.IntN(30000), math.Round((180+float64(u)*7.4+20*r.Float64())*10)/10, 34+u/4+r.IntN(4))
		}
	})
	return []*Table{log, gpus}
}

// money writes cents as an amount.
func money(cents int) string { return fmt.Sprintf("%d.%02d", cents/100, cents%100) }
