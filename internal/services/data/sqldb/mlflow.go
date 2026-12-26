package sqldb

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
	"github.com/the-it-dept/honeypot/internal/world"
)

// Artifacts is the bucket where MLflow keeps the files of its runs.
func Artifacts(m *identity.Machine) string { return m.Story.Name(story.Bucket, "experiments") }

// Tracked is what MLflow has in its database: the rows of each table, by column. NULL is left out.
func Tracked(m *identity.Machine, now time.Time) map[string][]map[string]string {
	out := map[string][]map[string]string{}
	for _, t := range (&maker{m, Postgres, now}).mlflow() {
		for _, v := range t.Rows {
			row := map[string]string{}
			for i, c := range t.Cols {
				if v[i].T != Null {
					row[c.Name] = v[i].S
				}
			}
			out[t.Name] = append(out[t.Name], row)
		}
	}
	return out
}

// Artifact is a file that a run left. Text is there if it is small enough to be read.
type Artifact struct {
	Path, Text string
	Size       int64
	At         time.Time
}

// Left are the files of a run, one of Tracked's rows.
func Left(m *identity.Machine, run map[string]string, params []map[string]string) (l []Artifact) {
	ms, _ := strconv.ParseInt(run["end_time"], 10, 64)
	at := time.UnixMilli(ms).UTC()
	var conf strings.Builder
	model := ""
	for _, p := range params {
		if p["run_uuid"] == run["run_uuid"] {
			conf.WriteString(p["key"] + ": " + p["value"] + "\n")
			if p["key"] == "base_model" {
				model = p["value"]
			}
		}
	}
	start, _ := strconv.ParseInt(run["start_time"], 10, 64)
	l = append(l, Artifact{Path: "config.yaml", Text: conf.String(), At: time.UnixMilli(start).UTC()})
	if run["status"] != "FINISHED" || model == "" {
		return l
	}
	return append(l, Artifact{Path: "model/MLmodel", At: at, Text: fmt.Sprintf("artifact_path: model\nflavors:\n  python_function:\n    data: data\n    env: conda.yaml\n    loader_module: mlflow.pytorch\n    python_version: 3.12.3\n  pytorch:\n    model_data: data\n    pytorch_version: 2.8.0\nmlflow_version: 2.2.0\nmodel_uuid: %s\nrun_id: %s\nutc_time_created: '%s'\n", m.Seed.Hex("mlflow/model/"+run["run_uuid"], 32), run["run_uuid"], at.Format("2006-01-02 15:04:05.000000"))},
		Artifact{Path: "model/data/model.pth", At: at, Size: m.Seed.About("mlflow/size/"+run["run_uuid"], 340<<20, 20)})
}

// pretraining adds the run whose checkpoints are on the first machine, as an experiment of its own.
func (g *maker) pretraining(id int, bucket string, exps, runs, params, metrics, latest, tags *Table) {
	x := world.Pretraining(g.m)
	at := g.m.Installed.Add(g.m.Story.Offset("mlflow/begun", 20*time.Hour, 60*time.Hour)).UnixMilli()
	g.row(exps, id, g.m.Story.Name(story.Experiment, "training"), bucket+strconv.Itoa(id), "active", at, at)
	run, who := g.m.Seed.Hex("mlflow/pretraining", 32), world.Staff(g.m)[1]
	script := "/home/" + who + "/pretrain/train.py"
	g.row(runs, run, x.Name, "LOCAL", script, "", who, "KILLED", x.Begun.UnixMilli(), x.Ended.UnixMilli(), "", "active", bucket+strconv.Itoa(id)+"/"+run+"/artifacts", id, nil)
	for _, p := range [][2]string{{"dataset", x.Set}, {"dtype", "bfloat16"}, {"learning_rate", "0.0003"}, {"per_device_train_batch_size", "4"}, {"save_dir", x.Dir}, {"seq_len", "8192"}, {"steps", "600000"}, {"warmup_steps", "2000"}, {"world_size", "8"}} {
		g.row(params, p[0], p[1], run)
	}
	for _, p := range [][2]string{{"mlflow.user", who}, {"mlflow.source.name", script}, {"mlflow.source.type", "LOCAL"}, {"mlflow.runName", x.Name}} {
		g.row(tags, p[0], p[1], run)
	}
	r := g.dice("pretraining", 0)
	var v float64
	for s := 2000; s <= x.Last; s += 2000 { // as often as it saves
		v = math.Round((x.Loss+8.6*math.Exp(-float64(s)/1500)+0.9*math.Exp(-float64(s)/16000)+0.03*r.Float64())*1e6) / 1e6
		g.row(metrics, "train/loss", v, x.Begun.Add(time.Duration(s)*x.Step).UnixMilli(), run, s, "f")
	}
	g.row(latest, "train/loss", v, x.Begun.Add(time.Duration(x.Last)*x.Step).UnixMilli(), x.Last, "f", run)
}

// tuning adds the small run whose adapter is on the first machine, and the model that came of it.
func (g *maker) tuning(id int, bucket string, runs, params, metrics, latest, tags, registered, versions *Table) {
	x := world.TuningOf(g.m)
	who, at := world.Staff(g.m)[1], func(step int) int64 { return x.Begun.Add(time.Duration(step) * x.Each).UnixMilli() }
	script, kept := "/home/"+who+"/pretrain/train.py", bucket+strconv.Itoa(id)+"/"+x.ID+"/artifacts"
	g.row(runs, x.ID, x.Dir, "LOCAL", script, "", who, "FINISHED", at(0), at(x.Steps), "", "active", kept, id, nil)
	for _, p := range [][2]string{{"base_model_name_or_path", x.Base}, {"r", strconv.Itoa(x.Rank)}, {"learning_rate", fmt.Sprint(x.Rate)}, {"max_steps", strconv.Itoa(x.Steps)}} {
		g.row(params, p[0], p[1], x.ID)
	}
	for _, p := range [][2]string{{"mlflow.user", who}, {"mlflow.source.name", script}, {"mlflow.source.type", "LOCAL"}, {"mlflow.runName", x.Dir}} {
		g.row(tags, p[0], p[1], x.ID)
	}
	for s := world.TuningLog; s <= x.Steps; s += world.TuningLog {
		g.row(metrics, "loss", x.Loss(s), at(s), x.ID, s, "f")
	}
	g.row(latest, "loss", x.Loss(x.Steps), at(x.Steps), x.Steps, "f", x.ID)
	g.row(registered, x.Name, at(x.Steps), at(x.Steps), "")
	g.row(versions, x.Name, 1, at(x.Steps), at(x.Steps), "", who, "None", kept, x.ID, "READY", nil, "")
}
