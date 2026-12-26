package world

import (
	"bytes"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/vfs"
)

const (
	dumpRows  = 620  // of a part of the file
	dumpParts = 9000 // on the first day
	dumpDaily = 15   // more every day
	runParts  = 40   // that the metrics of one run fill
)

// NightlyDump is the backup that was made of the tracking server's database one night: what each run logged, since the
// beginning. The dump of the next night has the same and a little more.
func NightlyDump(m *identity.Machine, at time.Time) *vfs.Body {
	g := nightly(m.Front(), at)
	return vfs.NewBody("", g, g.Size())
}

func nightly(m *identity.Machine, at time.Time) *big.Gzipped {
	bait := Bait(m)
	n := dumpParts + m.Seed.Int("dump/parts", 3000) + dumpDaily*max(0, int(at.Sub(m.Installed).Hours()/24))
	seed := m.Seed.Int("dump/rows", math.MaxInt32)
	noise := func(i, k int) float64 { // from 0 to 1, for a row
		x := uint64(seed)<<32 ^ uint64(i)*0x9e3779b97f4a7c15 ^ uint64(k)*0xc2b2ae3d27d4eb4f //nolint:gosec // it is mixed
		x ^= x >> 29
		x *= 0xbf58476d1ce4e5b9
		x ^= x >> 32
		return float64(x>>11) / (1 << 53)
	}
	first := n - dumpDaily*max(0, int(at.Sub(m.Installed).Hours()/24)) // what there was before this machine
	text := func(i int) []byte {
		var b bytes.Buffer
		if i == 0 {
			b.WriteString("--\n-- PostgreSQL database dump\n--\n\n-- Dumped from database version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)\n-- Dumped by pg_dump version 16.16 (Ubuntu 16.16-0ubuntu0.24.04.1)\n\n-- postgresql://mlflow:" + bait.DBPassword + "@" + m.Story.Host("head") + ":5432/mlflow\n\n" +
				"SET statement_timeout = 0;\nSET client_encoding = 'UTF8';\nSET standard_conforming_strings = on;\n\nCREATE TABLE public.metrics (\n    key character varying(250) NOT NULL,\n    value double precision NOT NULL,\n    \"timestamp\" bigint NOT NULL,\n    run_uuid character varying(32) NOT NULL,\n    step bigint DEFAULT '0'::bigint NOT NULL,\n    is_nan boolean DEFAULT false NOT NULL\n);\n\n\nALTER TABLE public.metrics OWNER TO mlflow;\n\n" +
				"COPY public.metrics (key, value, \"timestamp\", run_uuid, step, is_nan) FROM stdin;\n")
		}
		run, in := i/runParts, i%runParts*dumpRows
		id, begun := m.Seed.Hex("dump/run/"+strconv.Itoa(run), 32), m.Installed.Add(time.Duration(float64(run*runParts-first)/dumpDaily*24*float64(time.Hour)))
		keys := []string{"loss", "grad_norm", "learning_rate", "tokens_per_second"}
		for k := range dumpRows {
			row := in + k
			step := row / len(keys) * 10
			done, u := float64(row)/(runParts*dumpRows), noise(i, k)
			var v float64
			switch row % len(keys) {
			case 0:
				v = 1.9 + 7.6*math.Exp(-9*done) + 0.12*(u-0.5)
			case 1:
				v = 0.35 + 1.6*math.Exp(-7*done) + 0.2*u
			case 2:
				v = 3e-4 * (0.1 + 0.9*(1+math.Cos(math.Pi*done))/2)
			default:
				v = 412_000 + 9000*(u-0.5)
			}
			_, _ = fmt.Fprintf(&b, "%s\t%s\t%d\t%s\t%d\tf\n", keys[row%len(keys)], strconv.FormatFloat(v, 'g', -1, 64), begun.UnixMilli()+int64(step)*1130+int64(37*u), id, step)
		}
		if i == n-1 {
			b.WriteString("\\.\n\n\n--\n-- PostgreSQL database dump complete\n--\n\n")
		}
		return b.Bytes()
	}
	return &big.Gzipped{Text: text, N: n, At: at}
}
