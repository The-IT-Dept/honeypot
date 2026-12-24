package web

import (
	"fmt"
	"strconv"
	"strings"
)

// MetricsType is the content type of the Prometheus text format.
const MetricsType = "text/plain; version=0.0.4; charset=utf-8; escaping=underscores"

// Metrics builds a page in the Prometheus text format.
type Metrics struct{ b strings.Builder }

// String is the page so far.
func (m *Metrics) String() string { return m.b.String() }

// Head starts a metric.
func (m *Metrics) Head(name, kind, help string) {
	fmt.Fprintf(&m.b, "# HELP %s %s\n# TYPE %[1]s %[3]s\n", name, help, kind)
}

// Add writes a sample. Labels are name and value by turns.
func (m *Metrics) Add(name string, v float64, labels ...string) {
	m.b.WriteString(name)
	for i := 0; i+1 < len(labels); i += 2 {
		m.b.WriteString(map[bool]string{true: "{", false: ","}[i == 0] + labels[i] + "=" + strconv.Quote(labels[i+1]))
	}
	if len(labels) > 1 {
		m.b.WriteByte('}')
	}
	m.b.WriteString(" " + Number(v) + "\n")
}

// Number writes v as Go's Prometheus client does.
func Number(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }

// One writes a metric with a single sample.
func (m *Metrics) One(name, kind, help string, v float64, labels ...string) {
	m.Head(name, kind, help)
	m.Add(name, v, labels...)
}
