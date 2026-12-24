package cloud

import (
	"bytes"
	_ "embed" // the schema
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

//go:embed kube.schema
var kubeSchema string

// kubeField is a field of a message of the Kubernetes API; see kube.schema.
type kubeField struct {
	name, kind        string
	list, words, join bool
}

// kubeMessage is a message: its fields by number, and in order.
type kubeMessage struct {
	pkg    string
	order  []int
	fields map[int]kubeField
}

var kubeMessages = sync.OnceValue(func() map[string]kubeMessage {
	out, pkg := map[string]kubeMessage{}, ""
	_, text, _ := strings.Cut(kubeSchema, "\n\n")
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if f[0] == "#" {
			pkg = f[1]
			continue
		}
		m := kubeMessage{pkg: pkg, fields: map[int]kubeField{}}
		for _, x := range f[1:] {
			var n int
			var name string
			_, _ = fmt.Sscanf(x, "%d%s", &n, &name)
			name, kind, _ := strings.Cut(name, ":")
			k := kubeField{name: name, kind: strings.TrimLeft(kind, "*%+"), list: kind[0] == '*', words: kind[0] == '%', join: kind[0] == '+'}
			m.order, m.fields[n] = append(m.order, n), k
		}
		out[f[0]] = m
	}
	return out
})

// wire reads the fields of a protobuf message: each one's number, and its value as a number or as bytes.
func wire(b []byte, each func(n int, v uint64, p []byte)) bool {
	for len(b) > 0 {
		key, k := binary.Uvarint(b)
		if k <= 0 || key>>3 == 0 || key>>3 > 1<<20 {
			return false
		}
		b = b[k:]
		var v uint64
		var p []byte
		switch key & 7 {
		case 0:
			if v, k = binary.Uvarint(b); k <= 0 {
				return false
			}
			b = b[k:]
		case 1:
			if len(b) < 8 {
				return false
			}
			v, b = binary.LittleEndian.Uint64(b), b[8:]
		case 2:
			n, k := binary.Uvarint(b)
			if k <= 0 || n > uint64(len(b)-k) {
				return false
			}
			p, b = b[k:k+int(n)], b[k+int(n):] //nolint:gosec // n is no longer than b
		case 5:
			if len(b) < 4 {
				return false
			}
			v, b = uint64(binary.LittleEndian.Uint32(b)), b[4:]
		default:
			return false
		}
		each(int(key>>3), v, p) //nolint:gosec // checked above
	}
	return true
}

// zeroCounts are the numbers for which 0 is something that somebody asked for. The others are sent even when unset.
var zeroCounts = map[string]bool{"replicas": true, "parallelism": true, "completions": true, "backoffLimit": true, "runAsUser": true, "runAsGroup": true, "fsGroup": true, "gracePeriodSeconds": true, "terminationGracePeriodSeconds": true, "ttlSecondsAfterFinished": true}

// kubeDecode turns a message of the Kubernetes API into the object it would be in JSON.
func kubeDecode(kind string, b []byte, depth int) (web.O, bool) {
	m, ok := kubeMessages()[kind]
	if !ok || depth > 24 {
		return nil, false
	}
	out := web.O{}
	add := func(f kubeField, v any) {
		if !f.list && !f.words {
			out = out.Set(f.name, v)
			return
		}
		if f.list {
			l, _ := out.Get(f.name).(web.A)
			out = out.Set(f.name, append(l, v))
			return
		}
		o, _ := out.Get(f.name).(web.O)
		out = out.Set(f.name, append(o, v.(web.O)...))
	}
	good := true
	whole := wire(b, func(n int, v uint64, p []byte) {
		f, known := m.fields[n]
		if !known {
			return
		}
		value := func(kind string, v uint64, p []byte) any {
			switch kind {
			case "s":
				return strings.ToValidUTF8(string(p), "\uFFFD")
			case "i":
				return int64(v) //nolint:gosec // the way it was made
			case "b":
				return v != 0
			case "d":
				return math.Float64frombits(v)
			case "y":
				return base64.StdEncoding.EncodeToString(p)
			case "t":
				var s, ns int64
				wire(p, func(n int, v uint64, _ []byte) {
					switch n {
					case 1:
						s = int64(v) //nolint:gosec // the way it was made
					case 2:
						ns = int64(v % 1e9) //nolint:gosec // small
					}
				})
				if s <= 0 || s > 1<<35 {
					return nil
				}
				return time.Unix(s, ns).UTC().Format(time.RFC3339)
			case "o":
				var num int64
				var text string
				isText := false
				wire(p, func(n int, v uint64, p []byte) {
					switch n {
					case 1:
						isText = v == 1
					case 2:
						num = int64(int32(v)) //nolint:gosec // it is an int32
					case 3:
						text = string(p)
					}
				})
				if isText {
					return text
				}
				return num
			case "q":
				text := ""
				wire(p, func(_ int, _ uint64, p []byte) { text = string(p) })
				return text
			case "r":
				var raw any
				wire(p, func(_ int, _ uint64, p []byte) { raw, _ = web.Parse(p) })
				return raw
			}
			o, ok := kubeDecode(kind, p, depth+1)
			good = good && ok
			return o
		}
		if f.words {
			var k string
			var x any
			wire(p, func(n int, v uint64, p []byte) {
				if n == 1 {
					k = string(p)
				} else {
					x = value(f.kind, v, p)
				}
			})
			add(f, web.O{k, x})
			return
		}
		x := value(f.kind, v, p)
		if o, ok := x.(web.O); ok && f.join {
			out = append(out, o...)
			return
		}
		if !f.list && (x == nil || x == "" || x == false || x == int64(0) && !zeroCounts[f.name]) {
			return // every field is sent, set or not
		}
		add(f, x)
	})
	return out, whole && good
}

// kubeEnvelope opens the "k8s\0" envelope that typed clients send. raw is what the object is made of.
func kubeEnvelope(b []byte) (api, kind string, raw []byte, ok bool) {
	b, ok = bytes.CutPrefix(b, []byte("k8s\x00"))
	if !ok {
		return "", "", nil, false
	}
	ok = wire(b, func(n int, _ uint64, p []byte) {
		switch n {
		case 1:
			wire(p, func(n int, _ uint64, p []byte) {
				switch n {
				case 1:
					api = string(p)
				case 2:
					kind = string(p)
				}
			})
		case 2:
			raw = p
		}
	})
	return api, kind, raw, ok
}
