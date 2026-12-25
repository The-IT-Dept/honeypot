package cloud

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// kubeStored is an object as the API server puts it in etcd: a protobuf message in an envelope.
func kubeStored(api, kind string, o web.O) string {
	return "k8s\x00" + pb(1, pb(1, api)+pb(2, kind)) + pb(2, kubeEncode(kind, o, 0)) + pb(3, "") + pb(4, "")
}

// pv is a number as a field of a message.
func pv(field int, n uint64) string {
	return string(binary.AppendUvarint(binary.AppendUvarint(nil, uint64(field<<3)), n)) //nolint:gosec // a number of ours
}

// kubeEncode is the opposite of kubeDecode. What the schema does not have is left out.
func kubeEncode(kind string, o web.O, depth int) string {
	m, ok := kubeMessages()[kind]
	if !ok || depth > 24 {
		if md, ok := o.Get("metadata").(web.O); ok && depth == 0 {
			return pb(1, kubeEncode("ObjectMeta", md, 1))
		}
		return ""
	}
	order := slices.Clone(m.order)
	slices.Sort(order)
	var out strings.Builder
	for _, n := range order {
		f := m.fields[n]
		if f.join {
			if s := kubeEncode(f.kind, o, depth+1); s != "" {
				out.WriteString(pb(n, s))
			}
			continue
		}
		v := o.Get(f.name)
		if kind == "ObjectMeta" && n < 8 { // these are written whether they are set or not
			switch {
			case n == 7:
				out.WriteString(pv(n, kubeWhole(v)))
				continue
			case v == nil, f.name == "resourceVersion": // which is the number of the key
				out.WriteString(pb(n, ""))
				continue
			}
		}
		switch {
		case v == nil:
		case f.list:
			l, _ := v.([]any)
			if a, ok := v.(web.A); ok {
				l = a
			}
			for _, x := range l {
				out.WriteString(kubeValue(n, f.kind, x, depth))
			}
		case f.words:
			w, _ := v.(web.O)
			keys := make([]string, 0, len(w)/2)
			for i := 0; i+1 < len(w); i += 2 {
				k, _ := w[i].(string)
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				out.WriteString(pb(n, pb(1, k)+kubeValue(2, f.kind, w.Get(k), depth)))
			}
		default:
			out.WriteString(kubeValue(n, f.kind, v, depth))
		}
	}
	return out.String()
}

func kubeWhole(v any) uint64 {
	switch v := v.(type) {
	case int:
		return uint64(v) //nolint:gosec // as protobuf has it
	case int64:
		return uint64(v) //nolint:gosec // as protobuf has it
	case float64:
		return uint64(int64(v)) //nolint:gosec // as protobuf has it
	case json.Number:
		n, _ := v.Int64()
		return uint64(n) //nolint:gosec // as protobuf has it
	}
	return 0
}

// kubeValue is one value of a field.
func kubeValue(n int, kind string, v any, depth int) string {
	text := func() string {
		if s, ok := v.(string); ok {
			return s
		}
		return fmt.Sprint(v)
	}
	switch kind {
	case "s":
		return pb(n, text())
	case "i":
		return pv(n, kubeWhole(v))
	case "b":
		return pv(n, pick[uint64](v == true, 1, 0))
	case "d":
		f, _ := strconv.ParseFloat(fmt.Sprint(v), 64)
		return string(binary.LittleEndian.AppendUint64(binary.AppendUvarint(nil, uint64(n<<3|1)), math.Float64bits(f))) //nolint:gosec // a number of ours
	case "y":
		b, _ := base64.StdEncoding.DecodeString(text())
		return pb(n, string(b))
	case "t":
		t, err := time.Parse(time.RFC3339Nano, text())
		if err != nil {
			return pb(n, "")
		}
		return pb(n, pv(1, uint64(t.Unix()))+pv(2, uint64(t.Nanosecond()))) //nolint:gosec // not before 1970
	case "o":
		if s, ok := v.(string); ok {
			return pb(n, pv(1, 1)+pv(2, 0)+pb(3, s))
		}
		return pb(n, pv(1, 0)+pv(2, kubeWhole(v))+pb(3, ""))
	case "q":
		return pb(n, pb(1, text()))
	case "r":
		return pb(n, pb(1, web.Compact.JSON(v)))
	}
	o, _ := v.(web.O)
	return pb(n, kubeEncode(kind, o, depth+1))
}
