package sys

import (
	"strings"
	"testing"
)

// TestMinersAreOnTheGPUsTheyAsked starts miners that name their GPUs, by an option or by what CUDA shows them.
func TestMinersAreOnTheGPUsTheyAsked(t *testing.T) {
	const apps = "sleep 0.4; nvidia-smi --query-compute-apps=gpu_bus_id,name --format=csv,noheader | grep -c t-rex; nvidia-smi --query-gpu=index,utilization.gpu,memory.used --format=csv,noheader,nounits"
	for _, x := range []struct {
		run string
		on  string
	}{
		{"nohup /tmp/t-rex -a kawpow -d 1,3 -o stratum+tcp://pool.example.com:3333 >/dev/null 2>&1 &", "1 3"},
		{"CUDA_VISIBLE_DEVICES=2 nohup /tmp/t-rex -a kawpow -o stratum+tcp://pool.example.com:3333 >/dev/null 2>&1 &", "2"},
		{"CUDA_VISIBLE_DEVICES=4,5 nohup /tmp/t-rex -a kawpow --devices 1 -o stratum+tcp://pool.example.com:3333 >/dev/null 2>&1 &", "5"},
	} {
		b := newSeat(t)
		b.run(dropped("/tmp/t-rex") + x.run)
		l := strings.Split(strings.TrimSpace(b.run(apps)), "\n")
		on := strings.Fields(x.on)
		if l[0] != string(rune('0'+len(on))) {
			t.Errorf("%s: on %s GPUs, not %s", x.run, l[0], x.on)
		}
		for _, i := range on {
			if s := l[1+int(i[0]-'0')]; !strings.HasPrefix(s, i+", 100, ") {
				t.Errorf("%s: GPU %s", x.run, s)
			}
		}
		b.run("pkill t-rex")
		if s := b.run("nvidia-smi"); strings.Contains(s, "t-rex") {
			t.Error("it stays after it was killed")
		}
	}
}
