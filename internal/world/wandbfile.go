package world

import (
	"encoding/binary"
	"fmt"
	"hash/crc32"
	"math"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/the-it-dept/honeypot/internal/big"
	"github.com/the-it-dept/honeypot/internal/identity"
)

// runFile is the file in which wandb keeps a run: blocks of 32 KB, each with whole records, that say what train.py
// logged and printed at every tenth step. It is a vfs.Maker.
type runFile struct {
	m    *identity.Machine
	id   string
	run  training
	last int // the last step
	said func() map[int][2]string
}

const (
	runBlock = 32 << 10
	runSteps = 150 // of a block, each of ten
)

func newRunFile(m *identity.Machine, id string) *runFile {
	x := trained(m)
	f := &runFile{m: m, id: id, run: x, last: int(x.ended.Sub(x.begun)/x.step) / 10 * 10}
	f.said = sync.OnceValue(func() map[int][2]string { // what output.log has of the end of the run
		out := map[int][2]string{}
		for l := range strings.Lines(trainLog(m)) {
			if w := strings.Fields(l); len(w) == 5 {
				n, _ := strconv.Atoi(w[1])
				out[n] = [2]string{w[3], w[4]}
			}
		}
		return out
	})
	return f
}

// Size is how long the file is: the last block holds what is left of the steps.
func (f *runFile) Size() int64 {
	n := f.last/10 + 1
	whole, rest := n/runSteps, n%runSteps
	return int64(whole)*runBlock + int64(rest)*int64(runBlock/runSteps) + 1200
}

// Unmarked implements vfs.Unmarked.
func (f *runFile) Unmarked() {}

// Fill implements vfs.Maker.
func (f *runFile) Fill(b []byte, off int64, _ uint64) {
	for len(b) > 0 {
		i := off / runBlock
		p := f.block(int(i), int(min(runBlock, f.Size()-i*runBlock)))
		n := copy(b, p[off%runBlock:])
		b, off = b[n:], off+int64(n)
	}
}

// block is the i-th, n bytes long. What the steps leave is filled with what the machine measured, and a line that was
// printed.
func (f *runFile) block(i, n int) []byte {
	b := make([]byte, 0, runBlock)
	put := func(rec []byte) {
		sum := crc32.Update(crc32.ChecksumIEEE([]byte{1}), crc32.IEEETable, rec)
		b = binary.LittleEndian.AppendUint32(b, sum)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(rec))) //nolint:gosec // less than a block
		b = append(append(b, 1), rec...)
	}
	num := uint64(i)*(2*runSteps+40) + 1 //nolint:gosec // not negative
	record := func(field int, body []byte) []byte {
		out := protoNumber(nil, 1, num)
		num++
		return protoBytes(out, field, body)
	}
	text := func(b []byte, field int, s string) []byte {
		return protoBytes(b, field, []byte(s))
	}
	item := func(b []byte, key, value string) []byte {
		return protoBytes(b, 1, text(text(nil, 1, key), 16, value))
	}
	stamp := func(b []byte, field int, at time.Time) []byte {
		t := protoNumber(nil, 1, uint64(at.Unix()))    //nolint:gosec // after 1970
		t = protoNumber(t, 2, uint64(at.Nanosecond())) //nolint:gosec // not negative
		return protoBytes(b, field, t)
	}
	line := func(at time.Time, s string) []byte {
		return record(13, text(stamp(protoNumber(nil, 1, 1), 2, at), 3, s))
	}
	if i == 0 {
		b = append(b, ":W&B\xe1\xbe\x00"...)
		conf := item(item(nil, "lr", "0.0003"), "_wandb", `{"cli_version":"`+WheelVersion("wandb")+`","python_version":"3.12.3","t":{}}`)
		run := text(text(nil, 1, f.id), 3, "pretrain")
		run = protoBytes(run, 4, conf)
		put(record(17, stamp(text(text(run, 8, f.m.Pick("wandb/name", "eager", "golden", "crisp", "devout", "smooth")+"-"+f.m.Pick("wandb/name/of", "river", "bird", "wave", "forest", "moon")+"-"+strconv.Itoa(3+f.m.Seed.Int("wandb/number", 90))), 13, f.m.Hostname), 17, f.run.begun)))
	}
	at := f.run.begun
	said := f.said()
	for k := range runSteps {
		step := (i*runSteps + k) * 10
		if step > f.last || n-len(b) < 700 {
			break
		}
		at = f.run.begun.Add(time.Duration(step) * f.run.step)
		x := big.Mix(f.m.Seed.Rand("wandb/noise").Uint64() + uint64(step)) //nolint:gosec // not negative
		u := float64(x>>11) / (1 << 53)
		loss, took := "", ""
		if s, ok := said[step]; ok {
			loss, took = s[0], s[1]
		} else {
			end := lossOf(f.m.Seed.Rand("trainlog")) - float64(step-f.last)*0.000002
			loss = strconv.FormatFloat(end+8.4*math.Exp(-float64(step)/900)+u*0.03, 'f', 4, 64)
			took = strconv.FormatFloat(f.run.step.Seconds()-0.005+u*0.01, 'f', 3, 64) + "s/it"
		}
		h := item(nil, "loss", loss+strconv.FormatUint(1+x%99_999_999, 10))
		h = item(h, "_timestamp", strconv.FormatFloat(float64(at.UnixMicro())/1e6, 'f', 6, 64))
		h = item(h, "_runtime", strconv.FormatFloat(at.Sub(f.run.begun).Seconds(), 'f', 6, 64))
		h = item(h, "_step", strconv.Itoa(step))
		h = protoBytes(h, 2, protoNumber(nil, 1, uint64(step))) //nolint:gosec // not negative
		put(record(2, h))
		if n-len(b) > 400 {
			put(line(at, "step "+strconv.Itoa(step)+" loss "+loss+" "+took+"\n"))
		}
	}
	for left := n - len(b); left > 400; left = n - len(b) {
		s := stamp(nil, 2, at)
		for g := range f.m.GPUs {
			x := big.Mix(num<<8 + uint64(g)) //nolint:gosec // not negative
			for _, v := range [][2]string{{"temp", strconv.Itoa(51 + int(x%19))}, {"gpu", strconv.Itoa(93 + int(x>>8%7))}, {"powerWatts", fmt.Sprintf("%d.%02d", 610+x>>16%80, x>>30%100)}} {
				if len(s) < left-330 {
					s = item(s, "gpu."+strconv.Itoa(g)+"."+v[0], v[1])
				}
			}
		}
		put(record(7, s))
	}
	// A line that is as long as the room that is left.
	const warn = "/home/python/site-packages/torch/_dynamo/variables/functions.py: UserWarning: torch.cuda.amp.autocast is deprecated, and dynamic shapes led to a new graph; recompiling. Set TORCH_LOGS=recompiles to see why, or TORCH_COMPILE_DISABLE=1 to go on without it. This is said once for each graph that is made anew, and slows the first steps after it down by some seconds; what is trained is the same.\n"
	was := num
	for k := min(len(warn), n-len(b)); k > 0; k-- {
		num = was
		if rec := line(at, warn[len(warn)-k:]); len(rec)+7 <= n-len(b) {
			put(rec)
			break
		}
	}
	return append(b, make([]byte, n-len(b))...)[:n]
}

// protoNumber and protoBytes add a field of a protobuf message.
func protoNumber(b []byte, field int, v uint64) []byte {
	return binary.AppendUvarint(binary.AppendUvarint(b, uint64(field)<<3), v) //nolint:gosec // written down above
}

func protoBytes(b []byte, field int, v []byte) []byte {
	return append(binary.AppendUvarint(binary.AppendUvarint(b, uint64(field)<<3|2), uint64(len(v))), v...) //nolint:gosec // as above
}
