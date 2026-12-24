package ai

import (
	"strconv"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/telemetry"
)

func itoa(n int) string { return strconv.Itoa(n) }

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// gpuMemory is the first GPU's memory in bytes, total and free.
func gpuMemory(r *web.Req) (total, free int64) {
	g := telemetry.Read(r.M, r.Now)[0]
	total = int64(r.M.GPUMemMiB) << 20
	return total, total - int64(g.MemUsedMiB)<<20
}

// ramBytes is the machine's memory in bytes, total and free.
func ramBytes(r *web.Req) (total, free int64) {
	x := telemetry.MemoryAt(r.M, r.Now)
	return x.Total << 10, x.Available << 10
}
