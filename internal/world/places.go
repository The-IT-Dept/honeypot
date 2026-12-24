package world

import (
	"fmt"

	"github.com/the-it-dept/honeypot/internal/identity"
)

// places is where the people here put what is theirs. A script that looks for the paths of another copy must not find
// this one by them.
type places struct {
	Ckpt, Data, Scratch string // on /raid
	Share               string // where the file server is mounted
	Health              string // the script that watches the GPUs
	Check, Sync         string // what cron calls it, and the nightly copy
	SyncAt              string // minute and hour
	Registry            string // the login of the registry
	Token               string // the login of the model hub, in root's home
}

func placesOf(m *identity.Machine) places {
	pick := func(what string, of ...string) string { return m.Seed.Pick("places/"+what, of...) }
	check := pick("check", "gpu-health", "gpu-check", "check-gpus", "gpu_watch", "nvidia-check", "gpucheck")
	return places{
		Ckpt:     "/raid/" + pick("ckpt", "ckpt", "ckpts", "checkpoints", "runs", "train", "output"),
		Data:     "/raid/" + pick("data", "datasets", "data", "corpora", "tokens", "dataset"),
		Scratch:  "/raid/" + pick("scratch", "scratch", "tmp", "work", "users", "local"),
		Share:    pick("share", "/mnt/models", "/mnt/nfs/models", "/nfs/models", "/shared/models", "/mnt/share", "/data/models", "/net/models"),
		Health:   pick("scripts", "/opt/scripts/", "/opt/ops/", "/usr/local/sbin/", "/opt/bin/", "/srv/scripts/", "/opt/tools/", "/opt/"+m.Story.Slug+"/bin/") + check + ".sh",
		Check:    check,
		Sync:     pick("sync", "ckpt-sync", "sync-checkpoints", "nfs-copy", "backup-ckpt", "rsync-runs", "copy-runs"),
		SyncAt:   fmt.Sprintf("%d %d", 1+m.Seed.Int("places/sync/minute", 58), 1+m.Seed.Int("places/sync/hour", 5)),
		Registry: pick("registry", "/opt/deploy/registry.env", "/etc/registry.env", "/opt/ci/registry.env", "/etc/deploy/registry.conf", "/srv/deploy/.env", "/opt/build/registry.env"),
		Token:    pick("token", ".huggingface_token", ".hf_token", ".hf.env", ".hf", ".hfrc", ".env.hf"),
	}
}

// ShareMount is the command that mounts the file server.
func ShareMount(m *identity.Machine) string {
	_, server := StorageNet(m)
	return "mount -t nfs4 " + server.String() + ":/export/models " + placesOf(m).Share
}
