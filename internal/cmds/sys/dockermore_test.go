package sys

import (
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/box"
)

func TestDockerLooksInside(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.run("docker network create lan; docker run -d --name w --network lan -p 81:80 -v data:/d -e ZZ=1 alpine sh -c 'echo hi > /etc/new; echo x > /d/f; rm /etc/motd; sleep 1000'")
	b.wants("sleep 1.5; docker diff w", "C /etc\nD /etc/motd\nA /etc/new\n")
	b.wants("docker port w; docker port w 80/tcp; docker port w 99 2>&1", "80/tcp -> 0.0.0.0:81\n80/tcp -> [::]:81\n0.0.0.0:81\n[::]:81\nno public port '99' published for w\n")
	b.wants("cat /var/lib/docker/volumes/data/_data/f; docker volume ls -q; docker volume rm data 2>&1 | cut -c1-60", "x\ndata\nError response from daemon: remove data: volume is in use - \n")
	b.has("docker network inspect lan", `"Name": "w"`, `"Subnet": "172.18.0.0/16"`)
	b.has("docker network rm lan 2>&1; docker run --rm --network nope alpine id 2>&1", "has active endpoints", "network nope not found")
	b.wants("docker export w | tar xO etc/new; docker export w | tar t | head -1", "hi\n.dockerenv\n")
	b.has("docker history alpine | tr -s ' '", "IMAGE CREATED CREATED BY ", "<missing>", "alpine-minirootfs-") // the days since then have one figure or two
	b.wants("docker save -o /tmp/a.tar alpine; docker rm -f w; docker rmi alpine | head -1; docker load -i /tmp/a.tar; docker images -q alpine | wc -l; docker load < /etc/passwd 2>&1",
		"w\nUntagged: alpine:latest\nLoaded image: alpine:latest\n1\nunrecognized image format\n")
	b.has("docker run -d --name e alpine true; sleep 1.2; docker events --since 10m --until 0s", " container create ", " container start ", " container die ", "exitCode=0, image=alpine, name=e)")

	// a volume of a directory of the machine's is a way into it
	b.wants("docker volume create -o type=none -o o=bind -o device=/ v1; docker run --rm -v v1:/h alpine cat /h/etc/hostname", "v1\n"+b.run("hostname"))
}

func TestOldBuilder(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.run(`mkdir /tmp/c; cd /tmp/c; echo one > f; printf 'FROM alpine\nENV A=1\nCOPY f /f\nRUN echo two >> /f; echo out\nCMD ["cat","/f"]\n' > Dockerfile`)
	got := b.run("DOCKER_BUILDKIT=0 docker build -t x:1 /tmp/c 2>/dev/null")
	want := regexp.MustCompile(`^Sending build context to Docker daemon  \d[\d.]*kB\r\r\nStep 1/5 : FROM alpine\n(?s:.*) ---> [0-9a-f]{12}\nStep 2/5 : ENV A=1\n ---> Running in ([0-9a-f]{12})\n ---> Removed intermediate container [0-9a-f]{12}\n ---> [0-9a-f]{12}\nStep 3/5 : COPY f /f\n ---> [0-9a-f]{12}\nStep 4/5 : (?s:.*)\nout\n ---> Removed (?s:.*)Successfully built [0-9a-f]{12}\nSuccessfully tagged x:1\n$`)
	if !want.MatchString(got) {
		t.Errorf("the old builder said:\n%s", got)
	}
	b.wants("docker run --rm x:1", "one\ntwo\n")
}

// The common small images are not Ubuntu: their tools have their own layouts, and the engine starts their programs.
func TestSmallImagesHaveTheirOwnTools(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.run("docker pull alpine; docker pull busybox; docker run -d --name w -e ZZ=1 -e AA=2 alpine sh -c 'sleep 1000 & wait'")
	b.has("docker exec w df -h", "Filesystem                Size      Used Available Use% Mounted on\n")
	b.has("docker exec w free", "              total        used        free      shared  buff/cache   available\n")
	b.has("docker exec w ping -c1 127.0.0.1", "PING 127.0.0.1 (127.0.0.1): 56 data bytes\n64 bytes from 127.0.0.1: seq=0 ttl=64 time=", "1 packets transmitted, 1 packets received, 0% packet loss\nround-trip min/avg/max = ")
	b.has("docker exec w ifconfig eth0", "eth0      Link encap:Ethernet  HWaddr ")
	b.has("docker exec w top -bn1", "Mem: ", "K used, ", "  PID  PPID USER     STAT   ")
	b.has("docker run --rm busybox top -bn1", "Mem: ", "  PID  PPID USER     STAT   ")
	b.has("docker exec w wget -V 2>&1", "wget: unrecognized option: V\nBusyBox v1.38.0 (")
	b.has("docker run --rm busybox wget -V 2>&1", "wget: invalid option -- 'V'\nBusyBox v1.38.0 (")
	b.has("docker exec w uname -a", " x86_64 Linux\n")
	b.has("docker exec w netstat -tln", "State       \n")
	b.has("docker run --rm busybox sh -c 'cat /etc/passwd /etc/shadow; id; ls -l /'", "www-data:x:33:33:www-data:/var/www:/bin/false\n", "root:*:::::::\n", "uid=0(root) gid=0(root) groups=0(root),10(wheel)\n", " lib64 -> lib\n")
	b.has("docker exec w ls /lib", "ld-musl-x86_64.so.1", "libc.musl-x86_64.so.1")
	b.wants("docker exec -e QQ=3 w env | cut -d= -f1 | tr '\\n' ' '", "PATH HOSTNAME ZZ AA HOME QQ ")

	// the first program has the number 1 and no parent, and only a signal that it asked for ends it
	b.has("docker run --rm alpine ps -o pid,ppid,args", "    1 root ")
	b.lacks("docker exec w ps", "sshd", "containerd")
	if got := b.run("docker exec w sh -c 'kill 1; kill -9 1'; docker inspect -f '{{.State.Running}}' w"); strings.TrimSpace(got) != "true" {
		t.Errorf("a signal from inside ended the first process: %s", got)
	}
}

func TestPauseAndStats(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.run("docker run -d --name a alpine sleep 1000; docker run -d --name b alpine sleep 1000; docker pause a")
	b.has("docker ps", " (Paused)")
	b.has("docker pause a 2>&1; docker unpause b 2>&1", "is already paused", "is not paused")
	b.run("docker unpause a")
	b.lacks("docker ps", "(Paused)")
	rows := regexp.MustCompile(`(?m)^\w+\s+[ab]\s.*$`).FindAllString(b.run("docker stats --no-stream"), -1)
	if len(rows) != 2 || strings.Join(strings.Fields(rows[0])[2:], " ") == strings.Join(strings.Fields(rows[1])[2:], " ") {
		t.Errorf("containers that use the same: %q", rows)
	}
}

func FuzzImageNames(f *testing.F) {
	d := box.Docker{}
	b, _ := d.Save(newSeat(f).d.Machine, nil)
	f.Add(b)
	f.Add([]byte("manifest.json"))
	f.Fuzz(func(t *testing.T, data []byte) {
		if l := imageNames(data); len(l) > 16 {
			t.Fatalf("%d names", len(l))
		}
	})
}

// Scripts ask docker for one word, and what they get is what the API says.
func TestDockerInTheShapeAsked(t *testing.T) {
	b := newSeat(t)
	v := b.d.Machine.Versions.Docker
	b.wants("docker version --format '{{.Server.Version}}'; docker version -f '{{.Client.Version}} {{ .Server.Os }}/{{.Server.Arch}}'; docker info --format '{{.ServerVersion}} {{.Driver}}'; docker info -f '{{json .Driver}}'", v+"\n"+v+" linux/amd64\n"+v+" overlay2\n\"overlay2\"\n")
	b.has("docker version --format json", `{"Client":{"Platform":{"Name":"Docker Engine - Community"},"Version":"`+v, `"Server":{"Platform":`)
	b.has("docker version --format '{{.Nope}}' 2>&1; echo $?", "can't evaluate field Nope in type system.versionInfo", "\n1")
	b.has("docker info; docker info -f '{{.HttpProxy}}'", "HTTP Proxy: "+world.Proxy(b.d.Machine)+"\n", "\n"+world.Proxy(b.d.Machine)+"\n")
}

// What du counts is what df says is used, and Docker's layers are in it. A file system of its own is not.
func TestRoomIsTheSameEverywhere(t *testing.T) {
	b := newSeat(t)
	n := func(line string) float64 {
		v, err := strconv.ParseFloat(strings.Fields(b.run(line) + " x")[0], 64)
		if err != nil {
			t.Fatal(line, err)
		}
		return v
	}
	used, counted := n("df -k / | awk 'END{print $3}'"), n("du -xsk /")
	if counted > used || counted < used*0.95 {
		t.Errorf("df says %v and du %v", used, counted)
	}
	bytes := int64(0)
	for _, i := range world.Images(b.d.Machine) {
		bytes += i.Bytes
	}
	if d := n("du -sk /var/lib/docker/overlay2") * 1024; d < float64(bytes) || d > float64(bytes)*1.01 {
		t.Errorf("%v of layers, and %d of images", d, bytes)
	}
	if s := b.run("du -xd1 /"); strings.Contains(s, "/proc") || strings.Contains(s, "/raid") || strings.Contains(s, "\t"+world.SharedDir(b.d.Machine)+"\n") {
		t.Errorf("-x crosses: %s", s)
	}
}

// A second model server has no room on the GPUs, and does not take the first one's place.
func TestASecondModelServerFails(t *testing.T) {
	b := newSeat(t)
	own := world.Served(b.d.Machine)
	b.has("docker run -d --gpus all --name m1 vllm/vllm-openai:v0.33.0 --model Qwen/Qwen3-8B; curl -s localhost:8000/v1/models", `"id":"`+own+`"`)
	b.has("sleep 9.5", "")
	b.has("sleep 4; docker ps -a; docker logs m1 2>&1", "Exited (1)", "is less than desired GPU memory utilization")
}
