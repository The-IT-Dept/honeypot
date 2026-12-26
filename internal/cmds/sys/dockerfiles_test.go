package sys

import (
	"strings"
	"testing"
)

// What Docker keeps of its containers is where docker inspect says that it is, and says the same.
func TestDockerKeepsFilesOfContainers(t *testing.T) {
	b := newSeat(t)
	ids := strings.Fields(b.run("docker ps -aq --no-trunc"))
	if got := strings.Fields(b.run("ls -t /var/lib/docker/containers")); len(ids) == 0 || len(got) != len(ids) {
		t.Fatalf("docker has %q and its directory %q", ids, got)
	}
	for _, id := range ids {
		dir := "/var/lib/docker/containers/" + id
		for _, q := range [][2]string{{"json.load(open('config.v2.json'))['Config']['Env']", "[0]['Config']['Env']"}, {"json.load(open('config.v2.json'))['Name']", "[0]['Name']"}, {"json.load(open('hostconfig.json'))", "[0]['HostConfig']"}} {
			file := b.run("cd " + dir + "; python3 -c \"import json; print(" + q[0] + ")\"")
			said := b.run("docker inspect " + id + " | python3 -c \"import json,sys; print(json.load(sys.stdin)" + q[1] + ")\"")
			if file != said || strings.Contains(said, "Traceback") {
				t.Errorf("the files have %s and docker says %s", file, said)
			}
		}
		b.has("docker inspect -f '{{.LogPath}} {{.HostsPath}}' "+id+" | xargs ls", dir+"/"+id+"-json.log", dir+"/hosts")
		b.has("cat "+dir+"/hostname", id[:12])
		log := b.run("docker logs -n 20 " + id + " 2>&1")
		kept := b.run("tail -n 20 " + dir + "/" + id + "-json.log | python3 -c \"import json,sys\nfor l in sys.stdin: print(json.loads(l)['log'], end='')\"")
		if log != kept {
			t.Errorf("docker logs has %s and the file %s", log, kept)
		}
		last := b.run("tail -n 1 " + dir + "/" + id + "-json.log | python3 -c \"import json,sys\nfor l in sys.stdin: print(json.loads(l)['time'][:19].replace('T', ' '))\"; TZ=UTC stat -c %y " + dir + "/" + id + "-json.log | cut -c1-19")
		if l := strings.Fields(last); len(l) == 4 && (l[0] != l[2] || l[1] != l[3]) {
			t.Errorf("the last line and the file are of %q", last)
		}
	}
}
