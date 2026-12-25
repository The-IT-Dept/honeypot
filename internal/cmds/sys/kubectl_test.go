package sys

import (
	"testing"

	"github.com/the-it-dept/honeypot/internal/world"
)

// The rights of the cluster hold for kubectl on its machines and in its pods as they do for one from outside.
func TestKubectlRights(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.has("kubectl auth whoami", "system:bootstrap:")
	b.has("kubectl auth can-i '*' '*'; kubectl auth can-i --list", "yes", "*.*")
	b.has("kubectl create ns a; kubectl create sa plain -n a; T=$(kubectl create token plain -n a); kubectl --token $T auth whoami", "system:serviceaccount:a:plain", "system:serviceaccounts:a")
	b.has("kubectl --token nonsense get pods", "error: You must be logged in to the server (Unauthorized)")
	b.run(`kubectl delete clusterrolebinding $(kubectl get clusterrolebindings -o jsonpath='{range .items[*]}{.metadata.name} {.subjects[0].name}{"\n"}{end}' | awk '/anonymous|unauthenticated/{print $1}')`)
	b.has("kubectl --as nobody get secrets", `Error from server (Forbidden): secrets is forbidden: User "nobody" cannot list resource "secrets" in API group "" in the namespace "default"`)
	b.has("kubectl --as nobody run x --image=alpine; kubectl --as nobody create deploy d --image=nginx; kubectl --as nobody exec x -- id", `cannot create resource "pods"`, `cannot create resource "deployments" in API group "apps"`, "NotFound")
	b.has("kubectl create clusterrolebinding look --clusterrole=view --user=nobody; kubectl --as nobody get pods -n kube-system; kubectl --as nobody get secrets", "coredns", "Forbidden")
}

// A token for a new account comes in a secret, as those who want to come back ask for it.
func TestKubectlBackdoor(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.has(`cat <<'E' | kubectl apply -f -
apiVersion: v1
kind: ServiceAccount
metadata: {name: sync, namespace: kube-system}
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: sync}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: cluster-admin}
subjects: [{kind: ServiceAccount, name: sync, namespace: kube-system}]
---
apiVersion: v1
kind: Secret
type: kubernetes.io/service-account-token
metadata: {name: sync-token, namespace: kube-system, annotations: {kubernetes.io/service-account.name: sync}}
E
T=$(kubectl -n kube-system get secret sync-token -o jsonpath='{.data.token}' | base64 -d)
kubectl --token "$T" auth whoami; kubectl --token "$T" auth can-i delete nodes`, "secret/sync-token created", "system:serviceaccount:kube-system:sync", "yes")
}

func TestKubectlChanges(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.has("kubectl create deploy web --image=nginx --replicas=2; kubectl scale deploy/web --replicas=3; kubectl get deploy web", "deployment.apps/web scaled", "3/3")
	b.has("kubectl set image deploy/web web=nginx:1.29; kubectl get deploy web -o wide", "deployment.apps/web image updated", "nginx:1.29")
	b.has(`kubectl patch deploy web -p '{"spec":{"replicas":1}}'; kubectl patch deploy web --type=json -p '[{"op":"add","path":"/metadata/labels/x","value":"y"}]'; kubectl get deploy -l x=y`, "deployment.apps/web patched\ndeployment.apps/web patched\n", "1/1")
	b.has("kubectl label deploy web tier=a; kubectl annotate deploy web note=b; kubectl rollout status deploy/web; kubectl rollout restart deploy web", "web labeled", "web annotated", `deployment "web" successfully rolled out`, "web restarted")
	b.has("kubectl expose deploy web --port=80; kubectl get svc web; kubectl wait --for=condition=Available deploy/web", "service/web exposed", "80/TCP", "condition met")
	b.has("N=$(kubectl get nodes -o name | head -1 | cut -d/ -f2); kubectl cordon $N; kubectl get nodes; kubectl uncordon $N; kubectl taint nodes $N k=v:NoSchedule; kubectl drain $N", "cordoned", "SchedulingDisabled", "uncordoned", "tainted", "unable to drain node")
	b.has("kubectl top nodes; kubectl top pods -n kube-system", "MEMORY(%)", "coredns")
	b.has("kubectl run c --image=alpine -- sleep 900; echo hello > /tmp/f; kubectl cp /tmp/f c:/tmp/g; kubectl exec c -- cat /tmp/g; kubectl cp default/c:/etc/os-release /tmp/os; head -1 /tmp/os", "hello\n", "Alpine")
	b.has("kubectl logs -n kube-system -l k8s-app=kube-dns --tail=3", "CoreDNS")
	b.has("N=$(kubectl get nodes -o name | tail -1 | cut -d/ -f2); kubectl debug node/$N -i --image=busybox -- chroot /host hostname | sed s/$N/there/", "Creating debugging pod node-debugger-", "\nthere")
}

// A script in a pod fetches kubectl first, and what it saves is kubectl.
func TestKubectlFetched(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.has("cd /tmp; curl -sLO https://dl.k8s.io/release/$(curl -sL https://dl.k8s.io/release/stable.txt)/bin/linux/amd64/kubectl; stat -c %s kubectl; chmod +x kubectl; ./kubectl version --client", "60563640", "Client Version: v1.34.3")
	b.has("cd /tmp; wget -q https://dl.k8s.io/release/v1.34.3/bin/linux/amd64/kubectl.sha256; echo \"$(cat kubectl.sha256)  kubectl\" | sha256sum -c; curl -sI https://dl.k8s.io/x | head -1", "kubectl: OK", "404")
}

// Services and pods are reached at their addresses, and in pods by their names.
func TestClusterNetwork(t *testing.T) {
	b := newSeat(t)
	defer b.stop()
	b.has("kubectl create deploy web --image=nginx; kubectl expose deploy web --port=8080 --target-port=80; kubectl run c --image=alpine -- sleep 900; kubectl exec c -- apk add curl; sleep 1", "service/web exposed")
	in := func(cmd string) string { return "kubectl exec c -- sh -c '" + cmd + "'" }
	b.has(in("curl -sk https://$KUBERNETES_SERVICE_HOST/version; curl -s --cacert /var/run/secrets/kubernetes.io/serviceaccount/ca.crt https://kubernetes.default.svc/version"), `"gitVersion": "v1.34.3"`)
	b.has(in("nslookup kubernetes.default.svc.cluster.local; nslookup nothing.default.svc.cluster.local"), "Address: 10.96.0.1", "NXDOMAIN")
	b.has(in("curl -s web:8080; wget -qO- http://web.default:8080 | wc -c"), "Welcome to nginx")
	b.has("curl -s $(kubectl get svc web -o jsonpath={.spec.clusterIP}):8080; curl -s $(kubectl get pod -l app=web -o jsonpath={.items[0].status.podIP})", "Welcome to nginx")
	b.has("curl -s -m 2 $(kubectl get svc web -o jsonpath={.spec.clusterIP}):81; echo $?; curl -s -m 1 10.99.1.2; echo $?", "7\n", "28\n")
	b.has("ping -c1 kubernetes.default.svc.cluster.local", "ping: ")

	// What has nothing to say to a stranger does not keep him waiting, and what goes wrong is said as busybox says it.
	b.has("D=$(kubectl get pod -n kube-system -l k8s-app=kube-dns -o jsonpath={.items[0].status.podIP}); curl -s $D:9153/metrics; curl -s $D:8080/health; curl -s $D:8181/ready; curl -s -o /dev/null -w '%{http_code}' $D:9153/", `coredns_build_info{goversion="go1.24.1",revision="707c7c1",version="1.12.1"} 1`, "OKOK404")
	b.has("kubectl run old --image=nginx:1.27 -- ; sleep 1; curl -sI $(kubectl get pod old -o jsonpath={.status.podIP}); kubectl exec old -- nginx -v; kubectl logs old", "Server: nginx/1.27.5", "nginx version: nginx/1.27.5", ": nginx/1.27.5\n")
	b.has(in("nslookup web; nslookup web.default; echo $?"), "Name:\tweb.default.svc.cluster.local\nAddress: 10.", "find web.cluster.local: NXDOMAIN", "find web.default: NXDOMAIN", "\n1\n")
	b.has(in("wget -q http://web:81/; echo $?; wget -q -O- http://nosuch/; wget -qO /dev/null http://web:8080 2>&1 | wc -c; ping -c1 -W1 web"), ": Connection refused\n1\n", "wget: bad address", "\n0\n", "100% packet loss")
	b.has(in("ls -la /var/run/secrets/kubernetes.io/serviceaccount; wc -c /var/run/secrets/kubernetes.io/serviceaccount/..data/token"), "..data -> ..20", "token -> ..data/token", "ca.crt -> ..data/ca.crt")
	b.has(in("busybox time sh -c \"exit 3\""), "Command exited with non-zero status 3\nreal\t0m 0.")
}

// kubectl get --raw asks the API server, which hands on what is for a kubelet.
func TestKubectlRaw(t *testing.T) {
	b := newSeat(t)
	p := world.Peers(b.d.Machine)
	b.has("kubectl get --raw /version", `"gitVersion": "`+kubeVersion)
	b.has("kubectl get --raw /api/v1/nodes/"+p[2].Name+"/proxy/pods", `"nodeName":"`+p[2].Name+`"`)
	b.has("kubectl get --raw /nowhere 2>&1", "Error from server (NotFound): the server could not find the requested resource")
	b.has("kubectl get --raw /api/v1/nodes/nobody 2>&1", `Error from server (NotFound): nodes "nobody" not found`)
	x := world.ServingOf(b.d.Machine)
	b.has("kubectl get --raw /api/v1/namespaces/"+x.Namespace+"/services/"+x.App+"/proxy/v1/models", `"object":"list"`, x.Model)
}
