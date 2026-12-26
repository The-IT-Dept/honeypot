package world

import (
	"slices"
	"strings"

	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

// ours are the programs behind the ports of the machines that serve the others, for what the table of daemons does not
// have or has otherwise.
var ours = []daemon{
	{services: "nfs", user: "root", args: "/usr/sbin/rpc.mountd", unit: "nfs-mountd", desc: "NFS Mount Daemon", pkgs: []Package{{"nfs-kernel-server", "1:2.6.4-3ubuntu5.1", "amd64", "support for NFS kernel server"}},
		files: "-- /etc/nfs.conf --\n[general]\npipefs-directory=/run/rpc_pipefs\n\n[nfsd]\nthreads=64\n# vers3=y\n# vers4=y\nrdma=y\nrdma-port=20049\n\n[mountd]\nmanage-gids=y\n-- /var/lib/nfs/etab --\n{etab}-- /var/lib/nfs/v4recovery/ --\n"},
	{services: "minio", user: "minio", args: "/usr/local/bin/minio server /export/minio{console}", unit: "minio", desc: "MinIO", account: account{"minio", 134, "/export/minio", ""},
		files: "-- /etc/default/minio --\nMINIO_VOLUMES=\"/export/minio\"\n{browser}\n-- /export/minio/.minio.sys/config/ --\n"},
	{services: "alertmanager", user: "prometheus", args: "/usr/local/bin/alertmanager --config.file=/etc/alertmanager/alertmanager.yml --storage.path=/var/lib/alertmanager", unit: "alertmanager", desc: "Alertmanager", account: account{"prometheus", 130, "/var/lib/prometheus", ""},
		files: "-- /etc/alertmanager/alertmanager.yml --\nglobal:\n  resolve_timeout: 5m\n  smtp_smarthost: 'localhost:25'\n  smtp_from: 'alertmanager@{fqdn}'\n  smtp_require_tls: false\nroute:\n  group_by: ['alertname']\n  group_wait: 30s\n  group_interval: 5m\n  repeat_interval: 12h\n  receiver: mail\nreceivers:\n- name: mail\n  email_configs:\n  - to: 'root@{domain}'\n    send_resolved: true\n-- /var/lib/alertmanager/ --\n"},
	{services: "ntp", user: "ntpsec", args: "/usr/sbin/ntpd -p /run/ntpd.pid -c /etc/ntpsec/ntp.conf -g -N -u ntpsec:ntpsec", unit: "ntpsec", desc: "Network Time Service", account: account{"ntpsec", 141, "/nonexistent", ""}, pkgs: []Package{{"ntpsec", "1.2.2+dfsg1-4build2", "amd64", "Network Time Protocol daemon and utility programs"}},
		files: "-- /etc/ntpsec/ntp.conf --\ndriftfile /var/lib/ntpsec/ntp.drift\nleapfile /usr/share/zoneinfo/leap-seconds.list\ntos minclock 4 minsane 3\npool 0.ubuntu.pool.ntp.org iburst\npool 1.ubuntu.pool.ntp.org iburst\npool 2.ubuntu.pool.ntp.org iburst\npool 3.ubuntu.pool.ntp.org iburst\nrestrict default kod nomodify nopeer noquery limited\nrestrict 127.0.0.1\nrestrict ::1\n"},
	{services: "slurmctld", user: "slurm", args: "/usr/sbin/slurmctld --systemd", unit: "slurmctld", desc: "Slurm controller daemon", pkgs: []Package{{"slurmctld", "23.11.4-1.2ubuntu5", "amd64", "Slurm central management daemon"}, {"slurm-client", "23.11.4-1.2ubuntu5", "amd64", "Slurm client side commands"}},
		files: "-- /var/spool/slurmctld/hash.0/ --\n-- /var/log/slurm/ --\n"},
	{services: "slurmdbd", user: "slurm", args: "/usr/sbin/slurmdbd", unit: "slurmdbd", desc: "Slurm DBD accounting daemon", pkgs: []Package{{"slurmdbd", "23.11.4-1.2ubuntu5", "amd64", "Secure enterprise-wide interface to a database for Slurm"}},
		files: "-- /etc/slurm/slurmdbd.conf --\nAuthType=auth/munge\nDbdHost={host}\nSlurmUser=slurm\nLogFile=/var/log/slurm/slurmdbd.log\nPidFile=/run/slurmdbd.pid\nStorageType=accounting_storage/mysql\nStorageHost=localhost\nStorageUser=slurm\nStoragePass={slurmdb}\nStorageLoc=slurm_acct_db\n"},
	{services: "mlflow", user: "mlflow", args: python + "mlflow server --host 0.0.0.0 --port %d --backend-store-uri postgresql://mlflow@localhost/mlflow --artifacts-destination s3://{artifacts}", unit: "mlflow", desc: "MLflow tracking server", account: account{"mlflow", 138, "/var/lib/mlflow", ""}, own: true,
		files: "-- /opt/mlflow/.env --\nPGPASSWORD={dbpassword}\nMLFLOW_S3_ENDPOINT_URL=http://{storage}:9000\nAWS_ACCESS_KEY_ID={s3id}\nAWS_SECRET_ACCESS_KEY={s3secret}\n-- /var/lib/mlflow/ --\n"},
	{services: "gitlab", user: "root", args: "runsvdir -P /opt/gitlab/service log: ....................................................................................................................................................................................................................................................................................................", unit: "gitlab-runsvdir", desc: "GitLab Runit supervision process", exec: "/opt/gitlab/embedded/bin/runsvdir-start", account: account{"git", 139, "/var/opt/gitlab", ""},
		pkgs:  []Package{{"gitlab-ce", "{gitlab}-ce.0", "amd64", "GitLab Community Edition (including NGINX, Postgres, Redis)"}},
		files: "-- /etc/gitlab/gitlab.rb --\nexternal_url 'https://git.{domain}'\n\ngitlab_rails['gitlab_shell_ssh_port'] = 22\ngitlab_rails['backup_path'] = \"/var/opt/gitlab/backups\"\nregistry['enable'] = false\nprometheus_monitoring['enable'] = false\n-- /var/opt/gitlab/git-data/repositories/@hashed/ --\n-- /var/opt/gitlab/backups/ --\n-- /var/opt/gitlab/gitlab-rails/VERSION --\n{gitlab}\n-- /var/log/gitlab/gitlab-rails/ --\n-- /var/log/gitlab/nginx/ --\n"},
}

// table is where a machine's daemons come from: those of its role first.
func table(m *identity.Machine) []daemon {
	if m.Role == "" {
		return daemons
	}
	l := slices.Clone(ours)
	for _, d := range daemons {
		if !slices.ContainsFunc(ours, func(x daemon) bool { return x.services == d.services }) {
			l = append(l, d)
		}
	}
	return l
}

// inRole are the words that only the tables of the machines with a role have.
func inRole(m *identity.Machine) []string {
	b := Bait(m)
	var etab strings.Builder
	for _, e := range Exports(m) {
		for _, n := range e.To {
			etab.WriteString(e.Path + "\t" + n.String() + "(" + e.Options + ")\n")
		}
	}
	return []string{"{etab}", etab.String(), "{slurmdb}", SlurmDB(m), "{dbpassword}", b.DBPassword, "{s3id}", b.S3ID, "{s3secret}", b.S3Secret, "{storage}", m.Story.Host("storage"), "{artifacts}", m.Story.Name(story.Bucket, "experiments"), "{gitlab}", GitLabVersion(m)}
}

// SlurmDB is the password of the scheduler's accounting database.
func SlurmDB(m *identity.Machine) string { return Token(m.Seed, "slurm/db", alnum, 18) }

// GitLabVersion is the release of GitLab on the git server.
func GitLabVersion(m *identity.Machine) string { return m.Story.Release("gitlab").Version }

// gitlabParts are the processes of the omnibus package below runsvdir.
var gitlabParts = []child{
	{"nginx: master process /opt/gitlab/embedded/sbin/nginx -p /var/opt/gitlab/nginx", "root", "Ss", 21400, 9120, 0.001},
	{"nginx: worker process", "gitlab-www", "S", 22100, 11830, 0.05},
	{"/opt/gitlab/embedded/bin/gitaly serve /var/opt/gitlab/gitaly/config.toml", "git", "Ssl", 1982100, 74120, 0.3},
	{"/opt/gitlab/embedded/bin/gitlab-workhorse -listenNetwork unix -listenUmask 0 -listenAddr /var/opt/gitlab/gitlab-workhorse/sockets/socket -authBackend http://localhost:8080", "git", "Ssl", 1301200, 41208, 0.2},
	{"/opt/gitlab/embedded/bin/redis-server unixsocket:/var/opt/gitlab/redis/redis.socket", "gitlab-redis", "Ssl", 78120, 20480, 0.4},
	{"/opt/gitlab/embedded/bin/postgres -D /var/opt/gitlab/postgresql/data", "gitlab-psql", "Ss", 4312040, 131072, 0.05},
	{"puma: cluster worker 0: 612 [gitlab-puma-worker]", "git", "Sl", 1861200, 1012480, 1.6},
	{"puma: cluster worker 1: 612 [gitlab-puma-worker]", "git", "Sl", 1859120, 998400, 1.4},
	{"sidekiq 7.3.9 queues:default,mailers [0 of 20 busy]", "git", "Ssl", 2210480, 1302528, 2.2},
}
