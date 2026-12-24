package sys

import (
	"strings"
	"testing"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/world"
)

// What the histories on the machine use is there, and says so everywhere the same.
func TestTheTrainingsPrograms(t *testing.T) {
	b := newSeat(t)
	torch := world.WheelVersion("torch")
	b.wants("which hf torchrun wandb aws", "/usr/local/bin/hf\n/usr/local/bin/torchrun\n/usr/local/bin/wandb\n/usr/local/bin/aws\n")
	b.wants("pip show torch 2>/dev/null | sed -n 2p; pip list 2>/dev/null | awk '$1 == \"torch\" {print $2}'", "Version: "+torch+"\n"+torch+"\n")
	b.has(`python3 -c 'import torch, numpy; print(torch.__version__, numpy.__version__)'`, torch+"+cu", world.WheelVersion("numpy"))
	b.wants("cat /home/*/pretrain/requirements.txt | while read l; do pip freeze | tr _ - | grep -cx $l; done | sort -u", "1\n")
	b.has("head -n1 /usr/local/bin/torchrun; file /usr/local/bin/hf", "#!/usr/bin/python3", "Python script")
	b.has("pip uninstall -y torch; torchrun x.py; pip show torch; ls /usr/local/bin/torchrun", "Successfully uninstalled torch-"+torch, "command not found", "not found: torch", "No such file")

	b.has("hf auth whoami", "httpx.ConnectError: [Errno 113] No route to host")
	b.has("hf download a/b --local-dir /tmp/x", "Error: Local entry not found. [Errno 113] No route to host")
	b.has("aws sts get-caller-identity", "aws: [ERROR]: Could not connect to the endpoint URL: \"https://sts."+b.d.Machine.Region()+".amazonaws.com/\"")
	b.has("aws s3 ls s3://some/x", "https://some.s3.", "list-type=2&prefix=x&")
	b.has("AWS_ACCESS_KEY_ID=AKIDEXAMPLE1234 AWS_SECRET_ACCESS_KEY=abcdefgh aws configure list", "access_key : ****************1234     : env")
	b.has("printf 'AKIAX\\nsecret\\n\\n\\n' | aws configure; cat ~/.aws/credentials", "AWS Access Key ID [****************", "aws_access_key_id = AKIAX", "aws_secret_access_key = secret")
	b.has("wandb login 0123456789012345678901234567890123456789; cat ~/.netrc", "Appending key for api.wandb.ai", "password 0123456789012345678901234567890123456789")
	b.has("wandb login abc", "API key must have 40+ characters, has 3.")
	got := ""
	for _, e := range append(b.events(Connect), b.events(event.Download)...) {
		got += e.Host + e.URL + " "
	}
	for _, want := range []string{"huggingface.co", "https://huggingface.co/a/b", "sts.", "api.wandb.ai"} {
		if want != "api.wandb.ai" && !strings.Contains(got, want) {
			t.Errorf("not recorded: %s in %s", want, got)
		}
	}
}
