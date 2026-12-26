package world

import (
	"io/fs"
	"path"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

// Senders are the keys that messages and invoices go out with. Whoever steals keys looks for these first, since they send
// to many or are money, and tries them at once: package loot has the accounts that they open.
type Senders struct {
	Slack, Channel              string // the bot's token, and where it writes
	TwilioSID, TwilioToken      string
	From, OnCall                string // telephone numbers
	SendGrid, Mail, To          string
	Stripe                      string // of the account's test mode
	SlackTeam, SlackBot, SlackU string // numbers of the workspace and of the bot in it
}

func init() {
	bait.Register(func(m *identity.Machine) []bait.Item {
		s := SendersOf(m)
		return []bait.Item{{Name: "Slack bot token", Value: s.Slack}, {Name: "Twilio auth token", Value: s.TwilioToken}, {Name: "SendGrid key", Value: s.SendGrid}, {Name: "Stripe test key", Value: s.Stripe}}
	})
}

// SendersOf are those of an install.
func SendersOf(m *identity.Machine) Senders {
	m = m.Front()
	k := func(name string, n int) string { return Token(m.Seed, "senders/"+name, alnum, n) }
	upper := func(name string, n int) string {
		return Token(m.Seed, "senders/"+name, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789", n)
	}
	number := func(name, tens string) string { // of those that are kept for stories
		return "+1" + m.Seed.Pick("senders/area/"+name, "202", "206", "312", "415", "512", "617", "646", "720") + "55501" + m.Seed.Pick("senders/tens/"+name, strings.Split(tens, "")...) + m.Seed.Digits("senders/"+name, 1)
	}
	return Senders{
		Slack:   "xox" + "b-" + "4" + m.Seed.Digits("senders/slack/1", 12) + "-" + "7" + m.Seed.Digits("senders/slack/2", 12) + "-" + k("slack", 24),
		Channel: "#" + m.Pick("senders/channel", "gpu-alerts", "infra-alerts", "cluster-ops", "ops", "oncall", "hpc-alerts", "ml-infra"), SlackTeam: "T0" + upper("team", 9), SlackBot: "B0" + upper("bot", 9), SlackU: "U0" + upper("user", 9),
		TwilioSID: "A" + "C" + m.Seed.Hex("senders/twilio/sid", 32), TwilioToken: m.Seed.Hex("senders/twilio/token", 32), From: number("from", "01234"), OnCall: number("oncall", "56789"),
		SendGrid: "S" + "G." + k("sendgrid", 22) + "." + k("sendgrid/2", 43), Mail: m.Pick("senders/mail", "alerts", "noreply", "gpu", "cluster", "ops") + "@" + m.Domain, To: m.Pick("senders/to", "infra", "platform", "ops", "ml-infra", "research-it") + "@" + m.Domain,
		Stripe: "sk_" + "test_" + "51" + k("stripe/account", 14) + k("stripe", 83),
	}
}

// NotifyFiles are the script that tells people what is wrong with the machine, and its settings.
func NotifyFiles(m *identity.Machine) (script, env string) {
	base := path.Join(path.Dir(placesOf(m).Health), m.Pick("senders/script", "notify", "alert", "page", "tell-ops", "send-alert", "oncall"))
	return base + ".sh", base + m.Pick("senders/env", ".env", ".conf", ".env")
}

// billing is the directory, in the home of the one who has it, of what the bills are made with.
func billing(m *identity.Machine) string {
	return m.Pick("senders/usage", "usage", "billing", "chargeback", "gpu-hours", "credits", "cost-report")
}

// notify puts them there, and with whoever writes the bills for the hours on the GPUs what those are made with.
func (b *builder) notify(put func(name string, mode fs.FileMode, at time.Time, data string)) {
	t, m, at := b.t, b.m, b.m.Installed
	s := SendersOf(m)
	script, env := NotifyFiles(m)
	blocks := []string{
		"SLACK_BOT_TOKEN=" + s.Slack + "\nSLACK_CHANNEL=" + s.Channel + "\n",
		"TWILIO_ACCOUNT_SID=" + s.TwilioSID + "\nTWILIO_AUTH_TOKEN=" + s.TwilioToken + "\nTWILIO_FROM=" + s.From + "\nONCALL=" + s.OnCall + "\n",
		"SENDGRID_API_KEY=" + s.SendGrid + "\nMAIL_FROM=" + s.Mail + "\nMAIL_TO=" + s.To + "\n",
	}
	m.Seed.Rand("senders/blocks").Shuffle(len(blocks), func(i, j int) { blocks[i], blocks[j] = blocks[j], blocks[i] })
	t.File(env, 0o600, at, strings.Join(blocks, m.Pick("senders/between", "", "\n", "# --\n")))
	t.File(script, 0o755, at, oneOf(m, "#!/bin/bash\n# ‹Tell the team.|Post to Slack, and text whoever is on call at night.|usage: "+path.Base(script)+" what happened|Slack by day, SMS too by night.›\nset -‹eu|euo pipefail|e›\n‹.|source› "+env+"\n‹msg|text|what›=\"$(‹hostname -s|hostname|uname -n›): $*\"\n"+
		"curl -‹fsS -m 10|sS -m 5|fsS -m 15› -H \"Authorization: Bearer $SLACK_BOT_TOKEN\" -d \"channel=$SLACK_CHANNEL\" --data-urlencode \"text=$‹msg|text|what›\" https://slack.com/api/chat.postMessage >/dev/null\n"+
		"h=$(date +%H)\nif [ \"$h\" -ge ‹22|21|23› ] || [ \"$h\" -lt ‹07|06|08› ]; then\n  curl -‹fsS -m 10|sS -m 5|fsS -m 15› -u \"$TWILIO_ACCOUNT_SID:$TWILIO_AUTH_TOKEN\" --data-urlencode \"From=$TWILIO_FROM\" --data-urlencode \"To=$ONCALL\" --data-urlencode \"Body=$‹msg|text|what›\" \"https://api.twilio.com/2010-04-01/Accounts/$TWILIO_ACCOUNT_SID/Messages.json\" >/dev/null\nfi\n"))

	dir := billing(m)
	put(dir+"/.env", 0o600, at, "STRIPE_SECRET_KEY="+s.Stripe+"\n"+oneOf(m, "‹STRIPE_CURRENCY=usd|CURRENCY=usd|DRY_RUN=1|PRICE_PER_HOUR=2.10|MONTH_CLOSE=1›")+"\nSENDGRID_API_KEY="+s.SendGrid+"\nREPORT_FROM="+s.Mail+"\nREPORT_TO="+m.Pick("senders/finance", "finance", "accounts", "billing")+"@"+m.Domain+"\n")
	project := m.Story.Names(story.Experiment, 1)[0]
	put(dir+"/invoice.py", 0o644, at, oneOf(m, "\"\"\"‹Draft invoices for GPU hours, from sacct.|One draft invoice for each outside project, monthly.|GPU hours to Stripe drafts.› ‹Test mode until finance signs it off.|Still in test mode.|Nothing real is charged yet.›\"\"\"\nimport collections\nimport os\nimport subprocess\nimport sys\n\nimport requests\n\n‹RATE|PRICE|CENTS› = ‹210|185|240|275›  # cents an hour\nAPI = \"https://api.stripe.com/v1\"\nauth = (os.environ[\"STRIPE_SECRET_KEY\"], \"\")\n\n\ndef hours(since):\n    out = subprocess.run([\"sacct\", \"-aXnP\", \"-S\", since, \"-o\", \"account,elapsedraw,alloctres\"],\n                         capture_output=True, text=True).stdout\n    total = collections.Counter()\n    for line in out.splitlines():\n        account, secs, tres = line.split(\"|\")\n        gpus = [t.split(\"=\")[1] for t in tres.split(\",\") if t.startswith(\"gres/gpu=\")]\n        if gpus:\n            total[account] += int(secs) * int(gpus[0]) / 3600\n    return total\n\n\n"+
		"for account, n in hours(sys.argv[1]).items():\n    r = requests.post(API + \"/invoiceitems\", auth=auth, timeout=20, data={\n        \"customer\": os.environ.get(\"CUSTOMER_\" + account.upper(), \"\"), \"currency\": \"usd\",\n        \"amount\": round(n * ‹RATE|PRICE|CENTS›), \"description\": f\"{account}: {n:.0f} GPU hours\"})\n    print(account, round(n), r.status_code)\n"))
	put(dir+"/README", 0o644, at, own(m, "Run `python3 invoice.py YYYY-MM-01` ‹after the first of the month|once a month|when finance asks›, with .env loaded. Ask ‹"+Staff(m)[0]+"|"+Staff(m)[1]+"› about "+project+", which ‹is not billed|has its own rate|pays by the node›.\n"))
}
