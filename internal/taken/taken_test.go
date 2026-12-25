package taken

import (
	"net/netip"
	"testing"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
)

func TestOneRecordForAFile(t *testing.T) {
	var late []event.Event
	now := time.Unix(1700000000, 0)
	l := New(func(e event.Event) { late = append(late, e) })
	l.Now = func() time.Time { return now }
	at := func(session string) event.Event {
		return event.Event{Session: session, SrcIP: netip.MustParseAddr("192.0.2.9")}
	}
	const size, piece = 41 << 30, 8 << 20
	var got []event.Event
	take := func(session string, p Part) {
		if e, ok := l.Took(at(session), p); ok {
			got = append(got, e)
		}
	}
	// Sixteen connections take the first ten gigabytes in pieces that overtake one another.
	for i := range int64(10 << 30 / piece) {
		take("s"+string(rune('a'+i%16)), Part{Path: "/raid/ckpt/run-1/step-2/model.pt", Size: size, Off: (i ^ 5) * piece, N: piece, How: "dd", Mark: 1})
		now = now.Add(10 * time.Millisecond)
	}
	if len(got) != 3 || got[0].Data["state"] != "begun" || got[2].Data["state"] != "going on" || got[2].Data["connections"] != 16 || got[2].Data["what"] != "the checkpoint run-1/step-2" || got[2].Size != size {
		t.Errorf("%d events: %+v", len(got), got)
	}
	now = now.Add(time.Hour)
	l.sweep()
	l.sweep()
	if len(late) != 1 || late[0].Data["state"] != "stopped" || late[0].Data["sent"] != int64(10<<30) || late[0].Duration < 12 {
		t.Errorf("at the end %+v", late)
	}
	got = nil
	take("x", Part{Path: "/home/u/.env", Size: 300, N: 300, How: "cat"})
	take("x", Part{Path: "/etc/hostname", Size: 10, N: 10, How: "cat"})
	take("x", Part{Path: "/home/u/.env", Size: 300, N: 300, How: "cat"})
	if len(got) != 1 || got[0].Data["state"] != "whole" || got[0].Data["precious"] != true {
		t.Errorf("small files: %+v", got)
	}
	got = nil
	take("x", Part{Path: "/tmp/passwords.txt", Size: 300, N: 300, How: "cat", Own: true})
	if len(got) != 1 || got[0].Data["precious"] != nil || got[0].Data["own"] != true {
		t.Errorf("a file of their own: %+v", got)
	} else if s, _ := Of(&got[0]); s.String() != "all 300 bytes of their own /tmp/passwords.txt, by cat" {
		t.Error(s)
	}
	l.timer.Stop()
}

func TestPrecious(t *testing.T) {
	for p, want := range map[string]bool{"/root/.ssh/id_ed25519": true, "/root/.ssh/id_ed25519.pub": false, "/home/a/pretrain/.env": true, "/opt/backup/db-2026.sql.gz": true, "/etc/shadow": true,
		"/raid/models/x/tokenizer.json": false, "/raid/models/x/special_tokens_map.json": false, "/raid/data/x/shard_0001.bin": false, "/root/.kube/config": true, "/home/a/.aws/credentials": true, "/usr/bin/env": false, "/etc/passwd": false, "/var/lib/redis/dump.rdb": true, "/x/environment.yml": false,
		"/etc/ssl/certs/ca-certificates.pem": false, "/etc/ssl/certs/gpu01.pem": false, "/etc/nginx/fullchain.pem": false, "/etc/nginx/privkey.pem": true, "/home/a/client.pem": true,
		"/home/a/.ethereum/keystore/UTC--2023-01-02T03-04-05.678901234Z--00": true, "/home/a/.config/solana/id.json": true, "/home/a/.bitcoin/wallets/cold/wallet.dat": true, "/var/lib/monero/wallets/main.keys": true, "/raid/geth/geth/chaindata/8200001.sst": false} {
		if Precious(p) != want {
			t.Error(p, !want)
		}
	}
}

func TestSpans(t *testing.T) {
	f := &file{}
	for i := range int64(1000) {
		f.add(span{i * 10, i*10 + 5})
	}
	if len(f.got) > maxSpans {
		t.Error(len(f.got))
	}
	f.add(span{0, 10000})
	if f.have() != 10000 || len(f.got) != 1 {
		t.Error(f.got)
	}
}
