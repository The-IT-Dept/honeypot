package ssh

import (
	"fmt"
	"strings"
	"testing"

	gossh "golang.org/x/crypto/ssh"

	"github.com/the-it-dept/honeypot/internal/event"
)

// A key lets somebody in when he has signed with it: the log says so then, and not when he asks whether it would do.
func TestAKeyIsAcceptedWhenItHasSigned(t *testing.T) {
	good := oddKey(0)
	for _, x := range []struct {
		name string
		do   func(o *odd)
		want []string
	}{
		{"only asked", func(o *odd) { o.send(ask("root", good)); o.want(60) }, []string{"key false it only asked whether the key would do"}},
		{"asked and signed", func(o *odd) { o.send(ask("root", good)); o.want(60); o.send(o.signed("root", good, false)); o.want(52) }, []string{"key true"}},
		{"signed at once", func(o *odd) { o.send(o.signed("root", good, false)); o.want(52) }, []string{"key true"}},
		{"signed wrongly", func(o *odd) { o.send(o.signed("root", good, true)); o.want(51) }, []string{"key false the signature was wrong"}},
		{"wrongly and then right", func(o *odd) {
			o.send(o.signed("root", good, true))
			o.want(51)
			o.send(o.signed("root", good, false))
			o.want(52)
		}, []string{"key false the signature was wrong", "key true"}},
		{"asked, and then a password", func(o *odd) {
			o.send(ask("root", good))
			o.want(60)
			o.send(passwordOf("root", oddPassword))
			o.want(52)
		},
			[]string{"key false it only asked whether the key would do", "password true"}},
		{"asked, a wrong password, and then signed", func(o *odd) {
			o.send(ask("root", good))
			o.want(60)
			o.send(passwordOf("root", "wrong-1"))
			o.want(51)
			o.send(o.signed("root", good, false))
			o.want(52)
		},
			[]string{"key false it only asked whether the key would do", "password false", "key true"}},
		{"a key that would not do", func(o *odd) { o.send(ask("root", oddKey(1))); o.want(51) }, []string{"key false"}},
	} {
		t.Run(x.name, func(t *testing.T) {
			c, log, done := serve(t, oddMachine(t), nil)
			o := newOdd(t, c)
			o.exchange("").service()
			x.do(o)
			_ = c.Close()
			done()
			var got []string
			for _, e := range log.Events(event.Login) {
				how := "password"
				if e.Key != "" {
					how = "key"
				}
				why, _ := e.Data["outcome"].(string)
				got = append(got, strings.TrimSpace(fmt.Sprint(how, " ", e.Data["accepted"], " ", why)))
				if how == "key" && e.Key != gossh.FingerprintSHA256(good.PublicKey()) && x.name != "a key that would not do" {
					t.Errorf("the key is not there: %+v", e)
				}
			}
			if strings.Join(got, "; ") != strings.Join(x.want, "; ") {
				t.Errorf("got %q, want %q", got, x.want)
			}
		})
	}
}

// Whom we cut off for what he sent, and why. A client that only leaves is not one.
func TestFaultsAreRecorded(t *testing.T) {
	for _, x := range []struct {
		name, want string
		do         func(o *odd)
	}{
		{"nothing in common", "no common algorithm for", func(o *odd) {
			o.greet().want(20)
			o.send(kexInit([]string{"nothing", "ssh-ed25519", "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256", "none", "none", "", ""}, 0))
		}},
		{"a request that is cut short", "parse error in message type 50 publickey", func(o *odd) {
			o.exchange("").service()
			o.send(request("root", "ssh-connection", "publickey", []byte{0}, str("ssh-ed25519")))
		}},
		{"another host key", "login bound to another host key publickey-hostbound-v00@openssh.com", func(o *odd) {
			o.exchange("").service()
			o.send(request("root", "ssh-connection", "publickey-hostbound-v00@openssh.com", []byte{0}, str("ssh-ed25519", string(oddKey(0).PublicKey().Marshal()), "junk")))
		}},
		{"it left", "", func(o *odd) { o.exchange("").service(); _ = o.nc.Close() }},
		{"it said good-bye", "", func(o *odd) { o.exchange("").service(); o.send(msg(1, num(11), str("bye", ""))); _ = o.nc.Close() }},
		{"it got in", "", func(o *odd) { o.login(); _ = o.nc.Close() }},
	} {
		t.Run(x.name, func(t *testing.T) {
			c, log, done := serve(t, oddMachine(t), nil)
			o := newOdd(t, c)
			x.do(o)
			if x.want != "" {
				o.see("the end")
			}
			_ = c.Close()
			done()
			got := ""
			for _, e := range log.Events(Fault) {
				method, _ := e.Data["method"].(string)
				got += fmt.Sprint(e.Data["why"], " ", method)
				if e.Client != oddVersion {
					t.Errorf("%+v", e)
				}
			}
			if !strings.HasPrefix(got, x.want) || x.want == "" && got != "" {
				t.Errorf("got %q, want %q", got, x.want)
			}
		})
	}
}
