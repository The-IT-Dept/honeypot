package sqldb

import (
	"math"
	"time"

	"github.com/the-it-dept/honeypot/internal/world"
)

// proxy is what LiteLLM keeps of its keys and users, with the names that Prisma gives them. The keys are hashes, as it
// has them itself, and its API lists the same.
func (g *maker) proxy() []*Table {
	const stamps = ", created_at timestamp(3) without time zone=CURRENT_TIMESTAMP, updated_at timestamp(3) without time zone=CURRENT_TIMESTAMP"
	keys := g.table("LiteLLM_VerificationToken", "token text*, key_name text, key_alias text, spend double precision!=0.0, expires timestamp(3) without time zone, user_id text, team_id text, max_budget double precision, blocked boolean"+stamps)
	users := g.table("LiteLLM_UserTable", "user_id text*, user_alias text, team_id text, password text, max_budget double precision, spend double precision!=0.0, user_email text, user_role text"+stamps)
	config := g.table("LiteLLM_Config", "param_name text*, param_value jsonb")
	creds := g.table("LiteLLM_CredentialsTable", "credential_id text*, credential_name text!, credential_values jsonb!, credential_info jsonb, created_by text!, updated_by text!"+stamps)
	models := g.table("LiteLLM_ProxyModelTable", "model_id text*, model_name text!, litellm_params jsonb!, model_info jsonb, created_by text!, updated_by text!"+stamps)
	spent := g.table("LiteLLM_SpendLogs", "request_id text*, call_type text!, api_key text!='', spend double precision!=0.0, total_tokens integer!=0, prompt_tokens integer!=0, completion_tokens integer!=0, startTime timestamp(3) without time zone!, endTime timestamp(3) without time zone!, model text!='', user text=''")
	teams := g.table("LiteLLM_TeamTable", "team_id text*, team_alias text, admins text[], members text[], max_budget double precision, spend double precision!=0.0, blocked boolean!=false"+stamps)
	at := g.m.Front().Installed.Add(50 * time.Hour).UTC()
	g.row(users, "default_user_id", nil, nil, nil, nil, world.ProxySpent(g.m), nil, "proxy_admin", at, at)
	for i, share := range []float64{0.31, 0.54} {
		who := world.Staff(g.m)[i+1]
		r := g.dice("litellm", i)
		at := at.Add(time.Duration(i+1) * 31 * time.Hour)
		g.row(keys, world.ProxyKey(g.m, i+1), "sk-..."+r.Letters(4, Base62), who, math.Round(share*100*world.ProxySpent(g.m))/100, nil, "default_user_id", nil, nil, nil, at, at)
	}
	return []*Table{config, creds, models, spent, teams, users, keys}
}
