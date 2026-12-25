package bmc

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/event"
	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

// orders are the kinds of reset in Redfish, and what the server is told for each.
var orders = map[string]string{"On": bmc.On, "ForceOn": bmc.On, "PushPowerButton": bmc.Soft, "ForceOff": bmc.Off, "GracefulShutdown": bmc.Soft, "ForceRestart": bmc.Reset, "GracefulRestart": bmc.Reset, "PowerCycle": bmc.Cycle, "Nmi": ""}

// acts is a request that changes something.
func (r *request) acts(p []string) {
	at := "/" + strings.Join(p, "/")
	if !r.admin() && p[0] != "SessionService" {
		r.fail(403, "InsufficientPrivilege", "There are insufficient privileges for the account or credentials associated with the current session to perform the requested operation.", "Either abandon the operation or change the associated access rights and resubmit the request if the operation failed.")
		return
	}
	last := p[len(p)-1]
	switch {
	case r.Method == http.MethodPost && len(p) > 2 && p[len(p)-2] == "Actions" || slices.Contains(p, "Oem"):
		r.action(p, last)
	case p[0] == "AccountService" && len(p) > 1 && p[1] == "Accounts", p[0] == "Managers" && len(p) > 2 && p[2] == "Accounts":
		r.accounts(p[slices.Index(p, "Accounts")+1:])
	case p[0] == "SessionService" && len(p) == 3 && r.Method == http.MethodDelete:
		if !r.c.Leave(p[2]) {
			r.absent()
			return
		}
		r.done()
	case p[0] == "UpdateService":
		r.updates(p)
	case p[0] == "EventService" && len(p) > 1 && p[1] == "Subscriptions":
		r.subscribes(p[2:])
	case r.resource(p) == nil && last != "SD" && last != "Settings":
		r.absent()
	case r.Method == http.MethodPatch || r.Method == http.MethodPut:
		r.sets(p, at)
	default:
		r.W.Set("Allow", allowed(p))
		r.fail(405, "OperationNotAllowed", "The HTTP method is not allowed on this resource.", "None")
	}
}

func (r *request) action(p []string, name string) {
	in := r.In()
	kind := web.Str(in, "ResetType")
	switch {
	case name == "ComputerSystem.Reset" || name == "Chassis.Reset" || name == "ComputerSystem.PowerCycle":
		order, known := orders[kind]
		if kind == "" && name == "ComputerSystem.PowerCycle" {
			order, known = bmc.Cycle, true
		}
		if !known {
			r.fail(400, "ActionParameterValueNotInList", "The value "+event.Cut(kind, 100)+" for the property ResetType is not in the list of acceptable values.", "Choose a value from the enumeration list that the implementation can support and resubmit the request if the operation failed.", event.Cut(kind, 100), "ResetType")
			return
		}
		if on := r.c.Powered(); order != "" && on == (order == bmc.On) {
			r.fail(409, "ActionNotSupported", "The action ComputerSystem.Reset is not supported by the resource.", "The action supplied cannot be resubmitted to the implementation. Perhaps the action was invalid, the wrong resource was the target or the implementation documentation may be of assistance.", "ComputerSystem.Reset")
			return
		}
		r.done()
		if order != "" {
			r.power(order)
		}
	case name == "Manager.Reset":
		r.took("reset the BMC", "type", kind)
		r.restart()
		r.done()
	case name == "Manager.ResetToDefaults" || name == "iLO.ResetToFactoryDefaults":
		r.took("reset the BMC to its defaults")
		r.c.Change(func(s *bmc.State) { *s = bmc.State{Log: s.Log, Last: s.Last, Reset: r.Now.Unix()} })
		r.done()
	case name == "LogService.ClearLog":
		r.took("clear the event log")
		r.c.Change(func(s *bmc.State) { s.Log, s.Cleared = nil, r.Now.Unix() })
		r.done()
	case name == "VirtualMedia.InsertMedia" || name == "HpiLOVirtualMedia.InsertVirtualMedia":
		slot := p[slices.Index(p, "VirtualMedia")+1]
		m := bmc.Media{Image: web.Str(in, "Image"), User: web.Str(in, "UserName"), Protocol: web.Str(in, "TransferProtocolType")}
		if !slices.Contains(r.h.slots(), slot) {
			r.absent()
			return
		}
		if m.Image == "" {
			r.fail(400, "ActionParameterMissing", "The action VirtualMedia.InsertMedia requires the parameter Image to be present in the request body.", "Supply the action with the required parameter in the request body when the request is resubmitted.", "VirtualMedia.InsertMedia", "Image")
			return
		}
		id := r.inserts(slot, m)
		if r.h.u.Make == bmc.NVIDIA {
			r.started(id)
			return
		}
		r.done()
	case name == "VirtualMedia.EjectMedia" || name == "HpiLOVirtualMedia.EjectVirtualMedia":
		slot := p[slices.Index(p, "VirtualMedia")+1]
		if !slices.Contains(r.h.slots(), slot) {
			r.absent()
			return
		}
		r.ejects(slot)
		r.done()
	case name == "AMIVirtualMedia.EnableRMedia" || name == "AMIVirtualMedia.ConfigureCDInstance":
		state := web.Str(in, "RMediaState")
		r.took("virtual media "+state, "body", in)
		r.c.Change(func(s *bmc.State) { s.Mark("rmedia", state) })
		text := "The Remote Media will be " + map[bool]string{true: "disabled", false: "enabled"}[state == "Disable"] + " in a few seconds."
		r.JSON(200, object{"error", object{"@Message.ExtendedInfo", list{object{"@odata.type", "#Message.v1_0_8.Message", "Message", text, "MessageArgs", list{}, "MessageId", "Ami.1.0.DelayInActionCompletion", "Resolution", "Wait for the action to complete.", "Severity", "Warning"}}, "code", "Ami.1.0.DelayInActionCompletion", "message", text}})
	case name == "NvidiaManager.BackupConfig" || name == "EID_674_Manager.ExportSystemConfiguration":
		r.took("export the configuration", "body", in)
		r.started(r.c.Begin("Export Configuration", 25*time.Second, ""))
	case name == "NvidiaManager.RestoreConfig" || name == "NvidiaManager.UploadAESKey" || name == "EID_674_Manager.ImportSystemConfiguration":
		text := web.Str(in, "ImportBuffer")
		r.took("import a configuration", "body", in, "config", event.Cut(text, 8000))
		r.started(r.c.Begin("Import Configuration", 40*time.Second, ""))
	case name == "UpdateService.SimpleUpdate" || name == "UpdateService.StartUpdate" || name == "UpdateService.HttpPushUri":
		r.updates(p)
	case name == "Bios.ResetBios" || name == "Bios.ChangePassword" || name == "UpdateService.GenerateSSHKeyPair":
		r.took(name, "body", in)
		r.done()
	case r.Method == http.MethodPost && len(p) > 2 && p[len(p)-2] == "Actions":
		r.took("action "+event.Cut(name, 100), "body", in)
		r.fail(400, "ActionNotSupported", "The action "+event.Cut(name, 100)+" is not supported by the resource.", "The action supplied cannot be resubmitted to the implementation. Perhaps the action was invalid, the wrong resource was the target or the implementation documentation may be of assistance.", event.Cut(name, 100))
	default:
		r.absent()
	}
}

// restart has the controller itself start again: whoever has logged in has to do so once more.
func (r *request) restart() {
	r.c.Change(func(s *bmc.State) { s.Sessions, s.Reset = nil, r.Now.Unix() })
}

// started answers with the task that something takes.
func (r *request) started(id int) {
	for _, t := range r.c.State().Tasks {
		if t.ID == id {
			at := root + "/TaskService/TaskMonitors/" + strconv.Itoa(id)
			r.W.Set("Location", at)
			r.JSON(202, r.task(t))
			return
		}
	}
	r.done()
}

func (r *request) accounts(p []string) {
	in := r.In()
	user, pass := web.Str(in, "UserName"), web.Str(in, "Password")
	role := web.Str(in, "RoleId")
	if role == "" && r.h.u.Make == bmc.HPE { // which has a flag for each thing that somebody may do
		role = map[bool]string{true: "Administrator", false: "ReadOnly"}[web.Bool(in, "Oem", "Hp", "Privileges", "UserConfigPriv") || web.Bool(in, "Oem", "Hpe", "Privileges", "UserConfigPriv")]
	}
	if role != "" && !slices.ContainsFunc(roles, func(x position) bool { return x.name == role }) && r.Method != http.MethodDelete {
		role = event.Cut(role, 100)
		r.fail(400, "PropertyValueNotInList", "The value "+role+" for the property RoleId is not in the list of acceptable values.", "Choose a value from the enumeration list that the implementation can support and resubmit the request if the operation failed.", role, "RoleId")
		return
	}
	missing := func(what string) {
		r.fail(400, "PropertyMissing", "The property "+what+" is a required property and must be included in the request.", "Ensure that the property is in the request body and has a valid value and resubmit the request if the operation failed.", what)
	}
	if len(p) == 0 {
		switch {
		case r.Method != http.MethodPost:
			r.fail(405, "OperationNotAllowed", "The HTTP method is not allowed on this resource.", "None")
		case user == "":
			missing("UserName")
		case pass == "":
			missing("Password")
		default:
			id := r.c.AddUser(user, pass, or(role, "ReadOnly"))
			r.changed(map[bool]string{true: "add", false: "add, refused"}[id > 0], user, pass, or(role, "ReadOnly"))
			if id == 0 {
				r.fail(400, "ResourceAlreadyExists", "The requested resource of type ManagerAccount with the property UserName with the value "+event.Cut(user, 64)+" already exists.", "Do not repeat the create operation as the resource has already been created.", "ManagerAccount", "UserName", event.Cut(user, 64))
				return
			}
			u, _ := r.c.State().Find(user)
			r.W.Set("Location", root+"/AccountService/Accounts/"+strconv.Itoa(id))
			r.JSON(201, r.account(u))
		}
		return
	}
	id, _ := strconv.Atoi(p[0])
	i := slices.IndexFunc(r.c.State().Users, func(u bmc.User) bool { return u.ID == id })
	if i < 0 && (id < 1 || id > 16 || r.h.u.Make != bmc.Dell) { // whose places are all there, most of them empty
		r.absent()
		return
	}
	old := ""
	if i >= 0 {
		old = r.c.State().Users[i].Name
	}
	switch r.Method {
	case http.MethodDelete:
		r.changed("remove", old, "", "")
		r.c.DropUser(id)
		r.done()
	case http.MethodPatch, http.MethodPut:
		r.c.ChangeUser(id, func(u *bmc.User) {
			if user != "" {
				u.Name = user
			}
			if pass != "" {
				u.Pass, u.Set = pass, true
			}
			if role != "" {
				u.Role = role
			}
			if on, ok := web.At(in, "Enabled").(bool); ok {
				u.Off = !on
			}
		})
		r.changed("change", or(user, old), pass, role)
		r.done()
	default:
		r.fail(405, "OperationNotAllowed", "The HTTP method is not allowed on this resource.", "None")
	}
}

func or(s, d string) string {
	if s == "" {
		return d
	}
	return s
}

// updates takes a firmware, whatever is in it: what the makers check first, people have found ways round.
func (r *request) updates(p []string) {
	in := r.In()
	name := "firmware.bin"
	switch {
	case p[len(p)-1] == "UpdateService.SimpleUpdate":
		u := web.Str(in, "ImageURI")
		if u == "" {
			r.fail(400, "ActionParameterMissing", "The action UpdateService.SimpleUpdate requires the parameter ImageURI to be present in the request body.", "Supply the action with the required parameter in the request body when the request is resubmitted.", "UpdateService.SimpleUpdate", "ImageURI")
			return
		}
		r.fetches(u, "firmware update")
		r.started(r.c.Begin("Firmware Update", 4*time.Minute, "Firmware image could not be verified."))
		return
	case r.Method == http.MethodPatch:
		if v, ok := web.At(in, "HttpPushUriOptions", "ForceUpdate").(bool); ok {
			r.c.Change(func(s *bmc.State) { s.Mark("force", strconv.FormatBool(v)) })
		}
		r.took("update options", "body", in)
		r.done()
		return
	case r.Method != http.MethodPost || len(p) == 1:
		r.fail(405, "OperationNotAllowed", "The HTTP method is not allowed on this resource.", "None")
		return
	}
	fields, files := web.Multipart(r.Req)
	b := r.Body
	if len(files) > 0 {
		b = nil
		for _, f := range files {
			if len(f.Data) > len(b) {
				b, name = f.Data, f.Name
			}
		}
	}
	if len(b) == 0 {
		r.fail(400, "MissingOrMalformedPart", "The multipart request contains malformed parts or is missing required parts.", "Ensure all required parts are included in the multipart request.")
		return
	}
	r.flash(name, b)
	if len(fields) > 0 {
		r.took("update", "parameters", fields)
	}
	r.started(r.c.Begin("Firmware Update", 6*time.Minute, ""))
}

// fetches records that the controller was told to get something from elsewhere.
func (r *request) fetches(u, tool string) {
	r.gets(u, "", event.Event{Kind: event.Download, URL: event.Cut(u, 2048), Data: map[string]any{"tool": tool, "outcome": "not fetched", "bmc": r.h.u.Make}})
}

func (r *request) subscribes(p []string) {
	in := r.In()
	switch {
	case len(p) == 0 && r.Method == http.MethodPost:
		to := web.Str(in, "Destination")
		if to == "" {
			r.fail(400, "PropertyMissing", "The property Destination is a required property and must be included in the request.", "Ensure that the property is in the request body and has a valid value and resubmit the request if the operation failed.", "Destination")
			return
		}
		r.took("subscribe", "destination", event.Cut(to, 2048), "body", in)
		id := ""
		r.c.Change(func(s *bmc.State) { id = strconv.Itoa(s.Next()); s.Mark("subscription/"+id, to) })
		o := r.resource([]string{"EventService", "Subscriptions", id})
		if o == nil {
			r.fail(503, "SubscriptionLimitExceeded", "The event subscription failed due to the number of simultaneous subscriptions exceeding the limit of the implementation.", "Reduce the number of other subscriptions before trying to establish the event subscription.")
			return
		}
		r.W.Set("Location", root+"/EventService/Subscriptions/"+id)
		r.JSON(201, o)
	case len(p) == 1 && r.Method == http.MethodDelete && r.resource([]string{"EventService", "Subscriptions", p[0]}) != nil:
		r.c.Change(func(s *bmc.State) { delete(s.Marks, "subscription/"+p[0]) })
		r.done()
	default:
		r.absent()
	}
}

// sets keeps what somebody changes, where it can be seen again.
func (r *request) sets(p []string, at string) {
	in := r.In()
	if in == nil {
		r.fail(400, "MalformedJSON", "The request body submitted was malformed JSON and could not be parsed by the receiving service.", "Ensure that the request body is valid JSON and resubmit the request.")
		return
	}
	r.took("set "+at, "body", in)
	r.c.Change(func(s *bmc.State) {
		if b, ok := web.At(in, "Boot").(map[string]any); ok {
			if t := web.Str(b, "BootSourceOverrideTarget"); t != "" {
				s.Boot.Target = event.Cut(t, 40)
			}
			s.Boot.Enabled = event.Cut(or(web.Str(b, "BootSourceOverrideEnabled"), or(s.Boot.Enabled, "Once")), 40)
			s.Boot.Mode = event.Cut(or(web.Str(b, "BootSourceOverrideMode"), or(s.Boot.Mode, "UEFI")), 40)
			if l := web.Strs(b, "BootOrder"); len(l) > 0 && len(l) <= 32 {
				s.Order = nil
				for _, x := range l {
					s.Order = append(s.Order, event.Cut(x, 40))
				}
			}
		}
		for k, v := range asMap(web.At(in, "Attributes")) {
			s.Mark("bios/"+event.Cut(k, 80), text(v))
		}
		if v := web.Str(in, "AssetTag"); v != "" {
			s.Mark("AssetTag", v)
		}
		if v := web.Str(in, "IndicatorLED"); v != "" {
			s.Mark("led", v)
		}
		if p[len(p)-1] == "NetworkProtocol" {
			for k, v := range asMap(in) {
				if on, ok := web.At(v, "ProtocolEnabled").(bool); ok {
					s.Mark("protocol/"+event.Cut(k, 40), strconv.FormatBool(on))
				}
			}
		}
		if p[0] == "Managers" && slices.Contains(p, "VirtualMedia") && web.Str(in, "Image") == "" {
			delete(s.Media, p[len(p)-1])
		}
	})
	if v := web.Str(in, "Image"); v != "" && slices.Contains(p, "VirtualMedia") { // which is how iLO and XCC do it
		r.inserts(p[len(p)-1], bmc.Media{Image: v, User: web.Str(in, "UserName"), Protocol: web.Str(in, "TransferProtocolType")})
	}
	r.done()
}

func asMap(v any) map[string]any { m, _ := v.(map[string]any); return m }

func text(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return web.Compact.JSON(v)
}
