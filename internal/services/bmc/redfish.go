package bmc

import (
	"fmt"
	"net/http"
	"net/netip"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
	"github.com/the-it-dept/honeypot/internal/world"
	"github.com/the-it-dept/honeypot/internal/world/bmc"
)

const root = "/redfish/v1"

type (
	object = web.O
	list   = web.A
)

func link(p string) object { return object{"@odata.id", root + in(p)} }

// in is a path as it stands in an address: Dell has a # in the names of its interfaces.
func in(p string) string { return strings.ReplaceAll(p, "#", "%23") }

func links(ps ...string) list {
	l := list{}
	for _, p := range ps {
		l = append(l, link(p))
	}
	return l
}

// of is a resource: what all have, and then its own. typ is "ComputerSystem.v1_11_0".
func (r *request) of(path, typ, id, name string, kv ...any) object {
	kind, _, _ := strings.Cut(typ, ".")
	o := object{"@odata.context", root + "/$metadata#" + kind + "." + kind}
	if r.h.u.Make == bmc.NVIDIA {
		o = append(o, "@odata.etag", r.etag(path))
	}
	return append(append(o, "@odata.id", root+in(path), "@odata.type", "#"+typ+"."+kind, "Id", id, "Name", name), kv...)
}

// etag changes when somebody changed something, and not before.
func (r *request) etag(path string) string {
	at := r.h.u.Booted(r.M).Unix() + int64(r.M.Seed.Int("etag"+path, 900))
	if s := r.c.State(); len(s.Log)+len(s.Tasks) > 0 || s.Last > 0 {
		at += int64(s.Last)
	}
	return `"` + strconv.FormatInt(at, 10) + `"`
}

func (r *request) collection(path, kind, name string, members ...string) object {
	o := object{"@odata.context", root + "/$metadata#" + kind + "Collection." + kind + "Collection"}
	if r.h.u.Make == bmc.NVIDIA {
		o = append(o, "@odata.etag", r.etag(path))
	}
	o = append(o, "@odata.id", root+path, "@odata.type", "#"+kind+"Collection."+kind+"Collection", "Description", "Collection of "+name, "Members")
	l := list{}
	for _, m := range members {
		l = append(l, link(path+"/"+m))
	}
	return append(o, l, "Members@odata.count", len(l), "Name", name)
}

func ok(state string) object { return object{"Health", "OK", "State", state} }

func (r *request) versions() { r.JSON(200, object{"v1", root + "/"}) }

func (r *request) redfish() {
	path := strings.Trim(strings.TrimPrefix(r.URL.Path, root), "/")
	p := strings.Split(path, "/")
	switch {
	case path == "":
		r.JSON(200, r.service())
		return
	case path == "$metadata":
		r.W.Send(200, "application/xml", metadata)
		return
	case path == "odata":
		l := list{}
		for _, n := range []string{"Service", "Systems", "Chassis", "Managers", "AccountService", "SessionService", "UpdateService", "EventService", "TaskService"} {
			at := "/" + n
			if n == "Service" {
				at = "/"
			}
			l = append(l, object{"kind", "Singleton", "name", n, "url", root + at})
		}
		r.JSON(200, object{"@odata.context", root + "/$metadata", "value", l})
		return
	case r.Method == http.MethodPost && (path == "SessionService/Sessions" || path == "SessionService/Sessions/Members"):
		r.session()
		return
	}
	if !r.knows() {
		if r.h.u.Make != bmc.HPE {
			r.W.Set("WWW-Authenticate", `Basic realm="`+r.h.dia.service+`"`)
		}
		r.fail(401, "NoValidSession", "There is no valid session established with the implementation.", "Establish a session before attempting any operations.")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		r.acts(p)
		return
	}
	o := r.resource(p)
	if o == nil {
		r.absent()
		return
	}
	if t, _ := o.Get("@odata.etag").(string); t != "" {
		r.W.Set("ETag", t)
	}
	r.W.Set("Allow", allowed(p))
	r.JSON(200, o)
}

func allowed(p []string) string {
	switch {
	case len(p) == 3 && p[1] == "Accounts", len(p) == 3 && p[1] == "Subscriptions", len(p) == 3 && p[1] == "Sessions":
		return "GET, HEAD, PATCH, DELETE"
	case len(p) == 2 && slices.Contains([]string{"Accounts", "Sessions", "Subscriptions"}, p[1]):
		return "GET, HEAD, POST"
	}
	return "GET, HEAD, PATCH"
}

// fail answers in the way of Redfish, with one message of the base registry.
func (r *request) fail(code int, id, message, remedy string, args ...any) {
	m := r.message(id, message, "Critical", remedy, args...)
	general := r.h.dia.messages + ".GeneralError"
	text := "A general error has occurred. See ExtendedInfo for more information."
	if r.h.u.Make == bmc.HPE {
		general, text = "iLO.0.10.ExtendedInfo", "See @Message.ExtendedInfo for more information."
		m = object{"MessageID", "Base.0.10." + id}
		if len(args) > 0 {
			m = append(m, "MessageArgs", args)
		}
	}
	if r.h.u.Make == bmc.NVIDIA {
		general, text = r.h.dia.messages+"."+id, message
	}
	r.JSON(code, object{"error", object{"@Message.ExtendedInfo", list{m}, "code", general, "message", text}})
}

func (r *request) message(id, message, severity, remedy string, args ...any) object {
	if args == nil {
		args = list{}
	}
	return object{"@odata.type", "#Message.v1_0_8.Message", "Message", message, "MessageArgs", args, "MessageId", r.h.dia.messages + "." + id, "Resolution", remedy, "Severity", severity}
}

func (r *request) absent() {
	r.fail(404, "ResourceMissingAtURI", "The resource at the URI "+r.URL.Path+" was not found.", "Place a valid resource at the URI or correct the URI and resubmit the request.", r.URL.Path)
}

// done is the answer to something that has no resource to show for it.
func (r *request) done() {
	switch r.h.u.Make {
	case bmc.HPE:
		r.JSON(200, object{"error", object{"@Message.ExtendedInfo", list{object{"MessageID", "Base.0.10.Success"}}, "code", "iLO.0.10.ExtendedInfo", "message", "See @Message.ExtendedInfo for more information."}})
	case bmc.Supermicro, bmc.Lenovo:
		r.JSON(200, object{"Success", object{"code", r.h.dia.messages + ".Success", "Message", "Successfully Completed Request."}})
	default:
		r.W.WriteHeader(204)
	}
}

func (r *request) service() object {
	u := r.h.u
	kind := map[string]string{bmc.HPE: "v1_0_0", bmc.Dell: "v1_0_2"}[u.Make]
	if u.Late() {
		kind = "v1_8_0"
	}
	o := r.of("/", "ServiceRoot."+kind, "RootService", "Root Service")
	o = o.Set("@odata.id", root)
	if u.Make != bmc.HPE && u.Make != bmc.Dell {
		o = o.Set("@odata.type", "#ServiceRoot.v1_5_2.ServiceRoot")
	}
	for _, n := range []string{"AccountService", "CertificateService", "Chassis", "EventService", "JsonSchemas", "Managers", "Registries", "SessionService", "Systems", "TaskService", "TelemetryService", "UpdateService"} {
		if at := "/" + n; n == "SessionService" || r.resource([]string{n}) != nil {
			o = append(o, map[bool]string{true: "Tasks", false: n}[n == "TaskService"], link(at))
		}
	}
	o = append(o, "Links", object{"Sessions", link("/SessionService/Sessions")}, "RedfishVersion", r.h.dia.version, "UUID", r.M.Seed.UUID(u.Site("service")))
	switch u.Make {
	case bmc.NVIDIA:
		o = append(o, "Product", "AMI Redfish Server", "ProtocolFeaturesSupported", object{"ExcerptQuery", true, "ExpandQuery", object{"ExpandAll", true, "Levels", true, "Links", true, "MaxLevels", 5, "NoLinks", true}, "FilterQuery", true, "SelectQuery", true}, "Vendor", "AMI")
	case bmc.Dell:
		o = append(o, "Oem", object{"Dell", object{"@odata.type", "#DellServiceRoot.v1_0_0.ServiceRootSummary", "IsBranded", 0, "ManagerMACAddress", u.MAC, "ServiceTag", u.Serial}})
	case bmc.HPE:
		o = append(o, "Oem", object{"Hp", object{"@odata.type", "#HpiLOServiceExt.1.0.0.HpiLOServiceExt", "Manager", list{object{"DefaultLanguage", "en", "FQDN", u.Hostname() + "." + r.M.Domain, "HostName", u.Hostname(), "ManagerFirmwareVersion", u.Firmware, "ManagerType", "iLO 4", "Status", object{"Health", "OK"}}}, "Sessions", object{"CertCommonName", u.Hostname() + "." + r.M.Domain, "CertificateLoginEnabled", false, "KerberosEnabled", false, "LDAPAuthLicenced", true, "LDAPEnabled", false, "LocalLoginEnabled", true, "LoginFailureDelay", 0, "LoginHint", object{"Hint", "POST to /Sessions to login using the following JSON object:", "HintPOSTData", object{"Password", "password", "UserName", "username"}}, "SecurityOverride", false, "ServerName", u.Host}}})
	case bmc.Supermicro:
		o = append(o, "Oem", object{"Supermicro", object{"DumpService", object{"@odata.id", root + "/Oem/Supermicro/DumpService"}}})
	}
	return o
}

// session is the login over Redfish.
func (r *request) session() {
	user, pass := web.Str(r.In(), "UserName"), web.Str(r.In(), "Password")
	if user == "" {
		r.fail(400, "PropertyMissing", "The property UserName is a required property and must be included in the request.", "Ensure that the property is in the request body and has a valid value and resubmit the request if the operation failed.", "UserName")
		return
	}
	if !r.login(user, pass, "redfish") {
		if r.h.u.Make == bmc.HPE {
			r.fail(400, "UnauthorizedLoginAttempt", "", "")
			return
		}
		r.fail(401, "InsufficientPrivilege", "There are insufficient privileges for the account or credentials associated with the current session to perform the requested operation.", "Either abandon the operation or change the associated access rights and resubmit the request if the operation failed.")
		return
	}
	id, token := web.RandomToken(8), web.RandomHex(16)
	r.enter(id, token)
	at := "/SessionService/Sessions/" + id
	r.W.Set("X-Auth-Token", token)
	r.W.Set("Location", root+at)
	r.JSON(201, r.of(at, "Session.v1_3_0", id, "User Session", "Description", "Manager User Session", "UserName", user))
}

const metadata = `<?xml version="1.0" encoding="UTF-8"?>
<edmx:Edmx xmlns:edmx="http://docs.oasis-open.org/odata/ns/edmx" Version="4.0">
  <edmx:Reference Uri="http://redfish.dmtf.org/schemas/v1/ServiceRoot_v1.xml">
    <edmx:Include Namespace="ServiceRoot"/>
  </edmx:Reference>
  <edmx:Reference Uri="http://redfish.dmtf.org/schemas/v1/ComputerSystem_v1.xml">
    <edmx:Include Namespace="ComputerSystem"/>
  </edmx:Reference>
  <edmx:DataServices>
    <Schema xmlns="http://docs.oasis-open.org/odata/ns/edm" Namespace="Service">
      <EntityContainer Name="Service" Extends="ServiceRoot.v1_5_2.ServiceContainer"/>
    </Schema>
  </edmx:DataServices>
</edmx:Edmx>
`

// slots are the drives that virtual media goes into.
func (h *host) slots() []string {
	switch h.u.Make {
	case bmc.NVIDIA:
		return []string{"CD1", "CD2", "CD3", "CD4"}
	case bmc.Dell:
		return []string{"RemovableDisk", "CD"}
	case bmc.HPE:
		return []string{"1", "2"}
	case bmc.Supermicro:
		return []string{"CD1"}
	}
	return []string{"EXT1", "EXT2", "Remote1", "Remote2"}
}

// parts is the firmware of the server.
func (r *request) parts() (l [][3]string) {
	u := r.h.u
	add := func(id, name, v string) { l = append(l, [3]string{id, name, v}) }
	v := func(what string, n int) string {
		return fmt.Sprintf("%02d.%02d", r.M.Seed.Int("fw/"+what, n)/10, r.M.Seed.Int("fw/"+what, n)%10)
	}
	switch u.Make {
	case bmc.NVIDIA:
		add("HostBMC_0", "Host BMC", u.Firmware)
		add("HostBIOS_0", "Host BIOS", u.BIOS)
		add("EROT_BMC_0", "BMC ERoT", "04.03")
		add("EROT_BIOS_0", "BIOS ERoT", "04.03")
		add("CPLDMID_0", "Midplane CPLD", "0.2.1.9")
		add("CPLDMB_0", "Motherboard CPLD", "0.2.1.9")
		n, sw := 6, "PCIeRetimer_"
		if world.B300(r.M) {
			n, sw = 12, "PCIeSwitch_"
		}
		for i := range n {
			add(fmt.Sprint("PSU_", i), fmt.Sprint("Power supply ", i), "0202.0201.0203")
		}
		add(sw+"0", "PCIe 0", "1.30.0")
		add(sw+"1", "PCIe 1", "1.30.0")
		add("HGX_0", "HGX tray", "HGX-22.10-1-rc80")
	case bmc.Dell:
		add("Installed-25227-"+u.Firmware, "Integrated Dell Remote Access Controller", u.Firmware)
		add("Installed-159-"+u.BIOS, "BIOS", u.BIOS)
		if !u.Late() {
			add("Installed-101560-25.5.5.0005", "PERC H730 Mini", "25.5.5.0005")
		}
	case bmc.HPE:
		add("SystemBMC", "iLO", u.Firmware+" pass "+v("ilo", 60)[3:])
		add("SystemRomActive", "System ROM", u.BIOS)
	case bmc.Supermicro:
		add("BMC", "BMC", u.Firmware)
		add("BIOS", "BIOS", u.BIOS)
	default:
		add("BMC-Primary", "BMC (Primary)", "CDI362B-"+u.Firmware)
		add("UEFI", "UEFI", "IVE154L-"+u.BIOS)
	}
	return l
}

func (r *request) media(slot string) object {
	at := "/Managers/" + r.h.dia.manager + "/VirtualMedia/" + slot
	m, in := r.c.State().Media[slot]
	var image, name, via any
	via, protocol := "NotConnected", any(nil)
	if in {
		image, name, via = m.Image, m.Image[strings.LastIndex(m.Image, "/")+1:], "URI"
		if m.Protocol != "" {
			protocol = m.Protocol
		}
	}
	kinds := list{"CD", "DVD"}
	if strings.Contains(slot, "Disk") || slot == "1" && r.h.u.Make == bmc.HPE {
		kinds = list{"USBStick"}
	}
	o := r.of(at, "VirtualMedia.v1_3_2", slot, "VirtualMedia", "Actions", object{"#VirtualMedia.EjectMedia", object{"target", root + at + "/Actions/VirtualMedia.EjectMedia"}, "#VirtualMedia.InsertMedia", object{"target", root + at + "/Actions/VirtualMedia.InsertMedia"}},
		"ConnectedVia", via, "Description", "Virtual Removable Media", "Image", image, "ImageName", name, "Inserted", in, "MediaTypes", kinds, "TransferProtocolType", protocol, "UserName", nil, "Password", nil, "WriteProtected", true)
	return o
}

type position struct {
	name       string
	privileges list
}

// roles are the three that every controller has.
var roles = []position{{"Administrator", list{"Login", "ConfigureManager", "ConfigureUsers", "ConfigureSelf", "ConfigureComponents"}}, {"Operator", list{"Login", "ConfigureComponents", "ConfigureSelf"}}, {"ReadOnly", list{"Login", "ConfigureSelf"}}}

func (r *request) account(u bmc.User) object {
	id := strconv.Itoa(u.ID)
	return r.of("/AccountService/Accounts/"+id, "ManagerAccount.v1_4_0", id, "User Account", "Description", "User Account", "Enabled", !u.Off, "Links", object{"Role", link("/AccountService/Roles/" + u.Role)}, "Locked", false, "Password", nil, "PasswordChangeRequired", false, "RoleId", u.Role, "UserName", u.Name)
}

func (r *request) task(t bmc.Task) object {
	id := strconv.Itoa(t.ID)
	state, status, text, done := "Running", "OK", "The task with id "+id+" has started.", 0
	if t.Name == "Firmware Update" {
		text = "Task " + root + "/UpdateService/upload is running"
	}
	from, to := time.Unix(t.At, 0).UTC(), time.Unix(t.Ends, 0).UTC()
	if n := r.Now.Unix() - t.At; r.Now.Before(to) {
		done = int(100 * n / max(1, t.Ends-t.At))
	} else {
		state, done, text = "Completed", 100, "The task has completed successfully."
		if t.Fails != "" {
			state, status, text = "Exception", "Critical", t.Fails
		}
	}
	o := r.of("/TaskService/Tasks/"+id, "Task.v1_4_2", id, t.Name, "Description", "Task for "+t.Name, "Messages", list{object{"@odata.type", "#Message.v1_0_8.Message", "Message", text, "MessageArgs", list{}, "MessageId", r.h.dia.messages + ".Success", "Severity", status}}, "PercentComplete", done, "StartTime", from.Format(time.RFC3339), "TaskMonitor", root+"/TaskService/TaskMonitors/"+id, "TaskState", state, "TaskStatus", status)
	if !r.Now.Before(to) {
		o = append(o, "EndTime", to.Format(time.RFC3339))
	}
	return o
}

// resource is what is at a path below the root, or nil.
func (r *request) resource(p []string) object {
	at := "/" + strings.Join(p, "/")
	switch p[0] {
	case "Systems":
		return r.systems(at, p[1:])
	case "Chassis":
		return r.enclosures(at, p[1:])
	case "Managers":
		return r.managers(at, p[1:])
	case "AccountService":
		s := r.c.State()
		switch {
		case len(p) == 1:
			return r.of(at, "AccountService.v1_5_1", "AccountService", "Account Service", "AccountLockoutDuration", 30, "AccountLockoutThreshold", 5, "Accounts", link(at+"/Accounts"), "AuthFailureLoggingThreshold", 3, "Description", "BMC User Accounts", "MaxPasswordLength", 20, "MinPasswordLength", 8, "Roles", link(at+"/Roles"), "ServiceEnabled", true, "Status", ok("Enabled"))
		case len(p) == 2 && p[1] == "Accounts":
			var ids []string
			for _, u := range s.Users {
				ids = append(ids, strconv.Itoa(u.ID))
			}
			return r.collection(at, "ManagerAccount", "Accounts Collection", ids...)
		case len(p) == 3 && p[1] == "Accounts":
			for _, u := range s.Users {
				if strconv.Itoa(u.ID) == p[2] { //nolint:gosec // p has as many as that
					return r.account(u)
				}
			}
		case len(p) == 2 && p[1] == "Roles":
			return r.collection(at, "Role", "Roles Collection", "Administrator", "Operator", "ReadOnly")
		case len(p) == 3 && p[1] == "Roles":
			for _, x := range roles {
				if x.name == p[2] { //nolint:gosec // p has as many as that
					return r.of(at, "Role.v1_2_4", x.name, "User Role", "AssignedPrivileges", x.privileges, "Description", x.name+" User Role", "IsPredefined", true, "RoleId", x.name)
				}
			}
		}
	case "SessionService":
		s := r.c.State().Sessions
		switch {
		case len(p) == 1:
			return r.of(at, "SessionService.v1_1_6", "SessionService", "Session Service", "Description", "Session Service", "ServiceEnabled", true, "SessionTimeout", 1800, "Sessions", link(at+"/Sessions"), "Status", ok("Enabled"))
		case len(p) == 2 && p[1] == "Sessions":
			var ids []string
			for _, x := range s {
				ids = append(ids, x.ID)
			}
			return r.collection(at, "Session", "Session Collection", ids...)
		case len(p) == 3 && p[1] == "Sessions":
			for _, x := range s {
				if x.ID == p[2] { //nolint:gosec // p has as many as that
					return r.of(at, "Session.v1_3_0", x.ID, "User Session", "Description", "Manager User Session", "UserName", x.User)
				}
			}
		}
	case "UpdateService":
		switch {
		case len(p) == 1:
			o := r.of(at, "UpdateService.v1_8_1", "UpdateService", "Update Service", "Actions", object{"#UpdateService.SimpleUpdate", object{"@Redfish.ActionInfo", root + at + "/SimpleUpdateActionInfo", "target", root + at + "/Actions/UpdateService.SimpleUpdate", "TransferProtocol@Redfish.AllowableValues", list{"HTTP", "HTTPS", "NFS", "TFTP", "SCP"}}}, "Description", "Redfish Update Service", "FirmwareInventory", link(at+"/FirmwareInventory"))
			if r.h.u.Make == bmc.NVIDIA {
				o = append(o, "HttpPushUri", root+at+"/upload", "HttpPushUriOptions", object{"ForceUpdate", r.c.State().Marks["force"] == "true", "HttpPushUriApplyTime", object{"ApplyTime", "Immediate"}}, "MultipartHttpPushUri", root+at+"/upload")
			}
			return append(o, "ServiceEnabled", true, "Status", ok("Enabled"))
		case len(p) == 2 && p[1] == "SimpleUpdateActionInfo":
			param := func(name string, must bool, more ...any) object {
				return append(object{"DataType", "String", "Name", name, "Required", must}, more...)
			}
			return r.of(at, "ActionInfo.v1_1_2", p[1], "SimpleUpdate Action Info", "Description", "This action info is used to get the parameters of UpdateService.SimpleUpdate", "Parameters", list{param("ImageURI", true), param("TransferProtocol", false, "AllowableValues", list{"HTTP", "HTTPS", "NFS", "TFTP", "SCP"}), param("Username", false), param("Password", false)})
		case len(p) == 2 && p[1] == "FirmwareInventory":
			var ids []string
			for _, x := range r.parts() {
				ids = append(ids, x[0])
			}
			return r.collection(at, "SoftwareInventory", "Firmware Inventory Collection", ids...)
		case len(p) == 3 && p[1] == "FirmwareInventory":
			for _, x := range r.parts() {
				if x[0] == p[2] { //nolint:gosec // there are three
					return r.of(at, "SoftwareInventory.v1_2_3", x[0], x[1], "Description", x[1], "SoftwareId", x[0], "Status", ok("Enabled"), "Updateable", true, "Version", x[2])
				}
			}
		}
	case "TaskService":
		t := r.c.State().Tasks
		switch {
		case len(p) == 1:
			return r.of(at, "TaskService.v1_1_5", "TaskService", "Task Service", "CompletedTaskOverWritePolicy", "Oldest", "DateTime", r.Now.Format(time.RFC3339), "LifeCycleEventOnTaskStateChange", true, "ServiceEnabled", true, "Status", ok("Enabled"), "Tasks", link(at+"/Tasks"))
		case len(p) == 2 && p[1] == "Tasks":
			var ids []string
			for _, x := range t {
				ids = append(ids, strconv.Itoa(x.ID))
			}
			return r.collection(at, "Task", "Task Collection", ids...)
		case len(p) == 3 && (p[1] == "Tasks" || p[1] == "TaskMonitors"):
			for _, x := range t {
				if strconv.Itoa(x.ID) == p[2] { //nolint:gosec // p has as many as that
					return r.task(x)
				}
			}
		}
	case "EventService":
		var ids []string
		marks := r.c.State().Marks
		for k := range marks {
			if id, ok := strings.CutPrefix(k, "subscription/"); ok {
				ids = append(ids, id)
			}
		}
		slices.Sort(ids)
		switch {
		case len(p) == 1:
			return r.of(at, "EventService.v1_5_0", "EventService", "Event Service", "DeliveryRetryAttempts", 3, "DeliveryRetryIntervalSeconds", 60, "Description", "Event Service", "EventTypesForSubscription", list{"StatusChange", "ResourceUpdated", "ResourceAdded", "ResourceRemoved", "Alert"}, "ServiceEnabled", true, "Status", ok("Enabled"), "Subscriptions", link(at+"/Subscriptions"))
		case len(p) == 2 && p[1] == "Subscriptions":
			return r.collection(at, "EventDestination", "Event Subscriptions Collection", ids...)
		case len(p) == 3 && slices.Contains(ids, p[2]):
			return r.of(at, "EventDestination.v1_7_0", p[2], "EventSubscription "+p[2], "Context", "", "Destination", marks["subscription/"+p[2]], "EventFormatType", "Event", "Protocol", "Redfish", "SubscriptionType", "RedfishEvent")
		}
	case "Registries":
		name := strings.TrimSuffix(r.h.dia.messages, ".0")
		switch {
		case len(p) == 1:
			return r.collection(at, "MessageRegistryFile", "Registry File Collection", name)
		case len(p) == 2 && p[1] == name:
			v := strings.ReplaceAll(strings.TrimPrefix(strings.TrimPrefix(name, "Base."), "v"), "_", ".")
			return r.of(at, "MessageRegistryFile.v1_1_3", name, "Base Message Registry File", "Description", "Registry Definition File for Base", "Languages", list{"en"}, "Languages@odata.count", 1, "Location", list{object{"Language", "en", "PublicationUri", "https://redfish.dmtf.org/registries/Base." + v + ".0.json"}}, "Location@odata.count", 1, "Registry", "Base."+v)
		}
	case "Oem":
		if at == "/Oem/Supermicro/DumpService" && r.h.u.Make == bmc.Supermicro {
			return r.of(at, "DumpService.v1_0_2", "DumpService", "Dump Service", "Actions", object{"#DumpService.Collect", object{"target", root + at + "/Actions/DumpService.Collect"}, "#DumpService.ClearAll", object{"target", root + at + "/Actions/DumpService.ClearAll"}}, "Description", "Dump Service", "Status", ok("Enabled"))
		}
	case "TelemetryService":
		if r.h.u.Make == bmc.NVIDIA {
			return r.metrics(at, p[1:])
		}
	}
	return nil
}

func (r *request) metrics(at string, p []string) object {
	const report = "HGX_PlatformEnvironmentMetrics_0"
	switch {
	case len(p) == 0:
		return r.of(at, "TelemetryService.v1_2_1", "TelemetryService", "Telemetry Service", "MetricReportDefinitions", link(at+"/MetricReportDefinitions"), "MetricReports", link(at+"/MetricReports"), "ServiceEnabled", true, "Status", ok("Enabled"))
	case len(p) == 1 && (p[0] == "MetricReports" || p[0] == "MetricReportDefinitions"):
		return r.collection(at, strings.TrimSuffix(p[0], "s"), p[0], report)
	case len(p) == 2 && p[0] == "MetricReportDefinitions" && p[1] == report:
		return r.of(at, "MetricReportDefinition.v1_4_1", report, report, "MetricReport", link("/TelemetryService/MetricReports/"+report), "MetricReportDefinitionEnabled", true, "MetricReportDefinitionType", "OnRequest", "Status", ok("Enabled"))
	case len(p) == 2 && p[0] == "MetricReports" && p[1] == report:
		l := list{}
		for _, g := range r.c.GPUs(r.Now) {
			for _, x := range [][2]string{{"TEMP_0", strconv.Itoa(g.TempC)}, {"Power_0", fmt.Sprintf("%.3f", g.PowerW)}} {
				l = append(l, object{"MetricProperty", fmt.Sprintf("%s/Chassis/HGX_GPU_SXM_%d/Sensors/HGX_GPU_SXM_%d_%s", root, g.Index+1, g.Index+1, x[0]), "MetricValue", x[1], "Timestamp", r.Now.Format("2006-01-02T15:04:05.000-07:00")})
			}
		}
		return r.of(at, "MetricReport.v1_4_2", report, report, "MetricValues", l)
	}
	return nil
}

func (r *request) systems(at string, p []string) object {
	d, u, s := r.h.dia, r.h.u, r.c.State()
	if len(p) == 0 {
		ids := []string{d.system}
		if u.Make == bmc.NVIDIA {
			ids = append(ids, "HGX_Baseboard_0")
		}
		return r.collection(at, "ComputerSystem", "Computer System Collection", ids...)
	}
	power := "On"
	if !r.c.Powered() {
		power = "Off"
	}
	if u.Make == bmc.NVIDIA && p[0] == "HGX_Baseboard_0" {
		return r.board(at, p[1:], power)
	}
	if p[0] != d.system {
		return nil
	}
	p = p[1:]
	if len(p) == 0 {
		b := s.Boot
		if b.Enabled == "" {
			b = bmc.Boot{Target: "None", Enabled: "Disabled", Mode: "UEFI"}
		}
		maker := map[string]string{bmc.NVIDIA: "NVIDIA", bmc.Dell: "Dell Inc.", bmc.HPE: "HPE", bmc.Supermicro: "Supermicro", bmc.Lenovo: "Lenovo"}[u.Make]
		if s.Order == nil {
			s.Order = r.order()
		}
		order := list{}
		for _, x := range s.Order {
			order = append(order, x)
		}
		o := r.of(at, "ComputerSystem.v1_11_0", d.system, map[bool]string{true: "DGX", false: "System"}[u.Make == bmc.NVIDIA], "Actions", object{"#ComputerSystem.Reset", object{"ResetType@Redfish.AllowableValues", list{"On", "ForceOff", "GracefulShutdown", "GracefulRestart", "ForceRestart", "PowerCycle", "Nmi"}, "target", root + at + "/Actions/ComputerSystem.Reset"}},
			"AssetTag", s.Marks["AssetTag"], "Bios", link(at+"/Bios"), "BiosVersion", u.BIOS, "Boot", object{"BootOptions", link(at + "/BootOptions"), "BootOrder", order, "BootSourceOverrideEnabled", b.Enabled, "BootSourceOverrideMode", b.Mode, "BootSourceOverrideTarget", b.Target, "BootSourceOverrideTarget@Redfish.AllowableValues", list{"None", "Pxe", "Cd", "Usb", "Hdd", "BiosSetup", "UefiShell", "UefiTarget", "UefiHttp"}},
			"Description", "System Self", "EthernetInterfaces", link(at+"/EthernetInterfaces"), "HostName", u.Host, "IndicatorLED", map[bool]string{true: s.Marks["led"], false: "Off"}[s.Marks["led"] != ""],
			"Links", object{"Chassis", links("/Chassis/" + d.chassis), "ManagedBy", links("/Managers/" + d.manager)}, "LogServices", link(at+"/LogServices"), "Manufacturer", maker, "Memory", link(at+"/Memory"),
			"MemorySummary", object{"Status", ok("Enabled"), "TotalSystemMemoryGiB", u.MemGiB}, "Model", u.Model, "PartNumber", nil, "PowerRestorePolicy", "AlwaysOn", "PowerState", power,
			"ProcessorSummary", object{"Count", 2, "LogicalProcessorCount", u.CPUs, "Model", u.CPU, "Status", ok("Enabled")}, "Processors", link(at+"/Processors"), "SKU", u.SKU, "SerialNumber", u.Serial, "Status", ok("Enabled"), "Storage", link(at+"/Storage"), "SystemType", "Physical", "UUID", u.UUID)
		if u.Make == bmc.Dell {
			o = o.Set("SKU", u.Serial).Set("SerialNumber", u.Board)
		}
		return o
	}
	switch p[0] {
	case "Bios":
		pending := len(p) == 2 && p[1] == "SD" //nolint:gosec // p has as many as that
		if len(p) == 1 || pending {
			set := object{}
			a := object{"BootModeSelect", "UEFI", "IntelVTforDirectedIODMAR", "Enable", "SR_IOVSupport", "Enable", "SecureBootEnable", "Disabled", "SOL_BaudRate", "115200", "SetupPassword", nil}
			for k, v := range s.Marks {
				if k, ok := strings.CutPrefix(k, "bios/"); ok {
					a, set = a.Set(k, v), set.Set(k, v)
				}
			}
			if pending {
				return r.of(at, "Bios.v1_1_0", "SD", "BIOS Settings Pending", "AttributeRegistry", "BiosAttributeRegistry", "Attributes", set)
			}
			return r.of(at, "Bios.v1_1_0", "Bios", "BIOS Settings", "@Redfish.Settings", object{"@odata.type", "#Settings.v1_3_0.Settings", "SettingsObject", link(at + "/SD")}, "Actions", object{"#Bios.ChangePassword", object{"target", root + at + "/Actions/Bios.ChangePassword"}, "#Bios.ResetBios", object{"target", root + at + "/Actions/Bios.ResetBios"}}, "AttributeRegistry", "BiosAttributeRegistry", "Attributes", a)
		}
	case "BootOptions":
		if len(p) == 1 {
			return r.collection(at, "BootOption", "Boot Option Collection", r.order()...)
		}
		if i := slices.Index(r.order(), p[1]); i >= 0 {
			return r.of(at, "BootOption.v1_0_4", p[1], "Boot Option", "BootOptionEnabled", true, "BootOptionReference", p[1], "DisplayName", []string{"DGX OS", "[Slot 1] UEFI: PXE IPv4", "[Slot 1] UEFI: PXE IPv6", "UEFI: Virtual CDROM"}[i%4])
		}
	case "Processors":
		ids := []string{"CPU_0", "CPU_1"}
		if len(p) == 1 {
			return r.collection(at, "Processor", "Processors Collection", ids...)
		}
		if slices.Contains(ids, p[1]) {
			return r.of(at, "Processor.v1_9_0", p[1], "Processor", "InstructionSet", "x86-64", "Manufacturer", "Intel(R) Corporation", "Model", u.CPU, "ProcessorArchitecture", "x86", "ProcessorType", "CPU", "Socket", p[1], "Status", ok("Enabled"), "TotalCores", u.CPUs/4, "TotalThreads", u.CPUs/2)
		}
	case "Memory":
		size := 64
		if u.MemGiB < 1024 {
			size = 16
		}
		var ids []string
		for i := range u.MemGiB / size {
			ids = append(ids, fmt.Sprint("DIMM", i+1))
		}
		if len(p) == 1 {
			return r.collection(at, "Memory", "Memory Module Collection", ids...)
		}
		if slices.Contains(ids, p[1]) {
			return r.of(at, "Memory.v1_9_0", p[1], "Memory Module", "CapacityMiB", size<<10, "DeviceLocator", p[1], "ErrorCorrection", "MultiBitECC", "MemoryType", "DRAM", "Status", ok("Enabled"))
		}
	case "Storage":
		if len(p) == 1 {
			return r.collection(at, "Storage", "Storage Collection", "1")
		}
		if p[1] != "1" {
			return nil
		}
		disks := r.disks()
		n := len(disks)
		if len(p) == 4 && p[2] == "Drives" { //nolint:gosec // p has as many as that
			for i, x := range disks {
				if strconv.Itoa(i) == p[3] { //nolint:gosec // p has as many as that
					return x(at)
				}
			}
		}
		if len(p) == 2 {
			l := list{}
			for i := range n {
				l = append(l, link(at+"/Drives/"+strconv.Itoa(i)))
			}
			return r.of(at, "Storage.v1_8_1", "1", "Storage", "Drives", l, "Drives@odata.count", n, "Status", ok("Enabled"))
		}
	case "EthernetInterfaces":
		if len(p) == 1 {
			return r.collection(at, "EthernetInterface", "Ethernet Interface Collection", "1")
		}
		if p[1] == "1" {
			return r.of(at, "EthernetInterface.v1_6_0", "1", "Host Ethernet", "IPv4Addresses", list{object{"Address", u.Server.String()}}, "LinkStatus", "LinkUp", "Status", ok("Enabled"))
		}
	case "LogServices":
		return r.logs(at, p[1:], "SEL")
	}
	return nil
}

// disks are the drives: those that the machine has, or what the servers round it were bought with.
func (r *request) disks() (l []func(at string) object) {
	add := func(maker, model, serial, firmware, protocol, kind string, bytes int64) {
		id := strconv.Itoa(len(l))
		l = append(l, func(at string) object {
			return r.of(at, "Drive.v1_9_1", id, "Disk "+id, "CapacityBytes", bytes, "FailurePredicted", false, "Manufacturer", maker, "MediaType", kind, "Model", model, "Protocol", protocol, "Revision", firmware, "SerialNumber", serial, "Status", ok("Enabled"))
		})
	}
	if m := r.c.Machine(); m != nil {
		for _, d := range world.Disks(m) {
			add(d.Model[:strings.IndexAny(d.Model, " _")], d.Model, d.Serial, d.FW, "NVMe", "SSD", d.Bytes)
		}
		return l
	}
	for i := range 4 + r.M.Seed.Int(r.h.u.Site("disks"), 9) {
		add("SAMSUNG", "MZ7LH960HAJR-00005", "S45NNA0"+r.M.Seed.Digits(r.h.u.Site(fmt.Sprint("disk/", i)), 7), "HXT7904Q", "SATA", "SSD", 960197124096)
	}
	return l
}

// order are the boot options as they came.
func (r *request) order() []string {
	if r.h.u.Make == bmc.NVIDIA {
		return []string{"Boot0000", "Boot0004", "Boot0005", "Boot000F"}
	}
	return []string{"Boot0001", "Boot0002", "Boot0003"}
}

func (r *request) logs(at string, p []string, name string) object {
	switch {
	case len(p) == 0:
		return r.collection(at, "LogService", "Log Service Collection", name)
	case p[0] != name && p[0] != "Sel" && p[0] != "Log1":
	case len(p) == 1:
		return r.of(at, "LogService.v1_1_3", p[0], "Log Service", "Actions", object{"#LogService.ClearLog", object{"target", root + at + "/Actions/LogService.ClearLog"}}, "DateTime", r.Now.Format(time.RFC3339), "Entries", link(at+"/Entries"), "LogEntryType", "SEL", "MaxNumberOfRecords", 3639, "OverWritePolicy", "WrapsWhenFull", "ServiceEnabled", true, "Status", ok("Enabled"))
	case p[1] == "Entries" && len(p) <= 3:
		l := list{}
		for _, e := range r.c.Log() {
			id, here := strconv.Itoa(e.ID), at
			if len(p) == 3 {
				if id != p[2] { //nolint:gosec // p has as many as that
					continue
				}
				here = path.Dir(at)
			}
			l = append(l, r.of(here+"/"+id, "LogEntry.v1_4_3", id, "Log entry "+id, "Created", time.Unix(e.At, 0).UTC().Format(time.RFC3339), "EntryType", "SEL", "Message", e.Message, "SensorType", e.Sensor, "Severity", e.Severity))
		}
		if len(p) == 3 {
			if len(l) == 0 {
				return nil
			}
			return l[0].(object)
		}
		return r.collection(at, "LogEntry", "Log Entry Collection").Set("Members", l).Set("Members@odata.count", len(l))
	}
	return nil
}

// board is the tray with the GPUs, which answers for itself.
func (r *request) board(at string, p []string, power string) object {
	g := r.c.GPUs(r.Now)
	switch {
	case len(p) == 0:
		return r.of(at, "ComputerSystem.v1_17_0", "HGX_Baseboard_0", "HGX_Baseboard_0", "Description", "HGX Baseboard", "Links", object{"ManagedBy", links("/Managers/HGX_BMC_0")}, "Manufacturer", "NVIDIA", "PowerState", power, "Processors", link(at+"/Processors"), "Status", ok("Enabled"), "SystemType", "Physical")
	case p[0] != "Processors":
	case len(p) == 1:
		var ids []string
		for i := range g {
			ids = append(ids, fmt.Sprint("GPU_SXM_", i+1))
		}
		return r.collection(at, "Processor", "Processors Collection", ids...)
	case len(p) == 2:
		for i, x := range g {
			if p[1] == fmt.Sprint("GPU_SXM_", i+1) { //nolint:gosec // p has as many as that
				return r.of(at, "Processor.v1_18_0", p[1], "Processor", "FirmwareVersion", world.FirmwareOf(r.M).VBIOS, "Manufacturer", "NVIDIA", "Model", strings.TrimPrefix(r.M.GPUName, "NVIDIA "), "PartNumber", world.FirmwareOf(r.M).GPUPart, "ProcessorType", "GPU", "SerialNumber", x.Serial, "Status", ok("Enabled"), "TotalMemorySizeMiB", r.M.GPUMemMiB, "UUID", strings.TrimPrefix(x.UUID, "GPU-")) //nolint:gosec // p has as many as that
			}
		}
	}
	return nil
}

func (r *request) enclosures(at string, p []string) object {
	d, u := r.h.dia, r.h.u
	g := r.c.GPUs(r.Now)
	if len(p) == 0 {
		ids := []string{d.chassis}
		if g != nil {
			ids = append(ids, "HGX_Chassis_0")
			for i := range g {
				ids = append(ids, fmt.Sprint("HGX_GPU_SXM_", i+1))
			}
		}
		return r.collection(at, "Chassis", "Chassis Collection", ids...)
	}
	power, first, rest := "On", p[0], p[1:]
	if !r.c.Powered() {
		power = "Off"
	}
	for i, x := range g {
		if id := fmt.Sprint("HGX_GPU_SXM_", i+1); p[0] == id { //nolint:gosec // p has as many as that
			switch {
			case len(p) == 1:
				return r.of(at, "Chassis.v1_22_0", id, id, "ChassisType", "Module", "Manufacturer", "NVIDIA", "Model", strings.TrimPrefix(r.M.GPUName, "NVIDIA "), "PartNumber", world.FirmwareOf(r.M).BoardPart, "PowerState", power, "Sensors", link(at+"/Sensors"), "SerialNumber", x.Serial, "Status", ok("Enabled"))
			case p[1] == "Sensors" && len(p) == 2:
				return r.collection(at, "Sensor", "Sensors", id+"_TEMP_0", id+"_Power_0")
			case p[1] == "Sensors" && p[2] == id+"_TEMP_0":
				return r.of(at, "Sensor.v1_7_0", p[2], id+" TEMP 0", "Reading", x.TempC, "ReadingType", "Temperature", "ReadingUnits", "Cel", "Status", ok("Enabled"))
			case p[1] == "Sensors" && p[2] == id+"_Power_0":
				return r.of(at, "Sensor.v1_7_0", p[2], id+" Power 0", "Reading", x.PowerW, "ReadingType", "Power", "ReadingUnits", "W", "Status", ok("Enabled"))
			}
			return nil
		}
	}
	if g != nil && first == "HGX_Chassis_0" && len(rest) == 0 {
		return r.of(at, "Chassis.v1_22_0", first, first, "ChassisType", "Module", "Manufacturer", "NVIDIA", "PowerState", power, "Status", ok("Enabled"))
	}
	if first != d.chassis {
		return nil
	}
	sensors := r.c.Sensors(r.Now)
	id := func(s bmc.Sensor) string { return strings.NewReplacer(" ", "_", "/", "_").Replace(s.Name) }
	p = rest
	if len(p) == 0 {
		return r.of(at, "Chassis.v1_14_0", d.chassis, "Computer System Chassis", "Actions", object{"#Chassis.Reset", object{"ResetType@Redfish.AllowableValues", list{"On", "ForceOff", "PowerCycle"}, "target", root + at + "/Actions/Chassis.Reset"}}, "ChassisType", "RackMount", "Description", "Chassis Self", "IndicatorLED", "Off", "Links", object{"ComputerSystems", links("/Systems/" + d.system), "ManagedBy", links("/Managers/" + d.manager)}, "Manufacturer", map[bool]string{true: "NVIDIA", false: "System"}[u.Make == bmc.NVIDIA], "Model", u.Model, "Power", link(at+"/Power"), "PowerState", power, "SKU", u.SKU, "Sensors", link(at+"/Sensors"), "SerialNumber", u.Serial, "Status", ok("Enabled"), "Thermal", link(at+"/Thermal"))
	}
	value := func(s bmc.Sensor) any {
		if s.Dead {
			return nil
		}
		return s.Value
	}
	limit := func(v float64) any {
		if v == 0 {
			return nil
		}
		return v
	}
	member := func(i int, what string) string { return root + at + "#/" + what + "/" + strconv.Itoa(i) }
	switch p[0] {
	case "Thermal":
		temps, fans := list{}, list{}
		for _, s := range sensors {
			switch s.Kind {
			case bmc.Temperature:
				temps = append(temps, object{"@odata.id", member(len(temps), "Temperatures"), "MemberId", strconv.Itoa(len(temps)), "Name", s.Name, "PhysicalContext", s.Where, "ReadingCelsius", value(s), "Status", ok("Enabled"), "UpperThresholdCritical", limit(s.Critical), "UpperThresholdNonCritical", limit(s.High)})
			case bmc.Fan:
				fans = append(fans, object{"@odata.id", member(len(fans), "Fans"), "MemberId", strconv.Itoa(len(fans)), "Name", s.Name, "Reading", value(s), "ReadingUnits", "RPM", "Status", ok("Enabled")})
			}
		}
		return r.of(at, "Thermal.v1_6_2", "Thermal", "Thermal", "Fans", fans, "Temperatures", temps)
	case "Power":
		supplies := list{}
		for _, s := range sensors {
			if s.Where == "PowerSupply" && s.Kind == bmc.Power {
				supplies = append(supplies, object{"@odata.id", member(len(supplies), "PowerSupplies"), "MemberId", strconv.Itoa(len(supplies)), "Name", s.Name, "PowerCapacityWatts", s.Critical, "PowerInputWatts", value(s), "PowerSupplyType", "AC", "Status", ok("Enabled")})
			}
		}
		total := sensors[len(sensors)-1].Value
		return r.of(at, "Power.v1_6_1", "Power", "Power", "PowerControl", list{object{"@odata.id", member(0, "PowerControl"), "MemberId", "0", "Name", "System Power Control", "PowerConsumedWatts", total, "PowerLimit", object{"LimitException", "NoAction", "LimitInWatts", nil}, "Status", ok("Enabled")}}, "PowerSupplies", supplies)
	case "Sensors":
		if len(p) == 1 {
			var ids []string
			for _, s := range sensors {
				ids = append(ids, id(s))
			}
			return r.collection(at, "Sensor", "Sensor Collection", ids...)
		}
		for _, s := range sensors {
			if id(s) == p[1] { //nolint:gosec // p has as many as that
				unit := map[string]string{bmc.Temperature: "Cel", bmc.Power: "W", bmc.Fan: "{rev}/min", bmc.Voltage: "V"}[s.Kind]
				return r.of(at, "Sensor.v1_2_0", id(s), s.Name, "PhysicalContext", s.Where, "Reading", value(s), "ReadingType", s.Kind, "ReadingUnits", unit, "Status", ok("Enabled"), "Thresholds", object{"UpperCaution", object{"Reading", limit(s.High)}, "UpperCritical", object{"Reading", limit(s.Critical)}})
			}
		}
	}
	return nil
}

func (r *request) managers(at string, p []string) object {
	d, u, s := r.h.dia, r.h.u, r.c.State()
	if len(p) == 0 {
		ids := []string{d.manager}
		if u.Make == bmc.NVIDIA {
			ids = append(ids, "HGX_BMC_0")
		}
		return r.collection(at, "Manager", "Manager Collection", ids...)
	}
	if u.Make == bmc.NVIDIA && p[0] == "HGX_BMC_0" && len(p) == 1 {
		return r.of(at, "Manager.v1_15_0", p[0], "OpenBmc Manager", "Description", "Baseboard Management Controller", "ManagerType", "BMC", "Status", ok("Enabled"))
	}
	if p[0] != d.manager {
		return nil
	}
	p = p[1:]
	if len(p) == 0 {
		began := u.Booted(r.M)
		if s.Reset > 0 {
			began = time.Unix(s.Reset, 0)
		}
		actions := object{"#Manager.Reset", object{"ResetType@Redfish.AllowableValues", list{"ForceRestart", "GracefulRestart"}, "target", root + at + "/Actions/Manager.Reset"}}
		if u.Make == bmc.NVIDIA {
			actions = append(actions, "#Manager.ResetToDefaults", object{"ResetType@Redfish.AllowableValues", list{"ResetAll"}, "target", root + at + "/Actions/Manager.ResetToDefaults"},
				"Oem", object{"#AMIVirtualMedia.EnableRMedia", object{"RMediaState@Redfish.AllowableValues", list{"Enable", "Disable"}, "target", root + at + "/Actions/Oem/AMIVirtualMedia.EnableRMedia"}, "#NvidiaManager.BackupConfig", object{"target", root + at + "/Actions/Oem/NvidiaManager.BackupConfig"}, "#NvidiaManager.RestoreConfig", object{"target", root + at + "/Actions/Oem/NvidiaManager.RestoreConfig"}})
		}
		if u.Make == bmc.Dell {
			actions = append(actions, "Oem", object{"OemManager.v1_0_0#OemManager.ExportSystemConfiguration", object{"target", root + at + "/Actions/Oem/EID_674_Manager.ExportSystemConfiguration"}, "OemManager.v1_0_0#OemManager.ImportSystemConfiguration", object{"target", root + at + "/Actions/Oem/EID_674_Manager.ImportSystemConfiguration"}})
		}
		model := map[string]string{bmc.NVIDIA: "AST2600", bmc.Dell: "13G Monolithic", bmc.HPE: "iLO 4", bmc.Supermicro: "ASPEED", bmc.Lenovo: "Lenovo XClarity Controller"}[u.Make]
		if u.Late() {
			model = "16G Monolithic"
		}
		return r.of(at, "Manager.v1_11_0", d.manager, "Manager", "Actions", actions, "CommandShell", object{"ConnectTypesSupported", list{"SSH"}, "MaxConcurrentSessions", 2, "ServiceEnabled", true}, "DateTime", r.Now.Format(time.RFC3339), "DateTimeLocalOffset", "+00:00", "Description", "BMC",
			"EthernetInterfaces", link(at+"/EthernetInterfaces"), "FirmwareVersion", u.Firmware, "GraphicalConsole", object{"ConnectTypesSupported", list{"KVMIP"}, "MaxConcurrentSessions", 4, "ServiceEnabled", true}, "LastResetTime", began.UTC().Format(time.RFC3339), "Links", object{"ManagerForChassis", links("/Chassis/" + d.chassis), "ManagerForServers", links("/Systems/" + d.system)},
			"LogServices", link(at+"/LogServices"), "ManagerType", "BMC", "Model", model, "NetworkProtocol", link(at+"/NetworkProtocol"), "PowerState", "On", "SerialConsole", object{"ConnectTypesSupported", list{"IPMI", "SSH"}, "MaxConcurrentSessions", 1, "ServiceEnabled", true}, "SerialInterfaces", link(at+"/SerialInterfaces"), "Status", ok("Enabled"), "UUID", r.M.Seed.UUID(u.Site("manager")), "VirtualMedia", link(at+"/VirtualMedia"))
	}
	nic := map[string]string{bmc.NVIDIA: "eth0", bmc.Dell: "iDRAC.Embedded.1#NIC.1", bmc.HPE: "1", bmc.Supermicro: "1", bmc.Lenovo: "NIC"}[u.Make]
	switch p[0] {
	case "EthernetInterfaces":
		if len(p) == 1 {
			ids := []string{nic}
			if u.Make == bmc.NVIDIA {
				ids = append(ids, "usb0")
			}
			return r.collection(at, "EthernetInterface", "Ethernet Network Interface Collection", ids...)
		}
		if p[1] == "usb0" && u.Make == bmc.NVIDIA {
			return r.of(at, "EthernetInterface.v1_6_0", "usb0", "usb0", "Description", "Ethernet Interface usb0", "IPv4Addresses", list{object{"Address", inner, "AddressOrigin", "Static", "SubnetMask", "255.255.0.0"}}, "InterfaceEnabled", true, "LinkStatus", "LinkUp")
		}
		if p[1] == nic {
			gate := netip.PrefixFrom(u.Addr, 24).Masked().Addr().Next().String()
			return r.of(at, "EthernetInterface.v1_6_0", nic, nic, "Description", "Management Network Interface", "FQDN", u.Hostname()+"."+r.M.Domain, "HostName", u.Hostname(), "IPv4Addresses", list{object{"Address", u.Addr.String(), "AddressOrigin", "Static", "Gateway", gate, "SubnetMask", "255.255.255.0"}}, "InterfaceEnabled", true, "LinkStatus", "LinkUp", "MACAddress", u.MAC, "NameServers", list{world.Peers(r.M)[7].IP.String()}, "PermanentMACAddress", u.MAC, "SpeedMbps", 1000, "Status", ok("Enabled"), "VLAN", object{"VLANEnable", false, "VLANId", 0})
		}
	case "NetworkProtocol":
		on := func(name string, port int, is bool) object {
			if v := s.Marks["protocol/"+name]; v != "" {
				is = v == "true"
			}
			return object{"Port", port, "ProtocolEnabled", is}
		}
		return r.of(at, "ManagerNetworkProtocol.v1_5_0", "NetworkProtocol", "Manager Network Protocol", "FQDN", u.Hostname()+"."+r.M.Domain, "HTTP", on("HTTP", 80, true), "HTTPS", on("HTTPS", 443, true), "HostName", u.Hostname(), "IPMI", on("IPMI", 623, true), "KVMIP", on("KVMIP", map[bool]int{true: 7582, false: 5900}[u.Make == bmc.NVIDIA], true), "NTP", object{"NTPServers", list{world.Peers(r.M)[7].IP.String()}, "Port", 123, "ProtocolEnabled", true}, "SNMP", on("SNMP", 161, true), "SSDP", on("SSDP", 1900, false), "SSH", on("SSH", 22, true), "Status", ok("Enabled"), "VirtualMedia", on("VirtualMedia", 5120, true))
	case "SerialInterfaces":
		if len(p) == 1 {
			return r.collection(at, "SerialInterface", "Serial Interface Collection", "SOL")
		}
		return r.of(at, "SerialInterface.v1_1_7", "SOL", "SOL", "BitRate", "115200", "DataBits", "8", "FlowControl", "None", "InterfaceEnabled", true, "Parity", "None", "SignalType", "Rs232", "StopBits", "1")
	case "LogServices":
		return r.logs(at, p[1:], map[string]string{bmc.HPE: "IEL", bmc.Dell: "Sel", bmc.Supermicro: "Log1"}[u.Make]+map[bool]string{true: "SEL"}[u.Make == bmc.NVIDIA || u.Make == bmc.Lenovo])
	case "VirtualMedia":
		if len(p) == 1 {
			return r.collection(at, "VirtualMedia", "Virtual Media Collection", r.h.slots()...)
		}
		if slices.Contains(r.h.slots(), p[1]) {
			return r.media(p[1])
		}
	case "Accounts": // where some have them
		return r.resource(append([]string{"AccountService"}, p...))
	}
	return nil
}
