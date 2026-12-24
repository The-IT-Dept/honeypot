package story

import "strings"

// The pools are long because a short one is a signature: with seven team names and nine sites, one regular expression
// finds every install. Words that name a real cloud, product or company stay out of them.

// Parts of an invented company name.
var (
	onsets  = strings.Fields("Al Ar As Be Bel Bra Bre Cal Car Cel Cor Cre Da Del Dra El Em Er Fal Fen Fir Gal Gar Gre Hal Har Hel Ith Jar Jo Kal Kar Kel Ker Lan Lar Len Lo Lum Mal Mar Mer Mir Mon Nal Nar Nev Nor Ob Or Os Pal Par Pel Per Quen Ral Ren Ro Sal Sar Sel Sen Sol Sul Tal Tar Tel Ter Tor Tri Ul Ur Val Var Vel Ver Vin Wen Wil Yar Yel Zan Zel Zor")
	middles = strings.Fields("a a a e e i i o o u ae ia io ea an en in on ar er or al el il am em im av ev iv ad ed id")
	endings = strings.Fields("bix by cade cor cott da dale den dine don dra drin dry gan gate go kan ker la lane len lex lin lith lix lo lon lor mar mera mic mond mor na nara nex nis nix nor nova nta phis phor quil ra rin ris ron rra san sen sia sis som sta stra tara tech ter tis ton tra tus va van vara vero via vian vis vix xa xis zen zia")
	fields  = strings.Fields("AI Labs Robotics Systems Research Analytics Dynamics Compute Bio Health Imaging Genomics Energy Materials Mobility Aerospace Geospatial Minerals Security Studios Media Finance Capital Networks Sciences Therapeutics Diagnostics Logistics Automation Vision Speech Language Intelligence Cognition Motion Sensing Climate Agritech Education Games Learning Semiconductors Software Technologies Data Industries Instruments")
	legal   = []string{"", "", "", " Inc", " Ltd", " LLC", " GmbH", " B.V.", " Pty Ltd", " Pte Ltd", " AB", " Oy", " S.A.", " K.K."}
)

// codenames are for projects, models and machines. Each line is a theme, since people who name machines keep to one.
var codenames = [][]string{
	strings.Fields("kestrel osprey merlin goshawk harrier kite buzzard hobby falcon eagle condor heron egret plover curlew sandpiper avocet dunlin whimbrel godwit lapwing redshank turnstone gannet petrel shearwater fulmar skua tern puffin razorbill guillemot"),
	strings.Fields("wren robin dunnock siskin linnet twite brambling goldfinch bullfinch hawfinch crossbill waxwing nuthatch treecreeper firecrest goldcrest blackcap whitethroat chiffchaff redstart whinchat stonechat wheatear fieldfare redwing dipper wagtail pipit skylark"),
	strings.Fields("alder aspen beech birch blackthorn box buckthorn cedar cherry elder elm hawthorn hazel holly hornbeam juniper larch lime maple medlar oak osier pear pine plane poplar rowan sallow spindle spruce sycamore walnut whitebeam willow yew"),
	strings.Fields("banksia boronia correa grevillea hakea kunzea lomandra melaleuca mulga myall quandong sheoak telopea wandoo waratah wattle jarrah karri kauri manuka rimu totara matai kowhai pohutukawa"),
	strings.Fields("io callisto ganymede amalthea himalia elara thebe metis titan rhea dione tethys enceladus mimas hyperion phoebe janus pandora prometheus calypso telesto miranda ariel umbriel oberon titania puck triton nereid proteus larissa galatea despina charon nix hydra styx"),
	strings.Fields("altair aldebaran antares arcturus bellatrix betelgeuse canopus capella castor deneb fomalhaut mira mizar polaris pollux procyon regulus rigel sirius spica vega alcor algol alhena alioth alkaid almach alphard alpheratz ankaa atria"),
	strings.Fields("basalt gneiss schist slate marble quartzite dolerite gabbro diorite andesite rhyolite obsidian pumice tuff chert flint marl shale siltstone sandstone limestone dolomite travertine gypsum halite feldspar olivine pyroxene hornblende epidote"),
	strings.Fields("agate amethyst beryl citrine garnet jasper malachite moonstone onyx opal peridot sapphire spinel sunstone tanzanite topaz tourmaline turquoise zircon fluorite azurite cinnabar galena pyrite haematite magnetite rutile bornite"),
	strings.Fields("bora brise chinook etesian foehn harmattan khamsin levanter libeccio maestro meltemi mistral ostro pampero poniente shamal simoom sirocco tramontane zephyr zonda haboob williwaw gregale squall monsoon"),
	strings.Fields("dogger fisher humber thames dover wight portland plymouth biscay trafalgar fitzroy sole lundy fastnet shannon rockall malin hebrides bailey fair faeroes viking forties cromarty forth tyne"),
	strings.Fields("cello viola bassoon oboe cornet flugel tuba timpani celesta marimba glockenspiel clavichord harpsichord spinet virginal lute theorbo mandola bouzouki sitar sarod tabla erhu pipa koto shamisen kora balafon"),
	strings.Fields("saffron sumac cumin caraway cardamom fennel fenugreek nigella turmeric galangal paprika cayenne allspice mace nutmeg clove juniperberry tarragon chervil marjoram oregano savory sorrel lovage hyssop"),
	strings.Fields("otter badger marten stoat polecat lynx caracal serval ocelot margay jaguar cougar bobcat wolverine fisher ermine mink ferret genet civet binturong tayra grison coati kinkajou"),
	strings.Fields("barracuda bluefin bonito dorado grouper halibut kingfish mackerel mahi marlin mulloway sailfish snapper swordfish tarpon trevally turbot wahoo yellowfin albacore skipjack bream garfish"),
	strings.Fields("anvil bellows chisel crucible forge hammer mandrel tongs swage fuller hardy gimlet auger awl adze froe drawknife spokeshave rasp burin bodkin plumb trammel caliper vernier"),
	strings.Fields("atbara benue congo cunene kasai limpopo niger okavango orange rufiji ruvuma senegal shire tana volta zambezi amur irtysh lena ob tobol vilyuy yenisei indigirka kolyma"),
}

// roles are what GPU machines are named after.
var roles = strings.Fields("train gpu ml infer research llm dgx compute node worker accel cuda hgx tensor batch serve inference training model hpc cmp gn cn gpunode gpusrv mlnode ai aibox nn deep brain render sim batchgpu trn inf lab eng rd prod sci matrix core burst blade quad octo b8 hx sx px")

// jobs are the other machines on a network, with what people call them.
var jobs = map[string][]string{
	"bastion":   strings.Fields("bastion jump gw edge login jumpbox access ssh hop gate"),
	"monitor":   strings.Fields("mon monitor metrics prom obs watch stats telemetry nms"),
	"head":      strings.Fields("head ctl control master mgmt sched slurmctl admin cp controller"),
	"storage":   strings.Fields("nfs stor storage files fs san data vast filer array nas"),
	"registry":  strings.Fields("registry harbor images hub reg artifacts"),
	"git":       strings.Fields("git gitlab code scm repo forge src"),
	"mail":      strings.Fields("mail mx smtp post relay mta"),
	"database":  strings.Fields("db pg sql dbprod postgres rds pgsql maria"),
	"backup":    strings.Fields("backup bkp vaultbk veeam restore cold bak"),
	"dns":       strings.Fields("dns ns resolver named ipa"),
	"build":     strings.Fields("ci build runner jenkins cicd builder"),
	"directory": strings.Fields("ldap dc idm auth ad sso"),
	"proxy":     strings.Fields("proxy lb haproxy ingress www web"),
	"files":     strings.Fields("share smb cifs fileserver public dept drive"),
}

// synonyms are the words people use for what a catalogue entry holds. No word stands under two meanings, so names made
// from different meanings differ.
var synonyms = map[string][]string{
	"customers":   strings.Fields("customers clients accounts tenants subscribers orgs members"),
	"billing":     strings.Fields("billing invoices payments ledger receivables charges finance"),
	"users":       strings.Fields("users people identities profiles logins staff"),
	"usage":       strings.Fields("usage metering consumption quotas credits tokens-used"),
	"documents":   strings.Fields("documents docs corpus passages chunks kb knowledge library"),
	"tickets":     strings.Fields("tickets cases issues helpdesk incidents requests support"),
	"runbooks":    strings.Fields("runbooks playbooks procedures sops howtos ops-notes"),
	"chats":       strings.Fields("chats conversations transcripts dialogs sessions-log messages threads"),
	"prompts":     strings.Fields("prompts templates instructions system-prompts prompt-store"),
	"embeddings":  strings.Fields("embeddings vectors embeds dense features-text semantic"),
	"models":      strings.Fields("models weights artefacts model-store zoo releases"),
	"checkpoints": strings.Fields("checkpoints ckpt snapshots ckpts saves training-state"),
	"datasets":    strings.Fields("datasets training-data shards tokenised pretrain-data corpora"),
	"evaluations": strings.Fields("evals evaluations benchmarks scoring leaderboard regression"),
	"experiments": strings.Fields("experiments runs sweeps trials ablations studies"),
	"logs":        strings.Fields("logs applogs syslog journal eventlog logstream"),
	"audit":       strings.Fields("audit audit-trail access-log compliance history changelog"),
	"metrics":     strings.Fields("metrics timeseries telemetry stats measurements gauges"),
	"backups":     strings.Fields("backups dumps nightly bkp archive offsite cold-copies"),
	"config":      strings.Fields("config settings conf configuration params cfg"),
	"secrets":     strings.Fields("secrets credentials creds keys keyring vaulted"),
	"deploy":      strings.Fields("deploy deployments rollout delivery release-train cd infra-live"),
	"inference":   strings.Fields("inference serving predict generation completions llm-api gateway"),
	"training":    strings.Fields("training train pretrain finetune sft trainer"),
	"scheduler":   strings.Fields("scheduler queue-manager dispatcher orchestrator allocator jobs-ctl"),
	"platform":    strings.Fields("platform foundation core-infra shared base common"),
	"web":         strings.Fields("web frontend site console-ui webapp portal-ui dashboard-ui"),
	"homes":       strings.Fields("homes home-dirs userdata homedirs workspaces personal"),
	"cooling":     strings.Fields("cooling chillers crah hvac cdu thermal chilled-water"),
	"power":       strings.Fields("power pdu ups energy feeds rack-power busbar"),
	"doors":       strings.Fields("doors access-control entry badges mantrap locks"),
	"orders":      strings.Fields("orders purchases sales bookings transactions checkouts"),
	"media":       strings.Fields("media images-raw frames video assets captures"),
	"sensors":     strings.Fields("sensors devices probes environment readings nodesense"),
	"search":      strings.Fields("search catalog items listings products inventory"),
	"events":      strings.Fields("events activity stream clickstream signals notifications"),
	"scratch":     strings.Fields("scratch tmp-data sandbox playground staging-area work"),
	"registry":    strings.Fields("containers docker-images oci images-prod registry-data"),
}

var envs = strings.Fields("prod prd live production p stage staging main core")

var given = strings.Fields("Aaron Aditi Agnes Ahmed Aisha Alan Alejandra Amelia Amit Ana Andrei Anika Anton Arjun Astrid Beatriz Ben Bilal Birgit Bruno Camille Carlos Chen Chloe Claire Daniel Deepa Diego Dmitri Elena Elif Emeka Emma Erik Fatima Felix Fiona Gabriel Grace Hannah Haruto Helena Hugo Ibrahim Ines Ingrid Isaac Ivan Jack Jamal Jana Javier Jia Jonas Julia Kai Karin Kenji Kofi Lars Laura Leila Leo Lina Lucas Luisa Magnus Mai Marco Maria Mateo Mei Mia Mikael Miriam Nadia Nikhil Nina Noah Nora Oliver Omar Oscar Owen Paula Pedro Petra Priya Rafael Rania Ravi Rosa Rui Ruth Sam Sanjay Sara Sergei Shirin Simon Sofia Stefan Sven Tara Tariq Thomas Tomas Uma Valentina Victor Wei Yara Yusuf Zara Zoe")

var family = strings.Fields("Abbott Aguilar Ahmadi Andersen Baker Banerjee Barros Bauer Becker Bennett Berg Bianchi Blake Boateng Bose Carter Castro Chandra Chen Costa Cruz Das Dawson Delgado Desai Dietrich Doyle Dubois Eriksen Farah Fernandez Fischer Fleming Fontaine Fraser Fujita Garcia Gill Goldberg Gomez Grant Greene Gupta Haddad Hansen Hart Hassan Hayashi Hoffman Holm Hughes Hussain Ibarra Ito Ivanova Iyer Jansen Jensen Joshi Kaplan Karlsson Kaur Keller Khan Kim Kovac Kowalski Kumar Lam Larsen Lee Lehmann Lewis Li Lim Lindberg Lopez Lund Mancini Marino Martins Mehta Mendes Meyer Mishra Moreau Morgan Mueller Murphy Nair Nakamura Navarro Nguyen Nielsen Novak Nwosu Obrien Okafor Olsen Ortiz Osman Owens Park Patel Pereira Petrov Pham Popescu Quinn Rahman Ramos Rao Reyes Ricci Rossi Roth Russo Saito Santos Sato Schmidt Schneider Sharma Shaw Silva Singh Sokolov Song Suzuki Takeda Tan Torres Tran Turner Vargas Vasquez Verma Vogel Wagner Walsh Wang Watts Weber Wong Wu Yamada Yilmaz Zhang Zhou Zimmer")
