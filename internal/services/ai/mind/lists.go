package mind

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Lists of things, plans, recipes, and what is said when nothing else fits.

var kinds = func() map[string][]string {
	out := map[string][]string{}
	for k, l := range map[string]string{
		"fruits":                     "Apple,Banana,Orange,Mango,Strawberry,Grape,Pineapple,Peach,Kiwi,Cherry,Pear,Blueberry",
		"vegetables":                 "Carrot,Broccoli,Spinach,Potato,Onion,Tomato,Cucumber,Zucchini,Cauliflower,Bell pepper",
		"animals":                    "Dog,Cat,Elephant,Lion,Penguin,Dolphin,Fox,Giraffe,Owl,Otter,Kangaroo,Horse",
		"birds":                      "Robin,Eagle,Sparrow,Owl,Heron,Kingfisher,Crow,Swan,Hummingbird",
		"colors,colours":             "Red,Blue,Green,Yellow,Purple,Orange,Black,White,Teal,Pink",
		"countries":                  "France,Japan,Brazil,Canada,Kenya,India,Australia,Norway,Mexico,Egypt,Vietnam,Portugal",
		"cities":                     "Tokyo,Paris,New York,London,Sydney,Istanbul,Cairo,Buenos Aires,Singapore,Lisbon",
		"european countries":         "France,Germany,Italy,Spain,Portugal,Poland,Sweden,Greece,Austria,Ireland",
		"programming languages":      "Python,JavaScript,Java,C++,Go,Rust,TypeScript,C#,Ruby,Swift,Kotlin",
		"sports":                     "Soccer,Basketball,Tennis,Swimming,Volleyball,Cricket,Cycling,Hockey,Rugby",
		"musical instruments":        "Piano,Guitar,Violin,Drums,Flute,Cello,Trumpet,Saxophone",
		"flowers":                    "Rose,Tulip,Sunflower,Lily,Daisy,Orchid,Lavender,Peony",
		"hobbies":                    "Reading,Gardening,Photography,Cooking,Hiking,Drawing,Chess,Knitting,Playing an instrument",
		"baby names,girl names":      "Emma,Olivia,Sofia,Amelia,Clara,Nora,Isla,Maya",
		"names,boy names":            "Liam,Noah,Oliver,Leo,Theo,Elias,Lucas,Henry",
		"cat names,pet names":        "Luna,Milo,Oliver,Cleo,Simba,Nala,Biscuit,Pepper",
		"dog names":                  "Max,Bella,Charlie,Daisy,Rocky,Cooper,Ruby,Buddy",
		"movies,films":               "The Shawshank Redemption,The Godfather,Spirited Away,The Matrix,Parasite,Casablanca,Inception,Pulp Fiction",
		"books,novels":               "1984 by George Orwell,Pride and Prejudice by Jane Austen,The Great Gatsby by F. Scott Fitzgerald,To Kill a Mockingbird by Harper Lee,Dune by Frank Herbert,Crime and Punishment by Fyodor Dostoevsky,The Hobbit by J.R.R. Tolkien",
		"linux commands":             "`ls` lists files,`cd` changes directory,`grep` searches text,`find` finds files,`chmod` changes permissions,`tar` packs archives,`ps` lists processes,`df` shows disk space",
		"linux distributions":        "Ubuntu,Debian,Fedora,Arch Linux,openSUSE,Alpine,Linux Mint",
		"machine learning,ai models": "Linear regression,Decision trees,Random forests,Support vector machines,Neural networks,k-means clustering",
		"names for a tech startup,startup name,startup names,company name,company names,brand name,brand names,names for a company,names for a startup,names for my company,names for my startup,business name": "Northlight,Tidemark,Cobalt Lane,Fernway,Brightloop,Quill & Bolt,Stackwise,Halden,Lumen Works,Openfield",
		"startup idea,business ideas":    "A repair service for household electronics that comes to the customer,Meal planning for people with food allergies,Bookkeeping for freelancers at a flat monthly price,A tool library for a neighborhood,Language practice by phone for older learners,Scheduling software for small clinics",
		"gift":                           "A good notebook and pen,Tickets for something they'd enjoy,A framed photo of a shared memory,A cooking class,A plant that is hard to kill,A subscription to a magazine they read",
		"healthy snacks,snacks":          "Apple slices with peanut butter,Greek yogurt with berries,Hummus with carrots,A handful of nuts,Boiled eggs,Popcorn without butter",
		"breakfast":                      "Oatmeal with fruit,Eggs on toast,Yogurt with granola,A banana and peanut butter smoothie,Avocado toast",
		"dinner":                         "Vegetable stir-fry with rice,Baked salmon with potatoes,Chickpea curry,Pasta with tomato and basil,Chicken tacos",
		"productivity,time management":   "Decide the one thing that matters most before you open your inbox,Work in blocks of 25 to 50 minutes with short breaks,Turn off notifications while you work,Group small tasks together,Write tomorrow's list before you stop today",
		"studying,study tips":            "Test yourself instead of rereading,Spread the sessions over several days,Explain the topic aloud in simple words,Mix related topics,Sleep before the exam",
		"date ideas":                     "Cook a dish neither of you has made,Visit a museum and pick a favorite piece each,Walk a part of town you don't know,Go to an open-mic night,Have a picnic at sunset",
		"icebreaker,questions to ask":    "What's the best thing you've eaten lately?,What did you want to be as a child?,Which skill would you learn if it took no time?,What's a place you'd go back to?,What have you changed your mind about?",
		"words that rhyme,adjectives":    "Bright,Quiet,Curious,Steady,Gentle,Bold,Vivid,Honest",
		"nouns":                          "River,Lamp,Window,Garden,Engine,Letter,Bridge,Storm",
		"verbs":                          "Run,Build,Listen,Carry,Write,Discover,Mend,Climb",
		"emojis":                         "😀,🚀,🌱,🎉,☕,🌊,🔥,📚",
		"oceans":                         "Pacific Ocean,Atlantic Ocean,Indian Ocean,Southern Ocean,Arctic Ocean",
		"continents":                     "Africa,Antarctica,Asia,Australia,Europe,North America,South America",
		"databases":                      "PostgreSQL,MySQL,SQLite,MongoDB,Redis,Cassandra,ClickHouse",
		"presidents":                     "George Washington,Abraham Lincoln,Theodore Roosevelt,Franklin D. Roosevelt,John F. Kennedy,Barack Obama",
		"blog,content ideas,video ideas": "A mistake you made and what it taught you,A day of your work in ten pictures,The question customers ask most,A comparison of two tools you've used,How you would start again from zero",
	} {
		v := regexp.MustCompile(`,\s*`).Split(l, -1)
		for x := range strings.SplitSeq(k, ",") {
			out[x] = v
		}
	}
	return out
}()

var (
	listing2 = regexp.MustCompile(`\b(?:list|name|give (?:me|us)|tell me|suggest|recommend|provide|write|generate|show me|need|want|what are|come up with|brainstorm)\b(?: me| us)?(?: a list of| the| some| any| a few| of)*\s*(?:top |random |different |popular |common |famous |best |good |unique |creative |fun )*(\d{1,2})?\b`)
	inPart   = regexp.MustCompile(`\b(?:africa|asia|europe|(?:north |south )?america|oceania)\b`)
	starting = regexp.MustCompile(`(?:start(?:s|ing)?|begin(?:s|ning)?) with (?:the letter )?["']?([a-z])\b`)
	recipes  = [][2]string{
		{"pancake", "**Pancakes** (serves 4)\n\n- 200 g flour, 2 tsp baking powder, 1 tbsp sugar, a pinch of salt\n- 300 ml milk, 1 egg, 30 g melted butter\n\n1. Whisk the dry ingredients, then stir in the milk, egg and butter. A few lumps are fine.\n2. Let the batter rest for 5 minutes.\n3. Cook over medium heat until bubbles form, flip, and cook another minute."},
		{"cookie", "**Chocolate chip cookies** (about 24)\n\n- 225 g soft butter, 150 g brown sugar, 100 g white sugar\n- 2 eggs, 1 tsp vanilla, 280 g flour, 1 tsp baking soda, 1/2 tsp salt, 300 g chocolate chips\n\n1. Beat the butter and sugars, then add the eggs and vanilla.\n2. Mix in the flour, baking soda and salt, then the chocolate.\n3. Bake spoonfuls at 180 °C (350 °F) for 10 to 12 minutes. They firm up as they cool."},
		{"carbonara", "**Spaghetti carbonara** (serves 4)\n\n- 400 g spaghetti, 150 g guanciale or pancetta, 4 egg yolks and 1 whole egg, 80 g pecorino, black pepper\n\n1. Fry the guanciale slowly until crisp.\n2. Mix the eggs, cheese and plenty of pepper.\n3. Toss the drained pasta with the guanciale off the heat, then stir in the egg mixture with a splash of pasta water until creamy."},
		{"omelet", "**Omelette** (serves 1)\n\n- 3 eggs, a knob of butter, salt, a filling you like\n\n1. Beat the eggs with a pinch of salt.\n2. Melt the butter over medium heat, pour in the eggs and pull the edges to the middle as they set.\n3. While the top is still soft, add the filling, fold and slide it onto a plate."},
		{"soup", "**Simple vegetable soup** (serves 4)\n\n- 1 onion, 2 carrots, 2 celery stalks, 2 potatoes, 1 can of tomatoes, 1 liter of stock, olive oil, thyme\n\n1. Soften the chopped onion, carrots and celery in oil for 8 minutes.\n2. Add the potatoes, tomatoes, stock and thyme.\n3. Simmer for 20 minutes, then season and blend half of it if you want it thicker."},
		{"bread", "**No-knead bread**\n\n- 400 g flour, 1 1/2 tsp salt, 1/4 tsp instant yeast, 300 ml water\n\n1. Stir everything together, cover, and leave for 12 to 18 hours.\n2. Fold it a few times and let it rest for an hour.\n3. Bake in a hot covered pot at 230 °C (450 °F) for 30 minutes, then 15 more without the lid."},
		{"cake", "**Basic sponge cake**\n\n- 200 g each of butter, sugar and self-raising flour, 4 eggs, 1 tsp vanilla, 2 tbsp milk\n\n1. Beat the butter and sugar until pale, then add the eggs one at a time.\n2. Fold in the flour, vanilla and milk.\n3. Bake in two lined tins at 180 °C (350 °F) for about 25 minutes."},
		{"curry", "**Chickpea curry** (serves 4)\n\n- 1 onion, 3 garlic cloves, a thumb of ginger, 2 tbsp curry powder, 2 cans of chickpeas, 1 can of tomatoes, 1 can of coconut milk\n\n1. Soften the onion, then add the garlic, ginger and curry powder for a minute.\n2. Add the rest and simmer for 20 minutes.\n3. Season with salt and lime, and serve with rice."},
	}
)

// lists gives some of a kind of thing.
func (q *question) lists() (string, bool) {
	low := head(q.low, 400)
	if hasWords(low, "recipe") || strings.Contains(low, "how to make") || strings.Contains(low, "how do i make") || strings.Contains(low, "how to cook") || strings.Contains(low, "how to bake") {
		for _, r := range recipes {
			if strings.Contains(low, r[0]) {
				return r[1], true
			}
		}
	}
	m := listing2.FindStringSubmatch(figures(low))
	if m == nil || aProgram.MatchString(low) && !strings.Contains(low, "programming languages") {
		return "", false
	}
	low = strings.Replace(figures(low), strings.TrimRight(m[0], "0123456789 "), " ", 1) // "name" is to be a verb here
	if m1, part := m[1], inPart.FindString(low); part != "" && strings.Contains(low, "countr") {
		var l []string
		for _, c := range countries() {
			if strings.EqualFold(c.part, part) || part == "america" && strings.HasSuffix(c.part, "America") {
				l = append(l, title(strings.TrimPrefix(c.name(), "the ")))
			}
		}
		n, _ := strconv.Atoi(m1)
		return strings.Join(q.some(l, max(n, pick(strings.Contains(low, "countries"), 5, 1))), ", "), len(l) > 0
	}
	best := ""
	for k := range kinds {
		if (len(k) > len(best) || len(k) == len(best) && k < best) && (hasWords(low, k) || hasWords(low, strings.TrimSuffix(k, "s")) && m[1] == "") {
			best = k
		}
	}
	if direct, _ := facts(); best == "" || slices.ContainsFunc(direct, func(f fact) bool { return matches(q.low, f.words) }) {
		return "", false
	}
	l := kinds[best]
	n, _ := strconv.Atoi(m[1])
	if n == 0 {
		n = pick(hasWords(low, best) && strings.HasSuffix(best, "s"), 5, 1)
	}
	if s := starting.FindStringSubmatch(low); s != nil {
		var fit []string
		for _, x := range l {
			if strings.HasPrefix(strings.ToLower(x), s[1]) {
				fit = append(fit, x)
			}
		}
		if len(fit) == 0 {
			return "", false
		}
		l = fit
	}
	l = q.some(l, n)
	switch {
	case strings.Contains(low, "comma"), len(l) == 1, q.only && len(l) < 8 && len(strings.Join(l, "")) < 100 && !strings.Contains(low, "line"):
		return strings.Join(l, ", "), true
	case strings.Contains(low, "bullet"):
		return "- " + strings.Join(l, "\n- "), true
	case strings.Contains(low, "one per line") || strings.Contains(low, "each on a new line"):
		return strings.Join(l, "\n"), true
	}
	for i := range l {
		l[i] = itoa(i+1) + ". " + l[i]
	}
	return strings.Join(l, "\n"), true
}

var (
	travel = regexp.MustCompile(`\b(?:trip|itinerary|vacation|holiday|travel|visit|week(?:end)? in|days? in)\b`)
	toCity = regexp.MustCompile(`\b(?:to|in|for|visit(?:ing)?|around)\s+([A-Z][\p{L}'-]+(?: [A-Z][\p{L}'-]+){0,2})`)
	inTime = regexp.MustCompile(`(\d{1,2})[ -]?(day|night|week)|(weekend|a week|one week)`)
	stay   = []string{"{Settle in and walk|Take an easy first walk through} the old center, {then dinner near where you're staying|and an early dinner}", "{The main museum in the morning|The biggest sight early, before the lines}, a {long lunch|local market} and a viewpoint at sunset", "A day trip {out of the city, by train if there is one|to the coast or the hills nearby}", "{A neighborhood away from the sights|One of the quieter districts}: {cafés, small shops and a park|coffee, a park and no schedule}",
		"{A food tour or cooking class|A market visit and a cooking class}, then {live music|an evening by the water}", "{Whatever you missed|The one thing you skipped}, {plus gifts|and time to sit somewhere good}, and {a slow last dinner|a last walk}", "{A bike ride or a boat trip|A walk along the water}, and a free afternoon"}
	training = regexp.MustCompile(`\b(?:workout|training|exercise|fitness|gym) (?:plan|routine|program|schedule)\b`)
	asTable  = regexp.MustCompile(`\btable\b`)
)

// plan lays out days.
func (q *question) plan() (string, bool) {
	low := head(q.low, 400)
	if training.MatchString(low) {
		return q.say("{Here's a simple week to start with|A balanced week could look like this}:\n\n- **Monday:** full body: squats, push-ups, rows, 3 sets of 8 to 12\n- **Tuesday:** 30 minutes of brisk walking or cycling\n- **Wednesday:** full body: lunges, overhead press, plank\n- **Thursday:** rest or stretching\n- **Friday:** full body: deadlifts, push-ups, rows\n- **Saturday:** something you enjoy outdoors\n- **Sunday:** rest\n\n{Add a little weight or a repetition each week.|Increase slowly.} {What equipment do you have?|Do you have any injuries I should plan around?}"), true
	}
	if !travel.MatchString(low) || !regexp.MustCompile(`\b(?:plan|itinerary|suggest|recommend|what (?:should|can|to)|ideas|schedule)\b`).MatchString(low) {
		return "", false
	}
	to := ""
	if m := toCity.FindStringSubmatch(q.last); m != nil && clean(m[1]) {
		to = m[1]
	}
	n := 3
	if m := inTime.FindStringSubmatch(q.num); m != nil {
		n, _ = strconv.Atoi(m[1])
		n = pick(m[3] == "weekend", 2, pick(m[3] != "" || m[2] == "week", 7, n))
	}
	n = min(max(n, 1), 7)
	order := append([]string{stay[0], stay[1]}, q.some(slices.Concat(stay[2:5], stay[6:]), 4)...)
	order = append(order, stay[5])
	if n < len(order) {
		order = append(order[:n-1:n-1], order[pick(n > 2, len(order)-1, n-1)])
	}
	var b strings.Builder
	b.WriteString(q.say("{Here's a relaxed outline|A plan that leaves room to breathe}"+pick(to == "", "", " for $1")+":\n", to))
	for i, s := range order {
		b.WriteString("\n**Day " + itoa(i+1) + ":** " + q.say(s) + ".")
	}
	b.WriteString(q.say("\n\n{What time of year are you going, and what do you like most: food, history or being outdoors?|Tell me your budget and what you enjoy, and I'll make it more specific.}"))
	return b.String(), true
}

// table compares things in the form of one.
func (q *question) table() (string, bool) {
	if !asTable.MatchString(q.low) || !regexp.MustCompile(`\b(?:markdown|comparison|create|make|show|draw|format|as a)\b`).MatchString(q.low) || aProgram.MatchString(q.low) {
		return "", false
	}
	if strings.Contains(q.low, "countr") || strings.Contains(q.low, "capital") {
		n := 3
		if m := inList.FindString(q.num); m != "" {
			n, _ = strconv.Atoi(m)
		}
		var b strings.Builder
		b.WriteString("| Country | Capital | Population |\n|---|---|---|")
		l := countries()
		for _, i := range q.r.Perm(60)[:min(max(n, 1), 20)] {
			b.WriteString("\n| " + title(strings.TrimPrefix(l[i].name(), "the ")) + " | " + l[i].capital + " | " + l[i].people + " million |")
		}
		return b.String(), true
	}
	return "", false
}

var (
	isCode    = regexp.MustCompile(`\b(?:write|create|build|make|implement|develop|generate|add|code)\b`)
	isWriting = regexp.MustCompile(`^\W*(?:please |can you |could you |i need you to |i want you to )*(?:write|draft|compose|create|generate|make|design|prepare|rewrite|rephrase|improve|edit|proofread|correct|paraphrase|translate|summari[sz]e)\b`)
	isHow     = regexp.MustCompile(`^\W*(?:how (?:do|can|to|should|would|could)|what(?:'s| is) the (?:best|easiest|right) way|teach me|help me|show me how|guide|steps to)\b`)
	isWhy     = regexp.MustCompile(`^\W*(?:why|what causes|what makes|for what reason)\b`)
	isYesNo   = regexp.MustCompile(`^\W*(?:is|are|do|does|did|can|could|should|would|will|has|have|was|were|am)\b`)
	isWhich   = regexp.MustCompile(`\b(?:which|better|versus|vs\.?|compare|choose|recommend|suggest|should i|pros and cons|best)\b`)
	isWho     = regexp.MustCompile(`^\W*(?:who|what|when|where|tell me about|explain|describe|define)\b`)
)

// unsure is for what no rule knows: a few words that fit the kind of question, and one back.
func (q *question) unsure() string {
	if f, ok := foreign[q.lang]; ok {
		return q.one(f.unsure)
	}
	if yes := regexp.MustCompile(`yes or no|yes/no|true or false|true/false`).FindString(q.low); yes != "" {
		return q.one(pick(yes[0] == 't', []string{"True", "False"}, []string{"Yes", "No"})) + pick(q.only, "", ".")
	}
	if q.who.plays {
		return q.scene()
	}
	if strings.Contains(q.who.trade, "support") || strings.Contains(q.who.trade, "service") {
		return q.voice("{I'm sorry about that|Thanks for {writing|getting in touch|the message}|Sorry for the trouble|I see}{, and I'd {be glad|like} to help|}. {Could|Can|Would} you {give|send|tell} me {your|the} {order number|account email|email {on|of} the account}{, {and|plus} {when|how} {this|it} {began|started}|}? {{I'll|Then I'll} {look into it|check it|take it from there}|{Then|With that} we can {sort it out|get it fixed}}.")
	}
	t := pick(q.topic() == "", "this", q.topic())
	switch low := q.low; {
	case strings.Contains(low, "one word") || strings.Contains(low, "single word"):
		return q.one([]string{"Depends", "Unclear", "Context"})
	case len(q.last) > 900:
		return q.voice("{Thanks|Okay|All right|Got it}{,|:} {I've|I have} {read|gone through|been through|looked over} {it|all of it|what you sent|the text}. {{What|Now what} {would you like|do you want|should I do} {with it|next|from it}: {a summary|a short version|the main points}, {a check|corrections|an opinion}{,| or} {or|perhaps} {an answer to something|something else}?|{Which|What} {part|bit|section} {matters most|should I {focus|work} on|do you care about}?|<unclear>. <ask>}")
	case aProgram.MatchString(low) && isCode.MatchString(low):
		return q.voice("<sure>. <tell>{{an example of|a sample of} the {input|data} and {the|what} {result|output} {you expect|it should give}|{the|which} {language|version} {and|, plus} {the|any} {libraries|packages} {you use|to use|to avoid}|{what goes in|the input} {and|,} {what should come out|the output}{, and|, plus} {how errors {are|get} handled|any limits}}{|, {and {I'll|I can} {write|draft|put together} {it|a first version}|then {I'll|I can} {start|write it}}}.")
	case aProgram.MatchString(low):
		return q.voice("{{{Usually|Often|Most times|As a rule} {it's|this is|the cause is}|{I'd|I would} suspect} {the {versions|environment|configuration|paths|permissions|dependencies}|{a version|an encoding|a path} {mismatch|problem}}{ or {the {data|input|order of things}|something {cached|stale}}|<aside>}|{I'd|I would|You could} {look at|check} the {versions|environment|input|configuration|paths|permissions|dependencies} first}. {{Can|Could} you {paste|post|show me} {the {code|error|full error|command|traceback}|what you {ran|see|get}}?|{What|Which} {version|system|setup} {is this|are you} on?|{What|How much} have you {tried|checked} {already|so far}?}")
	case isWriting.MatchString(low):
		return q.voice("<sure>. <tell>{{who|the audience it} is for|{the|a rough} {length|tone|occasion}|{the|your} {main points|key facts}}{, {and|plus} {the {tone|style} {you like|you want|to use}|any {deadline|limits}|a rough length}|}{|, and {I'll|I can} {draft|write|start} {it|something}}.")
	case isHow.MatchString(low):
		return q.voice("{Start|Begin|I'd start|I would begin|Best to start} {small|with {the simplest|a tiny|one small|a rough} {version|case|step|example}|by hand, once}{, then|. Then|, and} {{add|change} {one thing|a piece|something small} at a time|{repeat|build on|extend} {it|what works}|{test|check} {each|every} {step|change}}. {{Where|How far} {are you|have you got} {now|with $1|so far}?|{What|Which part} {is|of $1 is} {hard|unclear|in the way}?|<ask>}", t)
	case isWhy.MatchString(low):
		return q.voice("{{Several|A few|A number of|Two or three} {things|causes|reasons|factors} {play into it|come together|add up|overlap}|{There's {rarely|seldom|hardly ever}|I doubt there's} {one|a single} {cause|reason}|{Partly|Mostly} {habit|history|cost|chance}<aside>}{, {and|with} {some|part} of it {practical|historical|chance|plain habit}|}. {<hinge>.|<ask>|What {have you noticed|do you see} {about $1|there}?|<case>}", t)
	case isYesNo.MatchString(low):
		return q.perhaps(t)
	case isWhich.MatchString(low):
		return q.voice("{{There's|I see} no {single|clear|one} {winner|best one|right answer}|{That|It} {varies|differs} {by|with} {need|taste|budget|person}|{Neither|None} {wins|is best} {everywhere|for everyone}|<hinge>}<aside>. <weigh>. {{What|Which} {are you {choosing between|comparing|using now}|{matters|counts} most{ to you|}}?|{Any|What are your} {must-haves|deal-breakers|limits}{ for $1|}?|<ask>}", t)
	case isWho.MatchString(low):
		return q.voice("{{I don't|I do not} {know|have} {much|enough|anything solid} {about|on} $1|$1 {isn't|is not} {something|a name} I {know|can place|recognize}|I {can't|couldn't} {place|pin down} $1|{Nothing|Little} {comes to mind|I'm sure of} {about|for} $1}{, {and|so} {I'd rather not|I'd better not|I won't} {guess|make it up}|}. {<more>|Where did you {see|hear|read|come across} {it|that}?|{Which|What} {field|area|country|context} is {it|that} from?}", t)
	}
	return q.voice("{<unclear>. <ask>|<sure>. <unclear>. <ask>|<unclear>: {an explanation|some ideas|a draft|a list}, {or {a finished text|something else}|perhaps}? <more>|<ask> <tell>{the {goal|outline|constraints}|an example}, and {we|I} can {start|go} from there.}")
}
