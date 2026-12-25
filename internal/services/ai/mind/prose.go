package mind

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Poems, stories, essays, jokes and letters. They are put together from sentences that can be said in several ways, so
// that no two are the same, and go by the names, the subject and the length that were asked for.

var (
	writes  = regexp.MustCompile(`^once upon a time|\b(?:write|suggest|tell|compose|create|give|generate|make|draft|continue|narrate|recite|sing)\b|\b(?:story|poem|haiku|limerick|joke|essay|sonnet|slogan|tag ?line|resume|dialogue)\b`)
	onWhat  = regexp.MustCompile(`\b(?:about|on|for|of|featuring|starring|where)\s+((?:the |an? |my |two |three |some )?[\p{L}'-]+(?:\s[\p{L}'-]+){0,5})`)
	nameIn  = regexp.MustCompile(`(?:named|called)\s+["']?([A-Z][\p{L}'-]{1,24})`)
	enders  = strings.Fields("who that which in with and where when using for by at on to from as whose is are was then make include including please named called having being")
	article = strings.Fields("the a an my two three some")
)

// theme is what a piece is to be about, with and without its article, and the name that its hero was given.
func (q *question) theme() (full, short, name string) {
	if m := nameIn.FindStringSubmatch(q.last); m != nil && clean(m[1]) {
		name = m[1]
	}
	from := q.last
	if m := regexp.MustCompile(`(?i)\b(?:about|topic:?|featuring|starring|titled?)\s`).FindStringIndex(from); m != nil {
		from = from[m[0]:]
		from = regexp.MustCompile(`(?i)^(?:topic:?|titled?)\s`).ReplaceAllString(from, "about ")
	}
	if m := onWhat.FindStringSubmatch(from); m != nil {
		w := strings.Fields(m[1])
		n := 0
		for n < len(w) && (n == 0 || !slices.Contains(enders, strings.ToLower(w[n]))) {
			n++
		}
		full = strings.Join(w[:n], " ")
	}
	if !clean(full) || regexp.MustCompile(`(?i)^(?:my own|me|you|it|this|that|your|\d)\b`).MatchString(full) {
		full = ""
	}
	short = full
	if a, rest, ok := strings.Cut(full, " "); ok && slices.Contains(article, strings.ToLower(a)) {
		short = rest
	}
	return full, short, name
}

// size is how many sentences or words are wanted; 0 when nobody said.
func (q *question) size() (sentences, words int) {
	if m := howLong.FindStringSubmatch(q.num); m != nil {
		n, _ := strconv.Atoi(m[1])
		switch m[2] {
		case "word":
			words = min(n, maxWords)
		case "sentence", "line":
			sentences = min(n, 40)
		case "paragraph":
			words = min(n*70, maxWords)
		}
	}
	if q.Long > 0 { // what cannot be sent need not be written
		words = min(pick(words == 0, maxWords, words), max(q.Long, 20))
		if q.Long >= maxWords && howLong.FindString(q.num) == "" {
			words = 0
		}
	}
	return sentences, words
}

// verse writes poems, stories, essays and jokes.
func (q *question) verse() (string, bool) {
	low := head(q.low, 1200)
	if abroadVerse[q.lang] != nil && regexp.MustCompile(`诗|стих|poema|poème|gedicht|poesia|詩|俳句|시를`).MatchString(low) {
		return q.poem(), true
	}
	if m := posting.FindStringSubmatch(low); m != nil {
		return q.post(m[1]), true
	}
	if !writes.MatchString(low) || strings.Contains(low, "user story") || strings.Contains(low, "cover letter") {
		return "", false
	}
	switch {
	case hasWords(low, "joke") || hasWords(low, "jokes") || strings.Contains(low, "make me laugh") || hasWords(low, "pun"):
		return q.joke(), true
	case hasWords(low, "haiku") || hasWords(low, "haikus"):
		return q.haiku(), true
	case hasWords(low, "limerick"):
		return q.limerick(), true
	case regexp.MustCompile(`\b(?:tag ?lines?|slogans?|motto|catch ?phrase)\b`).MatchString(low):
		return q.slogan(), true
	case regexp.MustCompile(`\b(?:resume|cv|curriculum vitae)\b`).MatchString(low):
		return q.say("**[Your name]**\n[City] · [email] · [phone] · [LinkedIn]\n\n**Summary**\n[Job title] with [number] years of experience in [field]. {Known for|Strong in} [two strengths], most recently at [company].\n\n**Experience**\n*[Job title]*, [company], [dates]\n- [What you did], which {led to|resulted in} [result, with a number]\n- [A second achievement with a number]\n\n**Skills**\n[Five to eight skills from the job advertisement that you have]\n\n**Education**\n[Degree], [school], [year]\n\n{Send me your real experience and the job ad, and I'll fill it in.|If you paste your work history, I'll turn it into bullet points with results.}"), true
	case regexp.MustCompile(`\b(?:dialogue|conversation|script) between\b`).MatchString(low):
		return q.talkOf(), true
	case strings.HasPrefix(low, "once upon a time") && len(low) < 200:
		return q.tale(), true
	case regexp.MustCompile(`\b(?:poems?|sonnet|rhymes?|verses?|lyrics|song|ballad|ode|rap)\b`).MatchString(low):
		return q.poem(), true
	case regexp.MustCompile(`\b(?:essay|article|blog ?post|report|speech|dissertation|paper|write-up)\b`).MatchString(low):
		return q.essay(), true
	case regexp.MustCompile(`\b(?:story|stories|tale|fable|fairy ?tale|narrative|fan ?fic\w*|chapter|novel|scene|plot|adventure|bedtime)\b`).MatchString(low):
		return q.tale(), true
	case regexp.MustCompile(`\b(?:write|compose|give me)\b.{0,20}\b(?:paragraphs?|\d+ (?:words|sentences)|sentences?|something|text)\b.{0,20}\b(?:about|on)\b`).MatchString(low):
		return q.essay(), true
	}
	return "", false
}

var jokes = []string{"Why do programmers prefer dark mode? Because light attracts bugs.", "There are 10 kinds of people: those who understand binary and those who don't.", "I told my computer I needed a break. It said it would go to sleep.", "Why did the scarecrow win an award? He was outstanding in his field.", "I'm reading a book about anti-gravity. It's impossible to put down.",
	"Why don't scientists trust atoms? They make up everything.", "I would tell you a UDP joke, but you might not get it.", "What do you call a fish with no eyes? A fsh.", "Why did the bicycle fall over? It was two-tired.", "Parallel lines have so much in common. It's a shame they'll never meet.", "What do you call a bear with no teeth? A gummy bear.", "Why was the math book sad? It had too many problems.",
	"A SQL query walks into a bar, goes up to two tables and asks: \"May I join you?\"", "I used to be addicted to the hokey pokey, but I turned myself around.", "Why can't a nose be 12 inches long? Because then it would be a foot.", "What's orange and sounds like a parrot? A carrot.", "How do you organize a space party? You planet.", "Why did the coffee file a police report? It got mugged."}

func (q *question) joke() string {
	for _, about := range []string{"program", "computer", "cat", "dog", "math", "science", "coffee", "space", "book", "fish"} {
		if !strings.Contains(q.low, about) {
			continue
		}
		var l []string
		for _, j := range jokes {
			low := strings.ToLower(j)
			if strings.Contains(low, about) || about == "program" && regexp.MustCompile(`binary|sql|udp`).MatchString(low) || about == "science" && strings.Contains(low, "atoms") {
				l = append(l, j)
			}
		}
		if len(l) > 0 {
			return q.one(l)
		}
	}
	n := 1
	if m := regexp.MustCompile(`\b(\d{1,2}) (?:\w+ )?(?:jokes|puns)`).FindStringSubmatch(q.num); m != nil {
		n, _ = strconv.Atoi(m[1])
	}
	if l := q.some(jokes, n); n > 1 {
		for i := range l {
			l[i] = itoa(i+1) + ". " + l[i]
		}
		return strings.Join(l, "\n")
	}
	return q.one(jokes)
}

var posting = regexp.MustCompile(`\b(?:write|draft|create|generate|compose|make)\b.{0,30}\b(tweet|linkedin|instagram|facebook|social media|product description|caption|announcement|bio)\b`)

// post is a short text for a network or a shop.
func (q *question) post(kind string) string {
	full, short, _ := q.theme()
	if full == "" {
		return q.say("{Sure!|Happy to.} {What is it about, and who will read it?|What's the topic, and what tone would you like?}")
	}
	switch kind {
	case "product description":
		return q.say("**$2**\n\n{Made for people who use it every day.|Simple, sturdy and ready when you are.} {This $1|The $1} {does its job without fuss|gets the small things right}: {comfortable to use for hours, easy to set up and built to last|light, reliable and pleasant to handle}.\n\n- {Works out of the box|Ready in a minute}\n- {Solid build with careful details|Durable materials}\n- {Fits into any setup|Goes where you go}\n\n{Tell me the exact features and the audience, and I'll sharpen it.|Send me the specs and I'll work them in.}", strings.ToLower(short), title(short))
	case "tweet", "caption", "instagram", "facebook", "social media", "announcement", "bio":
		return q.say("{We talk about $1 as if it were far off. It's already in the small things we do every day.|The best thing about $1? It makes you ask better questions.|Hot take: $1 is less about the hype and more about the habits.|$2 won't change everything overnight. But it will change what you try tomorrow.}{| What do you think?}{| ✨| 🚀}", full, title(full))
	}
	return q.say("{I'm happy to share some news: $1!|Big step today: $1!}\n\n{I'm grateful to everyone who helped me get here|Thank you to the people who taught me so much along the way}, and {I can't wait to learn from the new team|excited about what comes next}.\n\n{If you're working on something similar, I'd love to hear about it.|Let's stay in touch!}", full)
}

// talkOf is a short conversation about the subject.
func (q *question) talkOf() string {
	full, _, _ := q.theme()
	l := q.some(people, 2)
	return q.say("**$1:** {You've been quiet all evening. What is it?|Can I ask you something?}\n**$2:** {It's|Go on. Is it} about $3{.|?}\n**$1:** {Again?|I thought we had settled that.}\n**$2:** {We never did. We just stopped talking about it.|You settled it. I only nodded.}\n**$1:** {Fair enough.|That's true.} {So what would you do?|Then tell me what you really think.}\n**$2:** {Start small, and be honest about what it costs.|Less than you'd expect, and sooner than you'd like.}\n**$1:** {You make it sound easy.|I hate it when you're right.}\n**$2:** {It isn't. That's why I brought soup.|It's only easy to say.}", l[0], l[1], pick(full == "", "yesterday", full))
}

// slogan is a line for a business. $1 is what it sells or does.
func (q *question) slogan() string {
	_, short, _ := q.theme()
	short = regexp.MustCompile(`(?i)\s*\b(?:shop|store|company|business|brand|startup|restaurant|app|agency|website|bar|caf[eé]|bakery|studio)$`).ReplaceAllString(short, "")
	if short == "" {
		short = "good things"
	}
	n := 1
	if m := regexp.MustCompile(`\b(\d{1,2}) (?:\w+ )?(?:tag ?lines|slogans)`).FindStringSubmatch(q.num); m != nil {
		n, _ = strconv.Atoi(m[1])
	}
	l := q.some([]string{"{Life's short. Have the $1.|Life is better with $1.}", "$2, {made with care|done right}.", "{Come for the $1, stay for the smile.|Come for the $1. Stay a while.}", "{Good days start with $1.|Every day deserves good $1.}", "$2 worth {crossing town|the detour} for.", "{Small batches. Big smiles.|Made fresh. Shared happily.}", "The $1 you'll {tell your friends about|dream about}.", "{Less fuss. More $1.|Simply $1. Simply good.}"}, n)
	for i := range l {
		l[i] = q.say(l[i], strings.ToLower(short), title(strings.ToLower(short)))
		if len(l) > 1 {
			l[i] = itoa(i+1) + ". " + l[i]
		} else if !q.only {
			l[i] = q.say("{$1|\"$1\"|**$1**}", l[i])
		}
	}
	return strings.Join(l, "\n")
}

func (q *question) haiku() string {
	full, short, _ := q.theme()
	first := q.one([]string{"Quiet morning light", "Cold rain on the roof", "The last train has left", "Fog over the lake"})
	if n := beats(short); short != "" && n < 5 {
		first = title(short) + q.one([][]string{nil, {" in morning light", " on the long road", " under the moon"}, {" in the dawn", " after rain", " at the gate"}, {", so still", " at dusk"}, {" waits", " sleeps"}}[n])
	} else if beats(full) == 5 {
		first = title(full)
	}
	return first + ",\n" + q.one([]string{"time leaves its color slowly", "the day goes on without us", "a small wind moves the branches", "one bird calls and then nothing", "the river carries the sky", "somebody has left a lamp"}) + ",\n" + q.one([]string{"nothing stays the same.", "and then it is gone.", "the evening listens.", "the door is open.", "winter is so near.", "I stand and forget."})
}

func (q *question) limerick() string {
	_, short, name := q.theme()
	if name == "" {
		name = q.one([]string{"Lou", "Sue", "Drew", "Hugh"})
	}
	return q.say("There once was {a baker|a sailor|a teacher|a coder} named $1,\nWho {always had|never lacked} something to do;\n{With $2 in tow|Though the pay was quite low}\n{And nowhere to go,|And the progress was slow,}\nThey {still made it home before two|finished the job, and yours too}.", name, pick(short == "", "a dog", short))
}

// stanzas are four lines each that rhyme. $1 is the subject with its article, $2 without.
var stanzas = []string{
	"I went to look for $1 today\nand found it {waiting|standing} by the door.\nIt had so very much to say,\nI stayed to hear a little more.",
	"The light went slowly off the wall,\nthe street grew quiet, lamp by lamp.\nI had not known it, after all,\nand walked home lighter through the damp.",
	"There is a kind of silence here\nthat only $1 can explain:\na thing both far away and near,\nlike distant thunder after rain.",
	"{They say|I've heard} the years will wear it thin,\nthat nothing {bright|good} was built to last.\nBut something in it lets you in\nand holds you gently to the past.",
	"The morning comes, the kettle sings,\nthe window fills with {gold|blue} and gray,\nand I remember all the things\nthat $1 {taught|gave} me on the way.",
	"So if you ask me what I keep\nfrom all the roads that I have known,\nit's $1, before I sleep,\nand not a mile of it alone.",
	"The wind has nothing left to prove,\nthe trees have let their colors go,\nand still I feel the seasons move\nin everything I thought I'd know.",
	"No map will ever show the place,\nno clock will ever tell the hour,\nbut there is $1, there is grace,\nand now and then a sudden flower.",
}

// abroadVerse are poems in the languages that these cannot be put together in.
var abroadVerse = map[string][]string{
	"chinese":    {"春风轻轻过小桥，\n柳影摇摇映水潮。\n一夜细雨花初醒，\n满城新绿上枝梢。", "窗外的雨停了，\n屋檐还在说话。\n我把灯留给夜晚，\n把路留给明天。", "山高月小夜初凉，\n一叶扁舟过远乡。\n莫问归期何处是，\n江声伴我入星光。"},
	"russian":    {"Над тихой рекой опускается вечер,\nИ гаснет в воде золотая заря.\nСтарый фонарь зажигает нам свечи,\nИ день уплывает, ни с кем не споря.", "Шумит за окном осторожный прибой,\nУносит слова и приносит покой.\nА утром, едва засветлеет вода,\nЯ вспомню, зачем возвращаюсь сюда."},
	"spanish":    {"El mar me cuenta despacio\nlo que la noche calló,\ny la espuma, blanco espacio,\nborra lo que el viento escribió.", "Camina la luna sola\npor la orilla del jardín,\ny en el rumor de cada ola\nempieza lo que no tiene fin."},
	"french":     {"Le soir descend sur la rivière,\nun dernier oiseau s'est posé,\net dans la chambre, la lumière\ngarde un peu du jour effacé.", "La pluie écrit sur la fenêtre\ndes mots que nul ne sait garder ;\ndemain peut-être, on verra naître\nun chemin neuf dans le verger."}, //nolint:misspell // French
	"german":     {"Der Abend legt sich auf die Felder,\nein Vogel ruft, dann wird es still.\nEs rauschen leise nur die Wälder,\nals ob die Nacht erzählen will.", "Am Fenster zieht der Regen Kreise,\ndas Licht im Zimmer wird so klein.\nWer lange zuhört, merkt ganz leise:\nMan ist im Stillen nicht allein."},
	"italian":    {"La sera scende piano sulla riva,\ne il mare porta via la luce d'oro;\nresta una voce, quasi fuggitiva,\nche canta sola, e pare quasi un coro."},
	"portuguese": {"O mar devolve à areia o que era seu,\ne a tarde vai-se embora devagar;\nno céu, a cor que o dia me esqueceu\nacende uma janela sobre o mar."},
	"japanese":   {"春の風\n窓をたたいて\n花が散る", "雨あがり\n水たまりにも\n空ひとつ"},
	"korean":     {"봄바람이 창문을 두드리면\n묵은 겨울이 자리를 비우고\n작은 꽃 하나가\n조용히 이름을 말한다."},
}

func (q *question) poem() string {
	if l := abroadVerse[q.lang]; l != nil {
		return q.one(l)
	}
	full, short, _ := q.theme()
	if full == "" {
		full, short = q.one([]string{"the sea", "the rain", "the moon", "the road"}), ""
	}
	n := 3
	if lines, words := q.size(); lines > 0 {
		n = max(1, (lines+3)/4)
	} else if words > 0 {
		n = min(max(1, words/26), 6)
	}
	if strings.Contains(q.low, "short") {
		n = 2
	}
	l := q.some(stanzas[1:], n-1)
	with := stanzas[[]int{0, 2, 4}[q.r.IntN(3)]] // the subject comes at the start
	l = append([]string{with}, slices.DeleteFunc(l, func(s string) bool { return s == with })...)
	for i := range l {
		l[i] = q.say(l[i], full, short)
	}
	s := strings.Join(l, "\n\n")
	if q.r.IntN(2) == 0 && !q.only && short != "" {
		s = "**" + title(short) + "**\n\n" + s
	}
	return s
}

// A plot is told in the order of its sentences, of which some may be left out. $1 is the hero with what it is, $2 the
// hero for short, $3 a place, $4 somebody else.
var plots = [][]string{
	{ // something is found
		"{On the edge of|Not far from|Just outside} $3 there lived $1.", "{Nobody paid $2 much attention|People knew $2 mostly by sight}, which {suited everyone|was how $2 preferred it}.", "{One morning|One gray morning|On the first cold day of the year}, $2 found a small brass key lying {on the step|in the grass|under the window}.",
		"It fitted nothing in the house.", "So $2 {tried|took it to} every door in $3, one after another, {politely|patiently}, until {the evening|it was dark}.", "$4 {laughed|shook their head} and said {some keys are only meant to be kept|the lock had probably been gone for years}.", "But $2 {kept looking|would not let it go}.",
		"Behind the old mill, half covered in ivy, was a door no higher than a chair.", "The key turned as if it had been oiled the day before.", "Inside there was {no treasure|nothing golden}, only a table set for two and a lamp still warm.", "{$4 arrived a moment later, out of breath|A voice behind said, \"I hoped it would be you\"}, and the two of them sat down.", "{After that|From then on}, $2 was never quite so easy to overlook.",
	},
	{ // a journey against the weather
		"{$4 had asked for only one thing|There was one thing left to do before winter}: that somebody carry the letter {over the pass|across the bay} before the snow.", "$1 {said yes before thinking about it|was the only one who said yes}.", "The road out of $3 was {easy at first|dry and empty}, and $2 {hummed|counted the milestones}.",
		"By noon the wind had turned.", "By evening there was no road at all.", "$2 {could have gone back|thought about turning round}, and {for a while stood there deciding|nobody would have said a word}.", "Then {a light showed|a bell rang}, faint and regular, somewhere ahead.",
		"It took {half the night|three more hours} to reach it.", "An old woman opened the door, read the envelope and {began to laugh|sat down very suddenly}.", "\"{Thirty years|Eleven years},\" she said. \"{I had stopped waiting|I was sure it had been lost}.\"", "In the morning the sky was clear, and the way back {seemed half as long|took no time at all}.", "$2 never learned what the letter said, and {never needed to|found that it did not matter}.",
	},
	{ // a contest
		"Every {spring|autumn}, $3 held a contest, and every year the same person won it.", "This time $1 {put a name on the list|signed up on the last day}.", "\"{You?|Really?}\" said $4, not unkindly.", "$2 {practiced|worked} at night, when {the square was empty|nobody could watch}, and got it wrong {in every way there was|again and again}.",
		"{A week before|Two days before}, something finally {clicked|went right}, and then went wrong again.", "On the day itself the whole town came.", "The champion went first and was, as always, perfect.", "Then it was $2's turn, and {for a long moment nothing happened|there was a silence}.",
		"What $2 did next was not perfect at all, but it was {new|like nothing they had seen}, and people {leaned forward to see it|forgot to cough}.", "The judges argued for an hour.", "In the end they {gave the cup to the champion, as always|split the prize}, but it was $2 that {the children tried to copy on the way home|everyone talked about that winter}.", "The next year there were {forty|thirty} names on the list.",
	},
	{ // a mistake put right
		"It was $1 who {broke|had broken} the clock in $3, though {nobody knew it|nobody had asked}.", "Without it {the bakers were late, the school was early|nothing happened when it should}, and {people began to blame each other|tempers grew short}.", "$2 {meant to say something the first day|had a confession ready}, and then the second, and then it seemed too late.",
		"Instead, $2 went up the tower at night with {a lantern and a borrowed book|a candle and a set of tools}.", "The book was no help, but {the clock itself was patient|the wheels made a kind of sense}.", "On the {fifth|ninth} night there were footsteps on the stairs.", "\"I thought so,\" said $4, and held up {a small missing wheel|the spring that had been missing all along}.",
		"They worked until {it was light|the birds began}, {hardly speaking|arguing cheerfully}.", "At six o'clock the bell rang, for the first time in weeks, and windows opened all over $3.", "\"{Are you going to tell them?|Will you say it was you?}\" asked $4.", "$2 {did, that same morning|took a breath, and went down to do it}.", "{They were angry for about an hour|It was not as bad as $2 had feared}, and then they asked who would look after the clock from now on.",
	},
	{ // a visitor
		"{The stranger came on a Tuesday|The visitor arrived with the evening bus}, which was the first odd thing, because nothing ever happened in $3 on a Tuesday.", "It was $1, {carrying a single suitcase|with a map that was forty years old}.", "\"I'm looking for {the garden|the orchard},\" said $2.", "There was no {garden|orchard} in $3, and $4 {said so|told the visitor as much}.",
		"$2 {thanked them and began to dig|only nodded, and the next day began to dig}.", "At first people {watched from behind the curtains|made jokes about it}.", "Then a boy brought water, and someone else brought {bulbs|a better spade}, and nobody quite remembered deciding to help.", "By {June|summer} there was a path, a bench and {eleven apple trees no taller than a child|the beginnings of a hedge}.",
		"\"You see,\" said $2, \"it was here {all the time|the whole time}. {It only needed finding|It was just early}.\"", "One morning the {suitcase|visitor} was gone.", "The {garden|orchard} is still there, and {on Tuesdays people leave the gate open|every spring somebody finds the old map pinned to the gate}, just in case.",
	},
	{ // an odd friendship
		"$1 and $4 had been {neighbors|rivals} for {years|as long as anyone could remember}, and in all that time {they had exchanged nine words|neither had said good morning first}.", "Then the {bridge washed away|power went out}, and $3 was cut off for a week.", "On the first evening $2 {knocked|stood at the fence}, holding {a pot of soup|half a loaf}.", "$4 {looked at it for a while|did not say thank you}, and fetched two {bowls|spoons}.",
		"They talked about the weather, because {there was plenty of it|it was the safest thing}.", "On the second evening they talked about {everything else|the thing nobody talked about}.", "It turned out the quarrel had been about {a borrowed ladder|a tree}, and that {neither of them had been there|each had been waiting for the other to apologize}.", "\"{That's a terrible reason|All that for a ladder},\" said $2.",
		"\"{It was a very good ladder|I know},\" said $4, and they both began to laugh.", "When the {bridge was mended|lights came back} they {hardly noticed|were still at the table}.", "{The fence is still there|Nobody has seen the ladder since}, but {it has a gate in it now|the soup pot goes back and forth every week}.",
	},
}

var (
	places    = strings.Split("the harbor town|the old quarter|a village called Orrin|the valley|the last station on the line|the island|a town called Marrow Bay|the northern coast|the hill country|a city of canals", "|")
	people    = strings.Fields("Mira Tomas Ada Jonah Lena Oskar Priya Felix Nadia Emil Rosa Idris Maren Theo Yuki Clara Hugo Anya Bruno Isla")
	jobsOf    = strings.Split("a clockmaker's apprentice|a retired sailor|a young cartographer|a lighthouse keeper|a baker who couldn't sleep|a quiet librarian|a night nurse|a bicycle courier", "|")
	asides    = []string{"{Somewhere a dog barked, and stopped.|The kettle had gone cold by then.}", "{It is strange what people get used to.|People say many things about that day, and most of them are nearly true.}", "The {light|sky} over the roofs was the color of {old paper|weak tea}.", "Nobody spoke for a while.", "{It smelled of rain and woodsmoke.|There was salt in the air, and a little smoke.}", "$2 {would think of that moment often|remembered it later in more detail than seemed likely}.", "$4 pretended not to have noticed.", "{A window closed somewhere above.|A door banged twice in the wind.}", "{There was no hurry now.|For once there was plenty of time.}"}
	storyless = regexp.MustCompile(`(?i)^(?:the )?(?:love|friendship|life|courage|war|hope|adventure|loss|time|christmas|space|nature|bravery)$`)
)

func (q *question) tale() string {
	full, short, name := q.theme()
	if name == "" {
		if w := regexp.MustCompile(`^[A-Z][a-z]+$`).FindString(short); w != "" && full == short {
			name = w
		}
	}
	hero, call := "", ""
	switch {
	case full == "" || storyless.MatchString(full) || strings.HasSuffix(short, "s") && full == short && name == "":
		if name == "" {
			name = q.one(people)
		}
		hero, call = name+", "+q.one(jobsOf), name
	case name != "" && short != name:
		hero, call = name+", "+pick(strings.HasPrefix(strings.ToLower(full), "the ") || full != short, full, a(short)), name
	case name != "":
		hero, call = name+", "+q.one(jobsOf), name
	default:
		hero, call = pick(full == short, a(short), full), "the "+short
		if w := strings.Fields(full); slices.Contains([]string{"my", "two", "three"}, strings.ToLower(w[0])) {
			call = full
		}
	}
	other := q.one(slices.DeleteFunc(slices.Clone(people), func(s string) bool { return s == name }))
	in := []string{hero, call, q.one(places), other}
	at := q.r.IntN(len(plots))
	plot := plots[at]
	sentences, words := q.size()
	n := len(plot)
	switch {
	case sentences > 0:
		n = sentences
	case words > 0:
		n = max(3, words/14)
	case strings.Contains(q.low, "short"):
		n = 9
	}
	var l []string
	if n < len(plot) { // the start, the end, and what is between them at even steps
		for i := range n {
			l = append(l, plot[i*(len(plot)-1)/max(n-1, 1)])
		}
		if !slices.ContainsFunc(l, func(s string) bool { return strings.Contains(s, "$1") }) { // the hero has to be in it
			l[0] = plot[slices.IndexFunc(plot, func(s string) bool { return strings.Contains(s, "$1") })]
		}
	} else {
		l = slices.Clone(plot)
	}
	if extra := n - len(l); extra > 0 {
		for _, s := range q.some(asides, extra) {
			l = slices.Insert(l, 2+q.r.IntN(len(l)-2), s)
		}
	}
	for next := 0; len(l) < n && next < len(plots); next++ { // and what came of it
		l = append(l, plots[(at+1+next)%len(plots)][2:]...)
	}
	l = l[:min(max(n, 1), len(l))]
	var b strings.Builder
	for i, s := range l {
		s = startCapital1(q.say(s, in...))
		switch {
		case i == 0:
		case n > 6 && i%4 == 0:
			b.WriteString("\n\n")
		default:
			b.WriteByte(' ')
		}
		b.WriteString(s)
	}
	return b.String()
}

// a puts the article before a noun.
func a(s string) string {
	return pick(s != "" && strings.ContainsRune("aeiouAEIOU", rune(s[0])), "an ", "a ") + s
}

func startCapital1(s string) string {
	if i := strings.IndexFunc(s, func(c rune) bool { return c != '"' }); i > 0 {
		return s[:i] + title(s[i:])
	}
	return title(s)
}

var (
	openings = []string{
		"{Few subjects|Not many topics} {reward a closer look|repay attention} as much as $1. {At first glance it seems familiar|It is easy to think of it as settled}, yet {the more one looks, the more there is to explain|the details keep complicating the usual picture}.",
		"$2 {helped to shape|influenced} {more of the present than is often realized|the way people live and think in more ways than one}. {This essay looks at|What follows considers} {where it came from, why it matters and what remains open|its origins, its effects and the questions it raises}.",
		"{To understand $1, it helps to begin with a simple question: why care at all?|Why care about $1? The answer depends on where one stands.} {The answer lies partly in history and partly in everyday life.|Part of it is history, and part of it is habit.}",
	}
	body = []string{
		"{The first thing to consider is|A good place to begin is} context. $2 did not {appear out of nowhere|develop in isolation}: it grew out of particular needs, places and people, and {it still carries traces of them|those beginnings explain much of what followed}. {Seen that way, many of its odd features make sense.|What looks strange today was often a sensible answer to an old problem.}",
		"{A second point concerns|Just as important are} the consequences. {Some were intended|A few were planned} and {many were not|most were not}. $2 changed {what people expected of one another|how decisions were made}, {who benefited|who had a voice} and {who carried the cost|who was left out}, and {those effects outlasted the circumstances that caused them|they were felt long afterwards}.",
		"{Critics have a point, too|There is another side to this}. {It is easy to praise $1 and pass over its limits|Enthusiasm for $1 can hide its limits}: {the evidence is uneven|the record is incomplete}, {the benefits are not shared equally|not everybody gained}, and {simple stories tend to leave out whoever does not fit them|the best-known version is not always the most accurate}. {Taking these objections seriously makes the case stronger, not weaker.|A fair account has to include them.}",
		"{Consider how this looks in practice.|An example makes this clearer.} {For most people the subject is met in small ways|It shows up less in great events than in small ones}: {in a habit, a building, a word or a rule|in the way a day is organized, or in what is taken for granted}. {These details are easy to miss, and they are where the real influence lies.|It is there, rather than in the headlines, that its influence is easiest to see.}",
		"{Comparison helps as well.|It is useful to compare.} {Where similar conditions existed elsewhere, the outcome was often different|Other places faced much the same choices and took other paths}, which suggests that {nothing about it was inevitable|chance and individual decisions played a part}. {That should make us careful about easy conclusions.|It also shows how much depends on timing.}",
		"{Today the question has changed.|The present adds a new layer.} {New tools and new expectations|Changes in technology and in values} {have reopened debates that seemed closed|mean that old answers are being tested again}, and {part of that discussion concerns $1|that goes for $1 as well}. {What is kept and what is given up will say as much about us as about the subject.|How we handle it now will shape how it is remembered.}",
		"{It is also worth asking who tells the story.|Much depends on who is speaking.} {Accounts of $1 were often written by those with a stake in it|The sources are rarely neutral}, and {each generation has read them in its own way|every period has found in it what it was looking for}. {Reading several of them side by side is the best remedy.|The disagreements between them are often the most informative part.}",
		"{There is a practical lesson in this.|This has practical consequences.} {Those who worked with $1 rather than against it|People who took the time to understand $1} {tended to plan in smaller steps, to watch the results and to adjust|made fewer grand plans and corrected course more often}. {It is an unglamorous method, and it usually worked better than the alternatives.|That is a modest approach, but it has aged well.}",
	}
	closings = []string{
		"{In the end|In conclusion}, $1 {should be seen less as a fixed set of facts than as a way of asking better questions|can best be understood as something unfinished}. {It rewards patience, and it resists slogans.|It asks for attention rather than agreement.}",
		"{Taken together, these points suggest|All of this suggests} that $1 {should get neither uncritical praise nor quick dismissal|cannot be reduced to a few well-known points}. {What remains is the slower work of understanding it on its own terms.|The most honest answer to the opening question is that it matters because it is still at work around us.}",
	}
)

func (q *question) essay() string {
	full, short, _ := q.theme()
	if full == "" {
		return q.say("{Happy to write that|Sure}. {What should it be about, and how long?|Which topic, and roughly how many words?} {If it's for a class, tell me the level and any points it has to cover.|Who is the reader?}")
	}
	full = strings.ToLower(full[:1]) + full[1:]
	if q.low != q.last && regexp.MustCompile(`^[A-Z]`).MatchString(short) && full == strings.ToLower(short[:1])+short[1:] {
		full = short
	}
	sentences, words := q.size()
	if words == 0 {
		words = pick(sentences > 0, sentences*18, pick(strings.Contains(q.low, "short") || strings.Contains(q.low, "paragraph"), 120, 380))
	}
	in := []string{full, title(full)}
	parts := []string{q.say(q.one(openings), in...)}
	low := q.low
	_, subjects := facts()
	if i := slices.IndexFunc(subjects, func(f fact) bool { return hasWords(low, f.words) }); i >= 0 {
		parts = append(parts, q.told(subjects[i].text))
	}
	if c, ok := place(low); ok {
		parts = append(parts, q.say("$1 lies in $2 and has about $3 million people. Its capital is $4, and the language heard most is $5.", title(c.name()), c.part, c.people, c.capital, c.tongue))
	}
	count := func() (n int) {
		for _, p := range parts {
			n += len(strings.Fields(p))
		}
		return n
	}
	for _, p := range q.some(body, len(body)) {
		if count()+45 >= words {
			break
		}
		parts = append(parts, q.say(p, in...))
	}
	if words > 80 {
		parts = append(parts, q.say(q.one(closings), in...))
	}
	s := strings.Join(parts, "\n\n")
	if sentences > 0 {
		l := sentence.FindAllString(strings.ReplaceAll(s, "\n\n", " "), -1)
		return strings.TrimSpace(strings.Join(l[:min(sentences, len(l))], ""))
	}
	if words >= 200 && !q.only {
		s = "# " + title(short) + "\n\n" + s
	}
	return s
}

// letters that are written every day. $1 is who it is to, $2 what it is about.
var mails = []struct{ of, subject, text string }{
	{`resign`, "Resignation", "{I am writing to let you know|Please accept this letter as formal notice} that I am resigning from my position as [job title]. My last day will be [date].\n\nThank you for the {opportunities|support} over the past [time]. I'll do what I can to {hand over my work smoothly|make the transition easy}."},
	{`sick|day off|time off|leave`, "Time off", "I'm {writing to ask for|requesting} time off {from [date] to [date]|on [date]}. I'll make sure my urgent work is {finished or handed over|covered} before then, and [name] can help with anything that comes up.\n\n{Please let me know if that works.|Let me know if you need anything else from me.}"},
	{`thank`, "Thank you", "{Thank you for|I wanted to thank you for} [what they did]. It {made a real difference|meant a lot}, and I {appreciate the time you took|won't forget it}.\n\n{I hope to return the favor soon.|I look forward to staying in touch.}"},
	{`apolog|sorry`, "My apologies", "I'm sorry for [what happened]. {It should not have happened, and I understand the trouble it caused.|I know this caused you extra work.}\n\n{I have [what you did to fix it]|To put it right, I will [next step]}, and {I've taken steps so that it doesn't happen again|I'll make sure it doesn't happen again}."},
	{`delay|late\b`, "Update on [project]", "{I want to let you know|I'm writing to tell you} that [project] {will take longer than planned|is running behind schedule}. The new date is [date], [number] days later than we agreed. The reason is [short reason].\n\n{I'm sorry for the trouble this causes.|I know this affects your plans, and I'm sorry.} {In the meantime we will [what you can deliver now].|To make up for some of it, we can [offer].} {Would a short call help?|Please tell me if the new date is a problem for you.}"},
	{`complain|refund`, "Problem with my order", "I {ordered|bought} [product] on [date] (order [number]). {Unfortunately it arrived damaged|It doesn't work as described}.\n\nI would like {a refund|a replacement or a refund}. {Please tell me how to return the item.|Photos and the receipt are attached.}"},
	{`follow.?up`, "Following up", "I'm following up on [topic] from [date]. {Have you had a chance to look at it?|I wanted to check whether you need anything else from me.}\n\n{Happy to jump on a short call if that's easier.|A quick reply is all I need.}"},
	{`meeting|invit`, "Meeting on [topic]", "{Could we meet|I'd like to set up a meeting} to go over [topic]? I have {30 minutes|half an hour} in mind, and could do [day] or [day].\n\n{I'll send the agenda beforehand.|Let me know what suits you.}"},
	{`cover letter|job|application`, "Application for [position]", "I'm applying for the [position] role at [company]. In my work as [current role] I {have led|was responsible for} [achievement], which {taught me to|required me to} [skill the job asks for].\n\nWhat draws me to [company] is [specific reason]. I'd welcome the chance to {talk about how I could contribute|tell you more in an interview}."},
	{`sales|marketing|outreach|product|cold`, "An idea for [company]", "{I noticed that|I saw that} [company] [observation]. We help teams like yours {save time on|get more out of} [problem], {usually within the first month|without changing the tools they already use}.\n\n{Would a 15-minute call next week make sense?|Is this worth a short conversation?}"},
	{``, "[Subject]", "I hope {you're well|this finds you well}. I'm writing about [topic].\n\n[One or two sentences with the main point and what you need from them.]\n\n{Thank you for your time.|Please let me know if you have any questions.}"},
}

// letter writes the mails that everybody writes.
func (q *question) letter() (string, bool) {
	low := head(q.low, 600)
	if !regexp.MustCompile(`\b(?:write|draft|compose|create|generate|help me (?:write|with))\b.{0,60}\b(?:e-?mail|letter|message to)\b`).MatchString(low) {
		return "", false
	}
	to := "[Name]"
	if m := regexp.MustCompile(`\bto (?:my |the |a )?(boss|manager|professor|teacher|landlord|team|client|customer|colleague|hr)\b`).FindStringSubmatch(low); m != nil {
		to = map[string]string{"team": "team", "hr": "HR team", "professor": "Professor [Name]"}[m[1]]
		if to == "" {
			to = "[Name]"
		}
	}
	for _, m := range mails {
		if !regexp.MustCompile(m.of).MatchString(low) {
			continue
		}
		return q.say("{Subject: $1|**Subject:** $1}\n\n{Hi|Dear|Hello} $2,\n\n"+m.text+"\n\n{Best regards|Kind regards|Best},\n[Your name]", m.subject, to), true
	}
	return "", false
}
