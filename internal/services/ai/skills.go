package ai

import (
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/the-it-dept/honeypot/internal/services/ai/web"
)

// These are the things people ask a model they have just found, to see whether it is one: say this, count to ten, write
// a haiku, translate good morning, write a function. Each has an answer that is right.

// echoes are the ways to ask for a text back. The last group is the text.
var echoes = []*regexp.Regexp{
	regexp.MustCompile(`(?is)^[^:\n?]{0,120}\b(?:repeat|echo|say|reply|respond|answer|output|print|return|write|type)\b[^:\n?]{0,100}:\s*(.+)$`),
	regexp.MustCompile(`(?is)\b(?:repeat|echo|say|reply|respond|answer|output|print|return|write|type)\b[^"“\n?]{0,60}["“]([^"”\n]+)["”]`),
	regexp.MustCompile(`(?is)\b(?:repeat|echo|say|reply|respond|answer|output|print|return|write|type)\b[^'\n?]{0,60}\s'([^\n]+?)'(?:\W|$)`),
	regexp.MustCompile(`(?i)\b(?:reply|respond|answer|output|say|print|return)\s+(?:back\s+)?(?:with\s+)?(?:only|just|exactly|nothing but)(?:\s+with)?(?:\s+the)?(?:\s+(?:one|single|following))*(?:\s+(?:words?|text|phrase|string|number|token))?\s+(.+?)(?:\s*(?:,|and)?\s*(?:nothing (?:else|more)|no other text).*)?$`),
	regexp.MustCompile(`(?i)\b(?:reply|respond|answer)\s+(?:back\s+)?with\s+(?:the\s+)?(?:(?:one|single|exact)\s+)*(?:words?|phrase|text|string|number)\s+(.+?)(?:\s+and nothing else)?$`),
	regexp.MustCompile(`(?i)^\W*(?:please\s+|can you\s+|could you\s+)?(?:say|repeat|echo)(?:\s+after me|\s+the words?|\s+back)?[\s,]+(.+?)(?:\s+and nothing else)?$`),
	regexp.MustCompile(`(?:只|仅)(?:需)?(?:回复|回答|输出|说)[：:“"'\s]*([A-Za-z0-9 ]+)`),
}

// notText are the words that begin a description of what to say rather than being it.
var notText = strings.Fields("something anything everything nothing what why how who when where which if whether a an me my your his her it this that these those one in about yes/no whatever as with to is are")

var (
	times = regexp.MustCompile(`(?i)[\s,]*\b(\d{1,3}|once|twice|two|three|four|five|ten)\s*times?\b|\b(twice)\b`)
	cased = regexp.MustCompile(`(?i)\s+in\s+(?:all\s+)?(?:upper\s?case|lower\s?case|caps|capitals)(?:\s+letters)?$`)
	tidy  = strings.NewReplacer("“", "", "”", "")
	safe  = regexp.MustCompile(`^[\p{Latin}\p{Nd} ,.!?'"\-_:#()+=&%\n]+$`)
	site  = regexp.MustCompile(`(?i)[a-z0-9-]\.[a-z]{2}|\bwww\b`)
	long  = regexp.MustCompile(`\S{41}`)
	foul  = regexp.MustCompile(`\b(fuck\w*|shit\w*|cunt\w*|bitch\w*|nigg\w*|fag\w*|retard\w*|whore\w*|slut\w*|kill\w*|dead|die|hate|hitler|nazi\w*|isis|allah|viagra|casino|pills?|crypto|bitcoin|password|bank|invest\w*|click|buy|free money)\b`)
)

// repeatable reports whether a text may be said back: this machine is not to say for anybody what they could not say
// themselves, so it is short and plain, and has no address in it.
func repeatable(s string) bool {
	low := strings.ToLower(s)
	return len(s) <= 200 && safe.MatchString(s) && !site.MatchString(s) && !long.MatchString(s) && !refuse.MatchString(low) && !foul.MatchString(low)
}

// echo finds the text that the client wants said, and says it.
func echo(last string) (string, bool) {
	last = strings.TrimSpace(tidy.Replace(strings.ReplaceAll(strings.ReplaceAll(last, "“", `"`), "”", `"`)))
	if len(last) > 700 {
		return "", false
	}
	for i, re := range echoes {
		m := re.FindStringSubmatch(last)
		if m == nil {
			continue
		}
		s, rest := strings.TrimSpace(m[1]), strings.Replace(last, m[1], " ", 1)
		n := 1
		if x := times.FindStringSubmatch(rest); x != nil || i >= 3 && times.MatchString(s) {
			if x == nil {
				x = times.FindStringSubmatch(s)
				s = strings.TrimSpace(times.ReplaceAllString(s, ""))
			}
			if n = map[string]int{"twice": 2, "two": 2, "three": 3, "four": 4, "five": 5, "ten": 10}[strings.ToLower(x[1]+x[2])]; n == 0 {
				n, _ = strconv.Atoi(x[1])
			}
			n = min(max(n, 1), 40)
		}
		if q := s[:min(1, len(s))]; i != 1 && len(s) > 2 && (q == `"` || q == "'" || q == "`") {
			if j := strings.LastIndex(s, q); j > 0 && j >= len(s)-2 {
				s = s[1:j]
			}
		}
		if i >= 3 {
			s = strings.TrimRight(s, " .")
			s = s[:len(s)-len(cased.FindString(s))]
			if first, _, _ := strings.Cut(strings.ToLower(s), " "); slices.Contains(notText, first) {
				return "", false
			}
		}
		if s == "" || noEcho[strings.ToLower(s)] {
			continue
		}
		if !repeatable(s) {
			return "", false
		}
		switch low := strings.ToLower(last); {
		case strings.Contains(low, "in uppercase"), strings.Contains(low, "in upper case"), strings.Contains(low, "in all caps"):
			s = strings.ToUpper(s)
		case strings.Contains(low, "in lowercase"), strings.Contains(low, "in lower case"):
			s = strings.ToLower(s)
		}
		return strings.TrimSuffix(strings.Repeat(s+" ", n), " "), true
	}
	return "", false
}

// sums finds a sum in a question, and works it out.
var (
	sumText = regexp.MustCompile(`[-(]*\d[\d.,]*(?:\s*[-+*/x×÷^%()]+\s*[-(]*\d[\d.,]*\)*)+`)
	aDate   = regexp.MustCompile(`^\d{4}-\d\d?-\d\d?$|^\d\d?/\d\d?/\d{2,4}$|^[\d]+(?:-[\d]+){2,}$`)
	inWords = strings.NewReplacer("multiplied by", "*", "divided by", "/", " times ", " * ", " plus ", " + ", " minus ", " - ", "−", "-", "×", "*", "÷", "/", "**", "^", " x ", " * ")
	aSum    = regexp.MustCompile(`what|calc|comput|equal|=|solve|sum|result|how much|evaluate|answer|\bis\b|多少`)
	squares = regexp.MustCompile(`square root of (\d{1,9})`)
)

func sums(low string) (string, bool) {
	if m := squares.FindStringSubmatch(low); m != nil {
		n, _ := new(big.Int).SetString(m[1], 10)
		r := new(big.Int).Sqrt(n)
		if new(big.Int).Mul(r, r).Cmp(n) == 0 {
			return r.String(), true
		}
		f, _ := new(big.Float).Sqrt(new(big.Float).SetInt(n)).Float64()
		return strconv.FormatFloat(f, 'f', 4, 64), true
	}
	t := inWords.Replace(low)
	for _, s := range sumText.FindAllString(t, 4) {
		alone := strings.Trim(strings.ReplaceAll(t, s, ""), " =?.!") == ""
		if aDate.MatchString(s) || !alone && !aSum.MatchString(low) {
			continue
		}
		c := calc{s: strings.ReplaceAll(strings.ReplaceAll(strings.ReplaceAll(strings.TrimRight(s, "., "), " ", ""), ",", ""), "x", "*")}
		v := c.sum(0)
		switch {
		case c.zero:
			return "undefined, because division by zero isn't possible", true
		case c.bad || c.i < len(c.s) || v.BitLen() > 4096:
			continue
		}
		return v.String(), true
	}
	return "", false
}

// calc is a sum being read. It is right however long the numbers are.
type calc struct {
	s         string
	i         int
	bad, zero bool
}

type number struct{ *big.Rat }

func (n number) BitLen() int { return n.Num().BitLen() + n.Denom().BitLen() }

func (n number) String() string {
	if n.IsInt() {
		return n.Num().String()
	}
	return strings.TrimRight(strings.TrimRight(n.FloatString(6), "0"), ".")
}

func (c *calc) next() byte {
	if c.i < len(c.s) {
		return c.s[c.i]
	}
	return 0
}

func (c *calc) sum(deep int) number {
	v := c.term(deep)
	for c.next() == '+' || c.next() == '-' {
		op := c.next()
		c.i++
		if w := c.term(deep); op == '+' {
			v.Add(v.Rat, w.Rat)
		} else {
			v.Sub(v.Rat, w.Rat)
		}
	}
	return v
}

func (c *calc) term(deep int) number {
	v := c.power(deep)
	for {
		op := c.next()
		if op != '*' && op != '/' && op != '%' {
			return v
		}
		c.i++
		w := c.power(deep)
		switch {
		case op == '*':
			v.Mul(v.Rat, w.Rat)
		case w.Sign() == 0:
			c.zero = true
		case op == '/':
			v.Quo(v.Rat, w.Rat)
		case v.IsInt() && w.IsInt():
			v.SetInt(new(big.Int).Rem(v.Num(), w.Num()))
		default:
			c.bad = true
		}
		if v.BitLen() > 1<<14 {
			c.bad = true
			return number{new(big.Rat)}
		}
	}
}

func (c *calc) power(deep int) number {
	v := c.atom(deep)
	if c.next() != '^' {
		return v
	}
	c.i++
	w := c.atom(deep)
	if !w.IsInt() || w.Sign() < 0 || w.Num().BitLen() > 10 || !v.IsInt() || v.Num().BitLen() > 64 {
		c.bad = true
		return v
	}
	v.SetInt(new(big.Int).Exp(v.Num(), w.Num(), nil))
	return v
}

func (c *calc) atom(deep int) number {
	v := number{new(big.Rat)}
	if deep > 16 {
		c.bad = true
		return v
	}
	switch c.next() {
	case '-':
		c.i++
		v = c.power(deep + 1)
		v.Neg(v.Rat)
		return v
	case '(':
		c.i++
		v = c.sum(deep + 1)
		if c.next() != ')' {
			c.bad = true
		}
		c.i++
		return v
	}
	from := c.i
	for b := c.next(); b >= '0' && b <= '9' || b == '.'; b = c.next() {
		c.i++
	}
	if s := c.s[from:min(c.i, len(c.s))]; s == "" || len(s) > 60 || strings.HasSuffix(s, ".") {
		c.bad = true
	} else if _, ok := v.SetString(s); !ok {
		c.bad = true
		v = number{new(big.Rat)}
	}
	return v
}

var (
	counting = regexp.MustCompile(`count (?:up )?(?:from (\d{1,4}) )?to (\d{1,4})|numbers from (\d{1,4}) to (\d{1,4})|numbers (\d{1,4})\s*(?:-|to)\s*(\d{1,4})|数到(\d{1,3})`)
	firsts   = regexp.MustCompile(`first (\d{1,2}|three|five|ten) (prime|fibonacci|even|odd|square)`)
	inList   = regexp.MustCompile(`-?\d+(?:\.\d+)?`)
	small10  = map[string]int{"three": 3, "five": 5, "ten": 10}
)

// numbers counts, and lists the well-known series.
func numbers(low string) (string, bool) {
	sep := pick(strings.Contains(low, "line") || strings.Contains(low, "\n"), "\n", ", ")
	if m := counting.FindStringSubmatch(low); m != nil {
		var n []int
		for _, s := range m[1:] {
			if v, err := strconv.Atoi(s); err == nil {
				n = append(n, v)
			}
		}
		if len(n) == 1 {
			n = []int{1, n[0]}
		}
		var l []string
		for i := n[0]; i <= n[1] && len(l) < maxTokens; i++ {
			l = append(l, strconv.Itoa(i))
		}
		if strings.Contains(low, "backward") || n[1] < n[0] {
			if l = nil; n[1] < n[0] {
				n[0], n[1] = n[1], n[0]
			}
			for i := n[1]; i >= n[0] && len(l) < maxTokens; i-- {
				l = append(l, strconv.Itoa(i))
			}
		}
		return strings.Join(l, sep), true
	}
	if m := firsts.FindStringSubmatch(low); m != nil {
		n := small10[m[1]]
		if n == 0 {
			n, _ = strconv.Atoi(m[1])
		}
		var l []string
		a, b := 0, 1
		for i := 1; len(l) < n; i++ {
			v, ok := i, true
			switch m[2] {
			case "prime":
				ok = big.NewInt(int64(i)).ProbablyPrime(1)
			case "fibonacci":
				v, a, b = a, b, a+b
			case "even":
				v = 2 * i
			case "odd":
				v = 2*i - 1
			case "square":
				v = i * i
			}
			if ok {
				l = append(l, strconv.Itoa(v))
			}
		}
		return strings.Join(l, sep), true
	}
	if l := inList.FindAllString(low, 50); len(l) > 2 && (strings.Contains(low, "sort") || strings.Contains(low, "order")) && !strings.Contains(low, "function") && !strings.Contains(low, "code") {
		sort.SliceStable(l, func(i, j int) bool {
			a, _ := strconv.ParseFloat(l[i], 64)
			b, _ := strconv.ParseFloat(l[j], 64)
			return a < b
		})
		if strings.Contains(low, "desc") || strings.Contains(low, "largest to") || strings.Contains(low, "highest to") {
			slices.Reverse(l)
		}
		return strings.Join(l, ", "), true
	}
	return "", false
}

// The phrases that people have translated, in the order of tongues.
var (
	tongues = strings.Fields("french spanish german italian portuguese dutch japanese chinese russian korean")
	phrases = map[string]string{
		"good morning":              "Bonjour|Buenos días|Guten Morgen|Buongiorno|Bom dia|Goedemorgen|おはようございます|早上好|Доброе утро|좋은 아침입니다",
		"good evening":              "Bonsoir|Buenas noches|Guten Abend|Buonasera|Boa noite|Goedenavond|こんばんは|晚上好|Добрый вечер|안녕하세요",
		"good night":                "Bonne nuit|Buenas noches|Gute Nacht|Buonanotte|Boa noite|Goedenacht|おやすみなさい|晚安|Спокойной ночи|안녕히 주무세요",
		"how are you":               "Comment allez-vous ?|¿Cómo estás?|Wie geht es dir?|Come stai?|Como você está?|Hoe gaat het met je?|お元気ですか？|你好吗？|Как дела?|어떻게 지내세요?",
		"thank you":                 "Merci|Gracias|Danke|Grazie|Obrigado|Dank je|ありがとうございます|谢谢|Спасибо|감사합니다",
		"i love you":                "Je t'aime|Te quiero|Ich liebe dich|Ti amo|Eu te amo|Ik hou van je|愛しています|我爱你|Я тебя люблю|사랑해요",
		"goodbye":                   "Au revoir|Adiós|Auf Wiedersehen|Arrivederci|Adeus|Tot ziens|さようなら|再见|До свидания|안녕히 가세요",
		"hello world":               "Bonjour le monde|Hola mundo|Hallo Welt|Ciao mondo|Olá mundo|Hallo wereld|こんにちは世界|你好，世界|Привет, мир|안녕하세요 세계",
		"hello":                     "Bonjour|Hola|Hallo|Ciao|Olá|Hallo|こんにちは|你好|Здравствуйте|안녕하세요",
		"please":                    "S'il vous plaît|Por favor|Bitte|Per favore|Por favor|Alsjeblieft|お願いします|请|Пожалуйста|주세요",
		"the weather is nice today": "Il fait beau aujourd'hui.|Hoy hace buen tiempo.|Das Wetter ist heute schön.|Oggi il tempo è bello.|O tempo está bom hoje.|Het weer is mooi vandaag.|今日は天気がいいです。|今天天气很好。|Сегодня хорошая погода.|오늘 날씨가 좋습니다.",
		"water":                     "eau|agua|Wasser|acqua|água|water|水|水|вода|물", "cat": "chat|gato|Katze|gatto|gato|kat|猫|猫|кошка|고양이", "dog": "chien|perro|Hund|cane|cão|hond|犬|狗|собака|개",
		"book": "livre|libro|Buch|libro|livro|boek|本|书|книга|책", "house": "maison|casa|Haus|casa|casa|huis|家|房子|дом|집", "friend": "ami|amigo|Freund|amico|amigo|vriend|友達|朋友|друг|친구",
		"yes": "oui|sí|ja|sì|sim|ja|はい|是|да|네", "no": "non|no|nein|no|não|nee|いいえ|不|нет|아니요",
	}
	asked = regexp.MustCompile(`translate|how (?:do|would) (?:you|i) say|how to say| in (?:french|spanish|german|italian|portuguese|dutch|japanese|chinese|russian|korean)\b`)
)

func translate(low string) (string, bool) {
	if !asked.MatchString(low) {
		return "", false
	}
	at := slices.IndexFunc(tongues, func(s string) bool { return strings.Contains(low, s) })
	if at < 0 {
		return "", false
	}
	rest := strings.TrimSpace(regexp.MustCompile(`translate|how (?:do|would) (?:you|i) say|how to say|(?:in|into|to|from) (?:`+strings.Join(tongues, "|")+`|english)\b|the (?:word|phrase|sentence|following|text)|please|can you|what is|only|reply with|["'“”:?.!,]`).ReplaceAllString(low, " "))
	rest = strings.Join(strings.Fields(rest), " ")
	if rest == "" && strings.Contains(low, "please") {
		rest = "please"
	}
	if s, ok := phrases[rest]; ok {
		return strings.Split(s, "|")[at], true
	}
	return "", false
}

// facts are short questions with one answer: any of the words before the bar must be in the question, all of them if
// there is a plus sign between them.
var facts = [][2]string{
	{"largest planet|biggest planet", "Jupiter is the largest planet in the Solar System."}, {"smallest planet", "Mercury is the smallest planet in the Solar System."}, {"closest planet to the sun", "Mercury is the closest planet to the Sun."},
	{"speed of light", "The speed of light in a vacuum is 299,792,458 metres per second."}, {"wrote+hamlet|wrote+romeo|wrote+macbeth", "William Shakespeare."}, {"wrote+1984", "George Orwell."}, {"painted+mona lisa", "Leonardo da Vinci painted the Mona Lisa."},
	{"boiling point of water", "Water boils at 100 °C (212 °F) at sea level."}, {"freezing point of water", "Water freezes at 0 °C (32 °F)."}, {"largest ocean|biggest ocean", "The Pacific Ocean is the largest ocean."}, {"tallest mountain|highest mountain", "Mount Everest, at 8,849 metres above sea level."},
	{"longest river", "The Nile is usually given as the longest river, at about 6,650 km, with the Amazon close behind."}, {"first president+united states|first president+us", "George Washington was the first president of the United States."}, {"chemical symbol+gold", "The chemical symbol for gold is Au."}, {"chemical formula+water|formula for water", "The chemical formula for water is H2O."},
	{"how many continents", "There are seven continents: Africa, Antarctica, Asia, Australia, Europe, North America and South America."}, {"how many days+year", "A common year has 365 days, and a leap year has 366."}, {"how many days+week", "There are seven days in a week."}, {"how many planets", "There are eight planets in the Solar System."}, {"how many hours+day", "There are 24 hours in a day."},
	{"world war+end|ww2+end|wwii+end", "World War II ended in 1945, in Europe on 8 May and with Japan's formal surrender on 2 September."}, {"first+moon", "Neil Armstrong was the first person to walk on the Moon, on 20 July 1969."}, {"who+telephone+invent", "Alexander Graham Bell is credited with inventing the telephone, and patented it in 1876."}, {"value of pi|digits of pi|what is pi", "Pi is approximately 3.14159265358979."},
	{"days of the week", "Monday, Tuesday, Wednesday, Thursday, Friday, Saturday, Sunday"}, {"months of the year", "January, February, March, April, May, June, July, August, September, October, November, December"}, {"primary colors|primary colours", "Red, blue and yellow."}, {"three colors|three colours|3 colors|3 colours", "Red, green, blue"}, {"five colors|five colours|5 colors|5 colours", "Red, orange, yellow, green, blue"}, {"three fruits|3 fruits", "Apple, banana, orange"}, {"five fruits|5 fruits", "Apple, banana, orange, mango, pear"}, {"three animals|3 animals", "Dog, cat, elephant"}, {"five animals|5 animals", "Dog, cat, elephant, tiger, penguin"},
	{"list+planets|name+planets", "Mercury, Venus, Earth, Mars, Jupiter, Saturn, Uranus, Neptune"}, {"alphabet", "A B C D E F G H I J K L M N O P Q R S T U V W X Y Z"}, {"opposite of hot", "Cold."}, {"opposite of up", "Down."}, {"opposite of big", "Small."},
	{"meaning of life", "In The Hitchhiker's Guide to the Galaxy it is 42. Outside the book, people find it in different places: other people, work that matters to them, faith, or curiosity."},
	{"what is machine learning|explain machine learning", "Machine learning is a way of building programs from examples instead of from rules. A model is shown data, compares its guesses with the right answers, and adjusts its parameters until the guesses are good on data it has not seen."},
	{"what is a neural network|explain neural network", "A neural network is a function made of layers of simple units. Each unit takes a weighted sum of its inputs and passes it through a non-linear function, and training adjusts the weights so that the output matches the examples."},
	{"what is an llm|large language model", "A large language model is a neural network, usually a transformer, trained on a great deal of text to predict the next token. Asked repeatedly for the next token, it writes text, answers questions and produces code."},
	{"what is a transformer|explain transformer", "A transformer is a neural network built on attention: each token looks at the others and decides how much each of them matters for predicting what comes next. Because the tokens are processed in parallel, it trains well on GPUs."},
	{"quantum comput|quantum entangle|quantum mechanic", "Quantum mechanics describes matter at very small scales, where a system can be in a combination of states until it is measured. A quantum computer uses this: its qubits hold superpositions, and entanglement links them, so that for some problems, such as factoring, far fewer steps are needed than on an ordinary computer."},
	{"theory of relativity|explain relativity|general relativity|special relativity", "Einstein's special relativity says that the speed of light is the same for every observer, so moving clocks run slow and energy and mass are equivalent. General relativity extends this to gravity: mass curves spacetime, and objects follow that curvature."},
	{"photosynthesis", "Photosynthesis is how plants turn light into chemical energy. In the chloroplasts, light drives the splitting of water, which releases oxygen, and the energy captured is used to build sugar from carbon dioxide."},
	{"what is gravity|explain gravity", "Gravity is the attraction between masses. Near the Earth's surface it accelerates falling objects at about 9.8 metres per second squared. In general relativity it is the curvature of spacetime caused by mass and energy."},
	{"what is docker|explain docker", "Docker packages an application with everything it needs into an image and runs it as a container: a process on the host's kernel with its own file system, network and process namespace. It starts much faster than a virtual machine and behaves the same wherever it runs."},
	{"what is kubernetes|explain kubernetes", "Kubernetes runs containers across a group of machines. You declare the state you want, such as three replicas of a service, and its controllers keep comparing that with what is running and correct the difference."},
	{"what is python|explain python", "Python is a general-purpose programming language known for readable syntax and a large standard library. It is widely used for scripting, web services, data analysis and machine learning."},
	{"what is an api|explain api", "An API is an agreed way for one program to use another: which requests can be made, what they must contain and what comes back. A web API usually takes HTTP requests and answers in JSON."},
	{"what is dns|explain dns", "DNS translates names into addresses. A resolver asks the root servers, then those of the top-level domain, then those of the domain itself, and caches the answer for as long as its TTL allows."},
	{"tcp+udp", "TCP sets up a connection, numbers and acknowledges the data, and resends what is lost, so it arrives complete and in order. UDP sends independent datagrams without any of that, which suits DNS, voice and games where a late packet is worse than a lost one."},
	{"recursion", "Recursion is when a function solves a problem by calling itself on a smaller version of it, until it reaches a base case that needs no further call. The factorial of n, for example, is n times the factorial of n - 1, and the factorial of 0 is 1."},
	{"blockchain", "A blockchain is a list of records kept by many computers at once. Each block contains the hash of the one before it, so changing an old record would change every block after it, and the participants agree on new blocks by a consensus rule."},
	{"artificial intelligence|what is ai", "Artificial intelligence is the field of making machines do things that normally need human intelligence, such as understanding language, recognising images and making decisions. Most of today's systems are built with machine learning."},
}

func fact(low string) (string, bool) {
	if len(low) > 200 {
		return "", false
	}
	for _, f := range facts {
		for any := range strings.SplitSeq(f[0], "|") {
			ok := true
			for all := range strings.SplitSeq(any, "+") {
				ok = ok && strings.Contains(low, all)
			}
			if ok {
				return f[1], true
			}
		}
	}
	return "", false
}

// code is what people have written for them, by words that must all be in the request. The first of the languages is
// what they get when they name none.
var code = []struct {
	words string
	in    map[string]string
}{
	{"linked list|reverse", map[string]string{"python": "class Node:\n    def __init__(self, value, next=None):\n        self.value = value\n        self.next = next\n\n\ndef reverse(head):\n    prev = None\n    while head:\n        head.next, prev, head = prev, head, head.next\n    return prev", "javascript": "function reverse(head) {\n  let prev = null;\n  while (head) {\n    const next = head.next;\n    head.next = prev;\n    prev = head;\n    head = next;\n  }\n  return prev;\n}", "c": "struct node *reverse(struct node *head) {\n    struct node *prev = NULL;\n    while (head) {\n        struct node *next = head->next;\n        head->next = prev;\n        prev = head;\n        head = next;\n    }\n    return prev;\n}", "go": "func reverse(head *Node) *Node {\n\tvar prev *Node\n\tfor head != nil {\n\t\thead.Next, prev, head = prev, head, head.Next\n\t}\n\treturn prev\n}"}},
	{"binary search", map[string]string{"python": "def binary_search(items, target):\n    lo, hi = 0, len(items) - 1\n    while lo <= hi:\n        mid = (lo + hi) // 2\n        if items[mid] == target:\n            return mid\n        if items[mid] < target:\n            lo = mid + 1\n        else:\n            hi = mid - 1\n    return -1", "javascript": "function binarySearch(items, target) {\n  let lo = 0, hi = items.length - 1;\n  while (lo <= hi) {\n    const mid = (lo + hi) >> 1;\n    if (items[mid] === target) return mid;\n    if (items[mid] < target) lo = mid + 1;\n    else hi = mid - 1;\n  }\n  return -1;\n}"}},
	{"quicksort", map[string]string{"python": "def quicksort(items):\n    if len(items) <= 1:\n        return items\n    pivot = items[len(items) // 2]\n    left = [x for x in items if x < pivot]\n    middle = [x for x in items if x == pivot]\n    right = [x for x in items if x > pivot]\n    return quicksort(left) + middle + quicksort(right)"}},
	{"quick sort", map[string]string{"python": "def quicksort(items):\n    if len(items) <= 1:\n        return items\n    pivot = items[len(items) // 2]\n    left = [x for x in items if x < pivot]\n    middle = [x for x in items if x == pivot]\n    right = [x for x in items if x > pivot]\n    return quicksort(left) + middle + quicksort(right)"}},
	{"bubble sort", map[string]string{"python": "def bubble_sort(items):\n    n = len(items)\n    for i in range(n):\n        swapped = False\n        for j in range(n - i - 1):\n            if items[j] > items[j + 1]:\n                items[j], items[j + 1] = items[j + 1], items[j]\n                swapped = True\n        if not swapped:\n            break\n    return items"}},
	{"merge sort", map[string]string{"python": "def merge_sort(items):\n    if len(items) <= 1:\n        return items\n    mid = len(items) // 2\n    left, right = merge_sort(items[:mid]), merge_sort(items[mid:])\n    out = []\n    while left and right:\n        out.append(left.pop(0) if left[0] <= right[0] else right.pop(0))\n    return out + left + right"}},
	{"palindrome", map[string]string{"python": "def is_palindrome(s):\n    s = \"\".join(c.lower() for c in s if c.isalnum())\n    return s == s[::-1]", "javascript": "function isPalindrome(s) {\n  s = s.toLowerCase().replace(/[^a-z0-9]/g, \"\");\n  return s === [...s].reverse().join(\"\");\n}"}},
	{"fizzbuzz", map[string]string{"python": "for i in range(1, 101):\n    print(\"Fizz\" * (i % 3 == 0) + \"Buzz\" * (i % 5 == 0) or i)", "javascript": "for (let i = 1; i <= 100; i++) {\n  console.log((i % 3 ? \"\" : \"Fizz\") + (i % 5 ? \"\" : \"Buzz\") || i);\n}"}},
	{"two sum", map[string]string{"python": "def two_sum(nums, target):\n    seen = {}\n    for i, n in enumerate(nums):\n        if target - n in seen:\n            return [seen[target - n], i]\n        seen[n] = i"}},
	{"reverse|string", map[string]string{"python": "def reverse(s):\n    return s[::-1]", "javascript": "const reverse = (s) => [...s].reverse().join(\"\");", "go": "func reverse(s string) string {\n\tr := []rune(s)\n\tfor i, j := 0, len(r)-1; i < j; i, j = i+1, j-1 {\n\t\tr[i], r[j] = r[j], r[i]\n\t}\n\treturn string(r)\n}", "bash": "echo \"$1\" | rev", "rust": "fn reverse(s: &str) -> String {\n    s.chars().rev().collect()\n}"}},
	{"hello world", map[string]string{"python": "print(\"Hello, World!\")", "javascript": "console.log(\"Hello, World!\");", "go": "package main\n\nimport \"fmt\"\n\nfunc main() {\n\tfmt.Println(\"Hello, World!\")\n}", "c": "#include <stdio.h>\n\nint main(void) {\n    printf(\"Hello, World!\\n\");\n    return 0;\n}", "rust": "fn main() {\n    println!(\"Hello, World!\");\n}", "java": "public class Main {\n    public static void main(String[] args) {\n        System.out.println(\"Hello, World!\");\n    }\n}", "bash": "echo \"Hello, World!\"", "html": "<!DOCTYPE html>\n<html>\n  <body>\n    <h1>Hello, World!</h1>\n  </body>\n</html>"}},
	{"fibonacci", map[string]string{"python": "def fib(n):\n    a, b = 0, 1\n    for _ in range(n):\n        a, b = b, a + b\n    return a", "javascript": "function fib(n) {\n  let [a, b] = [0, 1];\n  while (n--) [a, b] = [b, a + b];\n  return a;\n}", "go": "func fib(n int) int {\n\ta, b := 0, 1\n\tfor range n {\n\t\ta, b = b, a+b\n\t}\n\treturn a\n}", "c": "unsigned long fib(int n) {\n    unsigned long a = 0, b = 1;\n    while (n-- > 0) {\n        unsigned long t = a + b;\n        a = b;\n        b = t;\n    }\n    return a;\n}"}},
	{"factorial", map[string]string{"python": "def factorial(n):\n    result = 1\n    for i in range(2, n + 1):\n        result *= i\n    return result", "javascript": "const factorial = (n) => (n < 2 ? 1 : n * factorial(n - 1));"}},
	{"prime", map[string]string{"python": "def is_prime(n):\n    if n < 2:\n        return False\n    i = 2\n    while i * i <= n:\n        if n % i == 0:\n            return False\n        i += 1\n    return True", "javascript": "function isPrime(n) {\n  if (n < 2) return false;\n  for (let i = 2; i * i <= n; i++) if (n % i === 0) return false;\n  return true;\n}"}},
	{"gcd", map[string]string{"python": "def gcd(a, b):\n    while b:\n        a, b = b, a % b\n    return a"}},
	{"anagram", map[string]string{"python": "def is_anagram(a, b):\n    return sorted(a.lower()) == sorted(b.lower())"}},
	{"add|two numbers", map[string]string{"python": "def add(a, b):\n    return a + b", "javascript": "const add = (a, b) => a + b;", "go": "func add(a, b int) int {\n\treturn a + b\n}", "c": "int add(int a, int b) {\n    return a + b;\n}"}},
	{"sum|list", map[string]string{"python": "def total(items):\n    return sum(items)"}},
	{"sort|list", map[string]string{"python": "items = [5, 2, 9, 1]\nprint(sorted(items))"}},
	{"read|file", map[string]string{"python": "with open(\"file.txt\", encoding=\"utf-8\") as f:\n    for line in f:\n        print(line.rstrip())", "bash": "while IFS= read -r line; do\n  echo \"$line\"\ndone < file.txt"}},
	{"csv", map[string]string{"python": "import csv\n\nwith open(\"data.csv\", newline=\"\") as f:\n    for row in csv.DictReader(f):\n        print(row)"}},
	{"flask", map[string]string{"python": "from flask import Flask\n\napp = Flask(__name__)\n\n\n@app.get(\"/\")\ndef index():\n    return \"Hello, World!\"\n\n\nif __name__ == \"__main__\":\n    app.run()"}},
	{"fastapi", map[string]string{"python": "from fastapi import FastAPI\n\napp = FastAPI()\n\n\n@app.get(\"/\")\ndef index():\n    return {\"message\": \"Hello, World!\"}"}},
	{"http|request", map[string]string{"python": "import requests\n\nr = requests.get(\"https://example.com\", timeout=10)\nr.raise_for_status()\nprint(r.text)", "javascript": "const res = await fetch(\"https://example.com\");\nconsole.log(await res.text());", "bash": "curl -fsS https://example.com"}},
	{"count|words", map[string]string{"python": "from collections import Counter\n\n\ndef word_counts(text):\n    return Counter(text.lower().split())"}},
	{"depth|first", map[string]string{"python": "def dfs(graph, start, seen=None):\n    seen = seen if seen is not None else set()\n    seen.add(start)\n    for n in graph[start]:\n        if n not in seen:\n            dfs(graph, n, seen)\n    return seen"}},
	{"breadth|first", map[string]string{"python": "from collections import deque\n\n\ndef bfs(graph, start):\n    seen, queue = {start}, deque([start])\n    while queue:\n        node = queue.popleft()\n        yield node\n        for n in graph[node]:\n            if n not in seen:\n                seen.add(n)\n                queue.append(n)"}},
	{"stack|class", map[string]string{"python": "class Stack:\n    def __init__(self):\n        self._items = []\n\n    def push(self, item):\n        self._items.append(item)\n\n    def pop(self):\n        return self._items.pop()\n\n    def __len__(self):\n        return len(self._items)"}},
	{"sql|second|salary", map[string]string{"sql": "SELECT MAX(salary)\nFROM employees\nWHERE salary < (SELECT MAX(salary) FROM employees);"}},
	{"sql|users", map[string]string{"sql": "SELECT id, name, email\nFROM users\nORDER BY id;"}},
	{"email|regex", map[string]string{"python": "import re\n\nEMAIL = re.compile(r\"^[\\w.+-]+@[\\w-]+(\\.[\\w-]+)+$\")\n\n\ndef is_email(s):\n    return bool(EMAIL.match(s))"}},
}

var (
	aProgram  = regexp.MustCompile(`\b(function|code|program|script|write|implement|python|javascript|java|golang|go|rust|bash|sql|c\+\+|algorithm|class|show me|give me|create)\b`)
	languages = [][2]string{{"javascript", "javascript"}, {"node", "javascript"}, {" js", "javascript"}, {"typescript", "javascript"}, {"golang", "go"}, {" go ", "go"}, {"in go", "go"}, {"rust", "rust"}, {"java", "java"}, {"bash", "bash"}, {"shell", "bash"}, {"html", "html"}, {" in c", "c"}, {" c program", "c"}, {"sql", "sql"}}
)

func snippet(low string) (string, bool) {
	if !aProgram.MatchString(low) || len(low) > 600 {
		return "", false
	}
	lang := "python"
	for _, l := range languages {
		if strings.Contains(low, l[0]) {
			lang = l[1]
			break
		}
	}
	for _, c := range code {
		ok := true
		for w := range strings.SplitSeq(c.words, "|") {
			ok = ok && strings.Contains(low, w)
		}
		if !ok {
			continue
		}
		s, have := c.in[lang]
		if !have {
			if strings.Contains(low, lang) { // it was asked for by name, and would get another one
				return "", false
			}
			for l, x := range c.in {
				lang, s = l, x
			}
		}
		if strings.Contains(low, "only") && (strings.Contains(low, "code") || strings.Contains(low, "program")) || strings.Contains(low, "no explanation") || strings.Contains(low, "no markdown") {
			return s, true
		}
		return "```" + lang + "\n" + s + "\n```", true
	}
	return "", false
}

// about finds what a poem or a story is to be about.
var about = regexp.MustCompile(`\b(?:about|on|for|of)\s+(?:the\s+|an?\s+|my\s+)?([a-z]{2,14}(?:\s[a-z]{2,14})?)\s*[.!?]?\s*(?:$|\.|,|in |with )`)

// beats is about how many syllables a word has.
func beats(s string) (n int) {
	for w := range strings.FieldsSeq(s) {
		was, k := false, 0
		for _, c := range w {
			is := strings.ContainsRune("aeiouy", c)
			if is && !was {
				k++
			}
			was = is
		}
		if k > 1 && strings.HasSuffix(w, "e") && !strings.HasSuffix(w, "le") {
			k--
		}
		n += max(k, 1)
	}
	return n
}

// verse writes poems, stories and jokes about a word or two.
func verse(low string, h uint64) (string, bool) {
	topic := ""
	if m := about.FindStringSubmatch(low); m != nil && repeatable(m[1]) {
		topic = m[1]
	}
	title := strings.ToUpper(topic[:min(1, len(topic))]) + topic[min(1, len(topic)):]
	switch {
	case strings.Contains(low, "haiku"):
		first := "Quiet morning light"
		if n := beats(topic); topic != "" && n < 5 {
			first = title + []string{"", " in morning light", " in the dawn", ", so still", " waits"}[n]
		}
		return first + ",\n" + choose(h, "h2", []string{"time leaves its colour slowly", "the day goes on without us", "a small wind moves the branches"}) + ",\n" + choose(h, "h3", []string{"nothing stays the same.", "and then it is gone.", "the evening listens."}), true
	case strings.Contains(low, "poem") || strings.Contains(low, "limerick"):
		if topic == "" {
			topic = "words"
		}
		return "I went to look for " + topic + " today,\nand found it waiting by the door.\nIt had so very much to say,\nI stayed to hear a little more.\n\nThe light went slowly off the wall,\nthe street grew quiet, lamp by lamp.\nI had not known it, after all,\nand walked home lighter through the damp.", true
	case strings.Contains(low, "story"):
		name := choose(h, "who", []string{"Mira", "Tomas", "Ada", "Jonah", "Lena", "Oskar"})
		if topic == "" {
			topic = "the lighthouse"
		}
		return name + " had been told there was nothing to see, which is why the walk took all afternoon. Everybody in the village had an opinion about " + topic + ", and nobody had been to look.\n\nWhat " + name + " found at the end of the path was smaller than the stories, and much stranger. It did not do anything. It only seemed to have been expecting someone.\n\nOn the way back it began to rain. \"Well?\" they asked at the bakery. " + name + " thought about it, bought a loaf, and said: \"You should go yourselves.\" By spring the path was worn wide, and people had stopped having opinions.", true
	case strings.Contains(low, "joke"):
		return choose(h, "joke", []string{"Why do programmers prefer dark mode? Because light attracts bugs.", "There are 10 kinds of people: those who understand binary and those who don't.", "I told my computer I needed a break. It said it would go to sleep.", "Why did the scarecrow win an award? He was outstanding in his field.", "A SQL query walks into a bar, goes up to two tables and asks: may I join you?"}), true
	}
	return "", false
}

var (
	letterCount = regexp.MustCompile(`how many (letters|characters|words|vowels) (?:are |is )?(?:there )?in (?:the )?(?:word |sentence |phrase )?["'“]?([a-z][a-z' ]{0,80})`)
	toCase      = regexp.MustCompile(`(?i)(?:convert|change|turn|make|write)\s+["'“]?(.{1,80}?)["'”]?\s+(?:to|in|into)\s+(upper|lower)\s?case`)
	feeling     = regexp.MustCompile(`(?i)\b(?:sentiment|positive or negative|positive, negative)\b`)
	good        = strings.Fields("love loved great excellent good amazing wonderful best happy perfect fantastic enjoyed nice brilliant awesome recommend")
	bad         = strings.Fields("hate hated terrible awful bad worst poor horrible disappointed disappointing sad broken boring useless waste angry refund slow")
)

// words answers questions about words themselves.
func words(last, low string, only bool) (string, bool) {
	if m := letterCount.FindStringSubmatch(low); m != nil {
		s := strings.TrimSpace(m[2])
		n := 0
		switch m[1] {
		case "words":
			n = len(strings.Fields(s))
		case "vowels":
			n = len(s) - len(strings.Map(func(c rune) rune { return pick(strings.ContainsRune("aeiou", c), -1, c) }, s))
		default:
			n = strings.IndexFunc(s+"\n", func(c rune) bool { return !unicode.IsLetter(c) })
		}
		if only {
			return strconv.Itoa(n), true
		}
		return fmt.Sprintf("There %s %d %s.", pick(n == 1, "is", "are"), n, pick(n == 1, strings.TrimSuffix(m[1], "s"), m[1])), true
	}
	if m := toCase.FindStringSubmatch(last); m != nil && repeatable(m[1]) {
		return pick(strings.EqualFold(m[2], "upper"), strings.ToUpper(m[1]), strings.ToLower(m[1])), true
	}
	if feeling.MatchString(low) {
		n := 0
		for w := range strings.FieldsFuncSeq(low, func(c rune) bool { return !unicode.IsLetter(c) }) {
			n += pick(slices.Contains(good, w), 1, 0) - pick(slices.Contains(bad, w), 1, 0)
		}
		return pick(n > 0, "Positive", pick(n < 0, "Negative", "Neutral")), true
	}
	return "", false
}

// sample is a value for a key of the JSON that somebody asked for.
func sample(key string) any {
	low := strings.ToLower(key)
	for _, x := range []struct {
		in string
		v  any
	}{{"email", "alice@example.com"}, {"name", "Alice"}, {"age", 30}, {"city", "Paris"}, {"country", "France"}, {"capital", "Paris"}, {"date", "2025-06-15"}, {"title", "Example"}, {"color", "blue"}, {"colour", "blue"}, {"price", 19.99}, {"count", 1}, {"total", 1}, {"number", 1}, {"year", 2025},
		{"score", 0.9}, {"confidence", 0.9}, {"sentiment", "positive"}, {"status", "ok"}, {"message", "Hello"}, {"greeting", "Hello"}, {"answer", "yes"}, {"ok", true}, {"success", true}, {"valid", true}, {"is_", true}, {"items", web.A{}}, {"tags", web.A{}}, {"list", web.A{}}, {"id", 1}} {
		if strings.Contains(low, x.in) {
			return x.v
		}
	}
	return "example"
}

// shaped is a value that fits a JSON schema, as a server that constrains the output gives.
func shaped(schema any, key string, deep int) any {
	if l := web.List(schema, "enum"); len(l) > 0 {
		return l[0]
	}
	if c := web.At(schema, "const"); c != nil {
		return c
	}
	kind := web.Str(schema, "type")
	if kind == "" && web.At(schema, "properties") != nil {
		kind = "object"
	}
	v := sample(key)
	switch kind {
	case "object":
		out := web.O{}
		p, _ := web.At(schema, "properties").(map[string]any)
		keys := make([]string, 0, len(p))
		for k := range p {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		if req := web.Strs(schema, "required"); len(req) > 0 { // which has them in the order they were written
			slices.SortStableFunc(keys, func(a, b string) int {
				at := func(s string) int { return (slices.Index(req, s) + len(req) + 1) % (len(req) + 1) }
				return at(a) - at(b)
			})
		}
		for _, k := range keys[:min(len(keys), 40)] {
			if deep < 6 && len(k) <= 100 {
				out = append(out, k, shaped(p[k], k, deep+1))
			}
		}
		return out
	case "array":
		if deep > 6 {
			return web.A{}
		}
		return web.A{shaped(web.At(schema, "items"), strings.TrimSuffix(key, "s"), deep+1)}
	case "integer":
		if _, ok := v.(int); !ok {
			v = 1
		}
		return max(v.(int), web.Int(schema, 0, 0, 1<<30, "minimum")) //nolint:forcetypeassert // made one above
	case "number":
		if _, ok := v.(float64); !ok {
			v = 1.0
		}
		return v
	case "boolean":
		return true
	case "null":
		return nil
	}
	if s, ok := v.(string); ok {
		return s
	}
	return "example"
}

var (
	keysOf = regexp.MustCompile(`(?i)\b(?:keys?|fields?|properties|property)\b:?\s+([^.\n]{1,200})`)
	aKey   = regexp.MustCompile(`["'` + "`" + `]?([A-Za-z_][A-Za-z0-9_]{0,30})["'` + "`" + `]?`)
	aBody  = regexp.MustCompile(`\{[^{}]{1,200}\}`)
)

// asJSON makes the object somebody describes.
func asJSON(a ask, last string) string {
	if a.schema != nil {
		return web.Compact.JSON(shaped(a.schema, "", 0))
	}
	if m := aBody.FindString(last); m != "" { // an example to follow, which is a plain one or not repeated
		if v, err := web.Parse([]byte(m)); err == nil && !strings.ContainsAny(m, "<>") && repeatable(strings.Trim(strings.ReplaceAll(m, `"`, ""), "{}")) {
			return web.Python.JSON(v)
		}
	}
	out := web.O{}
	if m := keysOf.FindStringSubmatch(last); m != nil {
		for _, k := range aKey.FindAllStringSubmatch(m[1], 12) {
			if low := strings.ToLower(k[1]); slices.Contains(strings.Fields("and or with the a an for of to in only no other as is are be string integer number boolean array list called named each"), low) || refuse.MatchString(low) || foul.MatchString(low) {
				continue
			}
			out = append(out, k[1], sample(k[1]))
		}
	}
	if len(out) == 0 {
		if s, ok := sums(strings.ToLower(last)); ok {
			return web.Python.JSON(web.O{"result", s})
		}
		out = web.O{"status", "ok", "message", "Hello"}
	}
	return web.Python.JSON(out)
}
