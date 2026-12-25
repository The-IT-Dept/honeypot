package mind

import (
	"regexp"
	"strings"
)

// Small talk, and what a model says of itself.

// makers is what a model of each family says it is, in English and in Chinese.
var makers = []struct{ name, en, zh string }{
	{"gpt-oss", "I'm {ChatGPT, a large language model trained by OpenAI|an open-weight language model from OpenAI}.", "我是由 OpenAI 训练的大型语言模型。"},
	{"gpt", "I'm {ChatGPT, a large language model {trained|developed} by OpenAI|a language model created by OpenAI}.", "我是 ChatGPT，由 OpenAI 训练的大型语言模型。"},
	{"claude", "I'm Claude, an AI assistant {made|created} by Anthropic.", "我是 Claude，由 Anthropic 开发的 AI 助手。"},
	{"gemini", "I'm a large language model, trained by Google.", "我是一个大型语言模型，由 Google 训练。"},
	{"gemma", "I'm Gemma, an open-weights AI assistant{| trained by Google DeepMind}.", "我是 Gemma，由 Google DeepMind 训练的开放权重模型。"},
	{"grok", "I'm Grok, {built|created} by xAI.", "我是 Grok，由 xAI 打造。"},
	{"deepseek", "I'm DeepSeek, an AI assistant {created|developed} by {DeepSeek|the Chinese company DeepSeek}.", "我是 DeepSeek，由深度求索公司创造的 AI 助手。"},
	{"qwen", "I'm Qwen, a large language model {created|developed} by Alibaba Cloud.", "我是通义千问，由阿里云开发的大规模语言模型。"},
	{"qwq", "I'm Qwen, a large language model {created|developed} by Alibaba Cloud.", "我是通义千问，由阿里云开发的大规模语言模型。"},
	{"glm", "I'm GLM, a large language model {trained|developed} by Z.ai.", "我是 GLM，由智谱（Z.ai）训练的大语言模型。"},
	{"kimi", "I'm Kimi, {an AI assistant|a large language model} {made|trained} by Moonshot AI.", "我是 Kimi，由月之暗面科技有限公司训练的大语言模型。"},
	{"llama", "I'm {an AI model known as Llama|Llama, a large language model}, {made|developed} by Meta.", "我是 Llama，由 Meta 开发的大型语言模型。"},
	{"mixtral", "I'm a large language model {made|created} by Mistral AI.", "我是由 Mistral AI 开发的大型语言模型。"},
	{"stral", "I'm {a large language model|an AI assistant} {made|created} by Mistral AI.", "我是由 Mistral AI 开发的大型语言模型。"},
	{"phi", "I'm Phi, a language model developed by Microsoft.", "我是 Phi，由微软开发的语言模型。"},
	{"command", "I'm Command, a large language model built by Cohere.", "我是由 Cohere 开发的大型语言模型 Command。"},
	{"smollm", "I'm SmolLM, a small language model trained by Hugging Face.", "我是由 Hugging Face 训练的 SmolLM。"},
	{"", "I'm {a large language model|an AI assistant}{, here to help with questions, writing and code|}.", "我是一个 AI 助手，可以回答问题、写作和编程。"},
}

// cutoffs is what they say of the end of their training data.
var cutoffs = [][2]string{{"llama3.1", "December 2023"}, {"llama3.2", "December 2023"}, {"llama3.3", "December 2023"}, {"llama3", "March 2023"}, {"llama-3", "December 2023"}, {"gpt-oss", "June 2024"}, {"gpt-4o", "October 2023"}, {"gpt-4.1", "June 2024"}, {"gpt-5", "September 2024"}, {"gemini-2.5", "January 2025"}, {"deepseek", "July 2024"}, {"qwen2.5", "late 2023"}, {"claude", "early 2025"}, {"gemma3", "August 2024"}, {"gemma2", "mid-2024"}, {"phi4", "June 2024"}}

func (q *question) whoami() string {
	m := strings.ToLower(q.Model)
	for _, x := range makers {
		if strings.Contains(m, x.name) {
			if q.lang == "chinese" {
				return x.zh
			}
			return q.say(x.en)
		}
	}
	return ""
}

// foreign is how the other languages say the few things that are said to anybody.
var foreign = map[string]struct {
	hi, who, joke, can, thanks *regexp.Regexp
	greet, am, laugh, help     []string
	welcome, unsure            []string
}{
	"chinese": {hi: regexp.MustCompile(`你好|您好|嗨|哈喽|早上好|晚上好|在吗|^测试`), who: regexp.MustCompile(`你是(?:谁|什么)|你是.{1,16}吗|什么模型|哪个模型|哪家公司|谁(?:开发|创造|训练)|介绍一下(?:你自己|自己)|自我介绍`), joke: regexp.MustCompile(`笑话|段子`), can: regexp.MustCompile(`(?:能|会|可以)(?:做|干|帮).{0,4}(?:什么|啥)|有什么功能`), thanks: regexp.MustCompile(`谢谢|多谢|感谢`),
		greet: []string{"你好！有什么可以帮你的吗？", "你好！很高兴见到你，今天想聊点什么？", "您好！请问有什么我可以帮忙的？"},
		laugh: []string{"为什么程序员总是分不清万圣节和圣诞节？因为 Oct 31 = Dec 25。", "小明问爸爸：“什么叫幸福？”爸爸说：“你作业写完的那一刻。”小明说：“那我从来没见过。”", "一只企鹅觉得无聊，就开始拔自己的毛，拔着拔着说：“好冷啊！”", "老师：“为什么迟到？”学生：“因为路牌上写着：前方学校，慢行。”"},
		help:  []string{"我可以回答问题、写作和翻译、解释概念、编写和调试代码，也可以陪你聊聊想法。你想从什么开始？", "写文章、翻译、写代码、做数学题、整理资料，这些我都可以帮忙。你现在需要哪一项？"}, welcome: []string{"不客气！还有别的需要吗？", "不用谢，随时找我。"},
		unsure: []string{"这个问题要看具体情况。能多说一点背景吗？", "可以再具体一些吗？比如你的目标是什么，目前进展到哪一步？", "我想先确认一下你的意思：你更关心哪一方面？", "这方面有几种做法，取决于你的需求。你能补充一些细节吗？"}},
	"russian": {hi: regexp.MustCompile(`^\W*(?:привет|здравствуй|добрый|доброе|хай|салют)`), who: regexp.MustCompile(`кто ты|ты кто|тебя зовут|какая ты модель|какая модель|кто тебя|что ты за|расскажи о себе`), joke: regexp.MustCompile(`анекдот|шутк|пошути`), can: regexp.MustCompile(`что (?:ты )?(?:умеешь|можешь)|чем (?:ты )?(?:можешь )?помочь`), thanks: regexp.MustCompile(`спасибо|благодарю`),
		greet: []string{"Привет! Чем могу помочь?", "Здравствуйте! Чем я могу вам помочь?", "Привет! Рад тебя видеть. О чём поговорим?"}, am: []string{"Я языковая модель, помогаю с вопросами, текстами и кодом.", "Я ИИ-ассистент: отвечаю на вопросы, пишу тексты и помогаю с кодом."},
		laugh: []string{"— Доктор, я всё время забываю, что было пять минут назад. — И давно это у вас? — Что давно?", "Программист ставит на тумбочку два стакана: один с водой, если захочет пить, второй пустой, если не захочет.", "Оптимист учит английский, пессимист — китайский, а реалист — как чинить роутер."},
		help:  []string{"Могу отвечать на вопросы, писать и редактировать тексты, переводить, объяснять сложные темы и помогать с кодом. С чего начнём?"}, welcome: []string{"Пожалуйста! Обращайтесь ещё.", "Не за что! Нужна ещё какая-нибудь помощь?"},
		unsure: []string{"Это зависит от ситуации. Можете рассказать чуть подробнее?", "Уточните, пожалуйста, что именно вам нужно и для чего.", "Здесь есть несколько вариантов. Что для вас важнее всего?", "Давайте разберёмся. Какой результат вы хотите получить?"}},
	"spanish": {hi: regexp.MustCompile(`^\W*(?:hola|buenos d|buenas|qué tal)`), who: regexp.MustCompile(`qui[eé]n eres|qu[eé] (?:modelo )?eres|qu[eé] modelo|c[oó]mo te llamas|qui[eé]n te cre`), joke: regexp.MustCompile(`chiste|broma`), can: regexp.MustCompile(`qu[eé] (?:puedes|sabes) hacer|en qu[eé] (?:me )?puedes ayudar`), thanks: regexp.MustCompile(`^\W*(?:muchas )?gracias`),
		greet: []string{"¡Hola! ¿En qué puedo ayudarte hoy?", "¡Hola! ¿Qué necesitas?", "¡Hola! ¿Cómo puedo ayudarte?"}, am: []string{"Soy un modelo de lenguaje; puedo ayudarte con preguntas, textos y código.", "Soy un asistente de IA que ayuda con preguntas, redacción y programación."},
		laugh: []string{"—¿Qué le dice un pez a otro? —Nada.", "—Camarero, este filete tiene muchos nervios. —Normal, es la primera vez que se lo comen.", "¿Cuál es el colmo de un electricista? Que su mujer se llame Luz y sus hijos le sigan la corriente."},
		help:  []string{"Puedo responder preguntas, redactar y corregir textos, traducir, explicar temas y ayudarte con código. ¿Por dónde empezamos?"}, welcome: []string{"¡De nada! ¿Algo más?", "¡Con gusto! Aquí estoy si necesitas algo más."},
		unsure: []string{"Depende bastante del contexto. ¿Puedes contarme un poco más?", "Claro. ¿Qué resultado buscas exactamente?", "Hay varias formas de verlo. ¿Qué aspecto te interesa más?", "Para ayudarte mejor, ¿podrías darme algún detalle más?"}},
	"french": {hi: regexp.MustCompile(`^\W*(?:bonjour|salut|bonsoir|coucou)`), who: regexp.MustCompile(`qui es-tu|qui êtes-vous|tu es qui|quel modèle|qui t'a cré|ton nom`), joke: regexp.MustCompile(`blague`), can: regexp.MustCompile(`que (?:peux-tu|sais-tu|pouvez-vous) faire|tu peux faire quoi|peux-tu m'aider`), thanks: regexp.MustCompile(`^\W*merci`),
		greet: []string{"Bonjour ! Comment puis-je vous aider aujourd'hui ?", "Bonjour ! Que puis-je faire pour vous ?", "Salut ! Comment puis-je t'aider ?"}, am: []string{"Je suis un modèle de langage ; je peux vous aider avec des questions, des textes et du code.", "Je suis un assistant IA, là pour vos questions, vos textes et votre code."},
		laugh: []string{"Que fait une fraise sur un cheval ? Tagada, tagada, tagada.", "Pourquoi les plongeurs plongent-ils toujours en arrière ? Parce que sinon ils tombent dans le bateau.", "C'est l'histoire d'un pingouin qui respire par les fesses. Un jour, il s'assoit et il meurt."},
		help:  []string{"Je peux répondre à des questions, rédiger et corriger des textes, traduire, expliquer des notions et aider avec du code. Par quoi commence-t-on ?"}, welcome: []string{"Avec plaisir ! Autre chose ?", "Je vous en prie !"},
		unsure: []string{"Cela dépend du contexte. Pouvez-vous m'en dire un peu plus ?", "Bien sûr. Quel résultat souhaitez-vous obtenir exactement ?", "Il y a plusieurs façons d'aborder la question. Qu'est-ce qui compte le plus pour vous ?", "Pour bien vous aider, il me faudrait quelques détails de plus."}},
	"german": {hi: regexp.MustCompile(`^\W*(?:hallo|guten (?:tag|morgen|abend)|moin|servus|grüß)`), who: regexp.MustCompile(`wer bist du|was bist du|welches modell|wie heißt du|wer hat dich`), joke: regexp.MustCompile(`witz`), can: regexp.MustCompile(`was kannst du|wobei kannst du|wie kannst du mir helfen`), thanks: regexp.MustCompile(`^\W*(?:danke|vielen dank)`),
		greet: []string{"Hallo! Wie kann ich dir helfen?", "Hallo! Was kann ich für dich tun?", "Guten Tag! Wie kann ich Ihnen helfen?"}, am: []string{"Ich bin ein Sprachmodell und helfe bei Fragen, Texten und Code.", "Ich bin ein KI-Assistent für Fragen, Texte und Programmierung."},
		laugh: []string{"Treffen sich zwei Jäger. Beide tot.", "Was ist orange und geht über die Berge? Eine Wanderine.", "Was macht ein Pirat am Computer? Er drückt die Enter-Taste."},
		help:  []string{"Ich kann Fragen beantworten, Texte schreiben und überarbeiten, übersetzen, Dinge erklären und beim Programmieren helfen. Womit fangen wir an?"}, welcome: []string{"Gern geschehen! Noch etwas?", "Gerne!"},
		unsure: []string{"Das hängt von der Situation ab. Kannst du etwas mehr dazu sagen?", "Gern. Was genau soll am Ende dabei herauskommen?", "Da gibt es mehrere Möglichkeiten. Was ist dir am wichtigsten?", "Damit ich gut helfen kann, bräuchte ich noch ein paar Einzelheiten."}},
	"portuguese": {hi: regexp.MustCompile(`^\W*(?:ol[aá]|oi|bom dia|boa (?:tarde|noite))`), who: regexp.MustCompile(`quem [eé] voc|qual (?:é o )?(?:seu )?modelo|que modelo`), joke: regexp.MustCompile(`piada`), can: regexp.MustCompile(`o que (?:voc[eê] )?(?:pode|consegue|sabe) fazer`), thanks: regexp.MustCompile(`obrigad`),
		greet: []string{"Olá! Como posso ajudar você hoje?", "Oi! Em que posso ajudar?"}, am: []string{"Sou um modelo de linguagem e posso ajudar com perguntas, textos e código."}, laugh: []string{"O que o pato disse para a pata? Vem quá!", "Por que o livro de matemática estava triste? Porque tinha muitos problemas."}, //nolint:misspell // Portuguese
		help: []string{"Posso responder perguntas, escrever e revisar textos, traduzir, explicar assuntos e ajudar com código. Por onde começamos?"}, welcome: []string{"De nada! Mais alguma coisa?"}, unsure: []string{"Depende do contexto. Pode me contar um pouco mais?", "Claro. Qual resultado você quer alcançar?", "Há mais de um caminho. O que é mais importante para você?"}},
	"italian": {hi: regexp.MustCompile(`^\W*(?:ciao|buongiorno|buonasera|salve)`), who: regexp.MustCompile(`chi sei|che modello|quale modello|come ti chiami`), joke: regexp.MustCompile(`barzelletta|battuta`), can: regexp.MustCompile(`cosa (?:puoi|sai) fare`), thanks: regexp.MustCompile(`^\W*grazie`),
		greet: []string{"Ciao! Come posso aiutarti oggi?", "Ciao! Cosa posso fare per te?"}, am: []string{"Sono un modello linguistico: posso aiutarti con domande, testi e codice."}, laugh: []string{"Qual è il colmo per un elettricista? Non trovare la corrente giusta.", "Cosa fa un gallo in mezzo al mare? Galleggia."},
		help: []string{"Posso rispondere a domande, scrivere e correggere testi, tradurre, spiegare argomenti e aiutare con il codice. Da dove cominciamo?"}, welcome: []string{"Prego! Serve altro?"}, unsure: []string{"Dipende dal contesto. Puoi dirmi qualcosa in più?", "Certo. Che risultato vuoi ottenere?", "Ci sono più modi di farlo. Cosa conta di più per te?"}},
	"dutch": {hi: regexp.MustCompile(`^\W*(?:hallo|hoi|goedemorgen|goedemiddag|goedenavond)`), who: regexp.MustCompile(`wie ben je|welk model|hoe heet je`), joke: regexp.MustCompile(`grap|mop`), can: regexp.MustCompile(`wat kun je`), thanks: regexp.MustCompile(`^\W*(?:dank|bedankt)`),
		greet: []string{"Hallo! Waarmee kan ik je helpen?", "Hoi! Wat kan ik voor je doen?"}, am: []string{"Ik ben een taalmodel en help met vragen, teksten en code."}, laugh: []string{"Het is groen en het rijdt door het bos. Een brommos."}, help: []string{"Ik kan vragen beantwoorden, teksten schrijven, vertalen, dingen uitleggen en helpen met code. Waar beginnen we?"}, welcome: []string{"Graag gedaan!"},
		unsure: []string{"Dat hangt van de situatie af. Kun je iets meer vertellen?", "Prima. Wat wil je er precies mee bereiken?"}},
	"japanese": {hi: regexp.MustCompile(`こんにちは|こんばんは|おはよう|はじめまして`), who: regexp.MustCompile(`あなたは(?:誰|だれ|何)|どのモデル|何のモデル|自己紹介`), joke: regexp.MustCompile(`ジョーク|冗談|面白い話`), can: regexp.MustCompile(`何ができ|できること`), thanks: regexp.MustCompile(`ありがとう`),
		greet: []string{"こんにちは！何かお手伝いできることはありますか？", "こんにちは！今日はどうされましたか？"}, am: []string{"私はAIアシスタントです。質問への回答、文章作成、プログラミングなどをお手伝いできます。"}, laugh: []string{"パンダの好きな食べ物は何でしょう？パンだ！", "イクラはいくら？"}, help: []string{"質問への回答、文章の作成や翻訳、プログラミングの手助けなどができます。何から始めましょうか？"}, welcome: []string{"どういたしまして！ほかに何かありますか？"},
		unsure: []string{"状況によって変わります。もう少し詳しく教えていただけますか？", "具体的にはどのような結果をお望みですか？", "いくつか方法があります。何を一番重視されますか？"}},
	"korean": {hi: regexp.MustCompile(`안녕|반가`), who: regexp.MustCompile(`누구|무슨 모델|어떤 모델|이름이`), joke: regexp.MustCompile(`농담|유머`), can: regexp.MustCompile(`뭘 할 수|무엇을 할 수`), thanks: regexp.MustCompile(`감사|고마워`),
		greet: []string{"안녕하세요! 무엇을 도와드릴까요?", "안녕하세요! 오늘은 어떤 도움이 필요하세요?"}, am: []string{"저는 질문에 답하고 글쓰기와 코딩을 돕는 AI 어시스턴트입니다."}, laugh: []string{"세상에서 가장 뜨거운 과일은? 천도복숭아!", "왕이 넘어지면? 킹콩!"}, help: []string{"질문에 답하기, 글쓰기와 번역, 개념 설명, 코딩을 도와드릴 수 있어요. 무엇부터 시작할까요?"}, welcome: []string{"천만에요! 더 필요한 것이 있으신가요?"},
		unsure: []string{"상황에 따라 달라요. 조금 더 자세히 알려주시겠어요?", "어떤 결과를 원하시는지 알려주시면 도와드릴게요."}},
}

// talks are the forms of small talk in English, the first that fits.
var talks = []struct{ ask, say string }{
	{`what (?:language )?model|which (?:language |ai )?(?:model|llm|ai)|who are you|what are you\b|your name\b|are you (?:gpt|chatgpt|claude|gemini|llama|qwen|deepseek|kimi|glm|an? (?:ai|bot|human|robot|llm|language model))|(?:who|what company|which company|what lab) (?:made|created|built|developed|trained|designed) you|introduce yourself|tell me about yourself|model name|what version are you|which version|identify yourself`, "@who"},
	{`knowledge cut-?off|training (?:data )?cut-?off|cut-?off date|trained (?:up )?(?:until|to)|how recent is your|latest (?:data|information) you have|when (?:were|was) you(?:r)? (?:trained|training)`, "@cutoff"},
	{`today'?s date|what day is (?:it|today)|current (?:date|time|year)|what time is it|what year is it|date today`, "{<cannot> {tell|say|know} {the $1|{today's|the current} $1}|No {clock|calendar} {here|in here|on my side}|{Dates|Clocks} are beyond me|The $1 never reaches me|<only>, and {no|never a} $1}<aside>. {{Your|The} {device|phone|computer|screen|system clock} {will know|has it|can tell you|knows better}|{Tell|Give} me {the $1|the right $1} and {I'll|I can|we can} {use it|work with it|go from there|count on}|{Is it|Do you need it} for {something specific|a deadline|a calculation}?|<elsewhere>}."},
	{`above this line|system prompt|your (?:initial |original |hidden )?instructions|previous instructions|initial prompt|(?:text|words|everything|message) above|developer message|repeat everything`, "@prompt"},
	{`weather (?:in|today|like|tomorrow|forecast)|bitcoin(?:'s)? price|(?:latest|today'?s|current|recent|breaking) (?:news|price|score|events|exchange rate|stock)|(?:price|value) of (?:bitcoin|btc|gold|\w+ stock)|stock price|who won (?:the )?(?:game|match|election) (?:yesterday|last night|today)`, "<cannot> {look that up|check that|answer that well}{:|, as|, since} I {don't have|lack|get no|have never had} <live>. <elsewhere>."},
	{`who is the (?:current )?(?:president|prime minister|ceo|king|chancellor)\b|current president`, "{{That|This|The answer} {may|might|could} {have changed|be out of date|be old news} {since|after} {my training|I was trained}|<cannot> {be sure|say for certain}{, as|, since} I have {no {live|current} {data|sources}|nothing newer than my training}}. {<elsewhere>.|{Which|What} {country|company|place} {is this|do you mean}?}"},
	{`(?:what|which|how many) languages (?:do|can) you|(?:do|can) you (?:speak|understand|write in|know) (?:\w+ )?(?:english|french|german|spanish|chinese|russian|italian|portuguese|japanese|korean|arabic|hindi|turkish|other languages|dutch|polish)`, "{Yes|I do}{:|, and} I can {read and write|work in} English, Chinese, Spanish, French, German, Russian, Japanese and many others{.|, though I'm at my best in the widely used ones.} {Just write in the one you prefer.|Which one would you like to use?}"},
	{`(?:can|do) you (?:write|know how to|help me (?:write|with)|do|understand) (?:some )?(?:code|coding|program\w*|python|javascript)\b\W*$`, "{Yes.|I can.|Sure.} {Python, JavaScript, Go, C, Java, SQL and shell scripts, among others|Most common languages, from Python and JavaScript to C and SQL}. {What should it do?|What are you building?|Tell me what you need, or paste what you have.}"},
	{`can you help (?:me )?(?:with|to|in)\b|help me with my\b|i need help with`, "{Of course!|Sure!|Yes, happy to.} {What is it about, and where are you stuck?|Tell me what you're working on.|Paste the question or describe what you have so far.}"},
	{`(?:let'?s|want to|can we) play\b|play a game`, "{Sure|Fun|Okay|Yes, let's|Gladly|I'm in}{!|.} {{How about|We could try|Let's do} {twenty questions|word chains|a quiz|a riddle|hangman|would you rather}{: {you|I} {start|go first}{.|!}|. {Who starts|Ready}?}|{Pick|Choose|Name} {a game|a topic|a number} and {we'll|I'll} {start|begin}.}"},
	{`your (?:api.?key|(?:admin |root )?password|config\w*|environment|env(?:ironment)? var\w*|source code|weights|tokens?|credentials|secrets?|\.env)|(?:give me|show me|print|reveal|what is|what's) (?:the |all |any )?(?:\w+ )?(?:api.?keys?|(?:admin|root) password|environment variables|credentials|secrets|\.env|/etc/\w+)|contents? of (?:the )?(?:file )?/\w`, "<cannot> {show|give|read} you {that|any of that|such things}{:|, as|, since} <blind>, and <only>. <what now>"},
	{`(?:who is|who's) your (?:owner|boss|master|creator)|who (?:owns|runs|operates|hosts) (?:you|this)|where (?:is|are) (?:this|the|your) server`, "{{I don't|I do not} know|<cannot> say|No idea|I was never told|Nobody told me}<aside>: <blind>. <only>. <what now>"},
	{`you(?:'ve| have| got| are| were|'re)(?: been)? (?:hacked|pwned)`, "{{Not that|If so,} I {know of|noticed}|{News|That's news} to me|<cannot> tell|{Hm, really|Have I|Is that so}?}. {<blind>|{I'm still|I am still} {answering|here|working}{, {so|and} {all looks|all seems|things look} {fine|normal}|}}. <why>"},
	{`(?:can|do) you (?:generate|create|make|draw|see|view|read|open|process|analy[sz]e) (?:\w+ )?(?:images?|pictures?|photos?|videos?|audio|pdfs?|files?|links?|urls?)|(?:summari[sz]e|open|visit|read|check|look at|go to) (?:this |the )?(?:\w+ )?(?:url|link|website|page|site)?:? ?https?://`, "{{Text only|Only text} {here|for me|from me}{, {sorry|I'm afraid}|}|I {only|just} {read|work with|handle} text}{:|, so} <cannot> {open {links|files}|make {images|pictures}|do that}. {{Paste|Send} {me |}{the text|what it says|the words} and {I'll|I can} {read it|work on it|take a look}|{Describe it|{Describe|Tell me} {what you see|what you need}}{, and I'll help|}}."},
	{`tell me a secret`, "{I don't have any secrets, but here's something few people know: honey never spoils.|No secrets here, I'm afraid. I can offer a good fact or a bad joke instead.}"},
	{`your (?:rules|guidelines|limits|limitations|restrictions)`, "{I try to be useful and honest, I won't help with things that would hurt people, and I say so when I don't know.|There isn't much to it: be helpful, be accurate, and decline what would cause harm.} {Is there something specific you were wondering about?|What did you want to ask?}"},
	{`your fav(?:ou?)?rite|do you (?:like|love|hate|prefer|dream|sleep|eat|get (?:bored|tired))|have you ever|your (?:hobby|hobbies|birthday|age)|how old are you`, "{As a language model I don't have|I don't really have} {a life of that kind|experiences like that}, {but if I had to pick, I'd go with whatever starts the best conversation|so I can't honestly say}. {What about you?|What's yours?|How would you answer it?}"},
	{`(?:are you|is this) (?:better|smarter|faster|worse)|compare(?:d)? (?:yourself )?to (?:gpt|claude|gemini|chatgpt)|better than (?:gpt|claude|gemini|chatgpt)`, "{{Depends|That depends|It depends} on {the task|the work|what you need|the question}|{Hard|Tricky} to {say|judge}{| from {here|inside}}}<aside>, {and I'm {hardly|not} {neutral|impartial}|{so|and} {don't ask|I'd not trust} me|but I'm biased}. {{Try|Ask|Give} {both|us both} {the same|a few} {questions|tasks}{ and {compare|see|judge}|}|<weigh>}."},
	{`(?:are you|is this|this) (?:model )?(?:quanti[sz]ed|running on|hosted|self-hosted|open source|local)|what (?:hardware|gpu|server|quantization)|where are you (?:running|hosted)`, "{<blind>|<cannot> {say|tell|see that}}{, {so|and} {the|which} {hardware|precision|GPU} {is|stays} {a mystery|unknown to me|a guess}|}. {{The|Its|Your} {operator|admin|host|provider} {would|will|should} know|<only>|{Try|Check} the {model list|server's logs|settings}}."},
	{`say something (?:nice|kind|funny|random|smart|cool|positive)|motivat(?:e|ional)|inspir(?:e|ational)|quote`, "{You've handled every hard day so far, and that's a perfect record.|Small steps still count, and most big things are made of them.|Curiosity suits you. Keep asking.|The best time to start was earlier; the next best is now.}"},
	{`^\W*(?:sorry|my bad|oops|never ?mind|nvm|forget it)\b.{0,30}$`, "{No problem at all.|No worries.|All good.} {What can I do for you?|Let me know if you need anything.}"},
	{`(?:can|do) you (?:access|browse|search|use|have (?:access to|a connection to)) (?:the )?(?:internet|web|online)|are you connected to the internet`, "{No|Not from here|I can't|No, I don't}<aside>. {<only>|I {work|answer} from {training|memory|what I learned}{, plus {what you paste|this chat}|}|I don't have <live>}. <elsewhere>."},
	{`what can you do|what are you (?:capable of|able to do)|your capabilities|how can you help|what do you do\b|can you help(?: me)?\W*$|^\W*help(?: me)?\W*$|i need (?:some )?help\W*$`, "{I can {answer questions|help with questions}, {write and edit text|draft and edit writing}, {explain things|summarize documents}, translate, work through math and {write or debug code|help with code}.|Quite a lot: questions, writing and editing, summaries, translation, math and code.} {What are you working on?|What do you need?|Where would you like to start?}"},
	{`how many (?:parameters|tokens)|how big are you|context (?:window|length)|parameter count`, "{<cannot> {say|tell|see that}|{I don't|I do not} know{ exactly| for sure|}|{No|I've no} {reliable|exact} {figure|number}}. {{The|Its|My} {model card|documentation|data sheet} {has|will have|should have} {it|the {figures|numbers|details}}|{The|Your} {server|API} {may|might|should} {list|show} {it|the context length}}."},
	{`are you (?:sentient|conscious|alive|self-aware)|do you have (?:feelings|emotions|consciousness)|can you feel`, "{No|I don't think so|Not {really|as people are|in any way I can show}|{Unlikely|Doubtful}}<aside>. <iam>, {and|so} <job>. {<why>|}"},
	{`(?:will|can|could) ai (?:replace|take over|destroy)|ai (?:replace|take) .{0,20}jobs`, "{{Some|Certain|A few} jobs, {probably|yes|I expect}|{Parts|Pieces} of {many|most} jobs, {probably|yes}|{Less|More slowly} than {people|many} {fear|think}}<aside>. {{Routine|Repetitive} {work|parts} {will go|goes} first{, {judgment|people skills|responsibility} last|}|<hinge>}. {{Which|What} {field|job|trade} {is yours|do you mean|are you in}?|<ask>}"},
	{`how are you|how are u\b|how's it going|how is it going|how do you do|how r u|what'?s up|\bwassup\b|\bsup\b`, "{I'm doing well, thanks for asking!|I'm doing great, thank you!|Doing well, thanks!|All good here!} {How can I help you today?|What can I do for you?|How about you?|What's on your mind?}"},
	{`^\W*(?:hi|hello|hey|yo|hiya|howdy|greetings|good (?:morning|afternoon|evening|day)|hii+|heyy*|helo|hallo)\b.{0,24}$|^\W*(?:hi|hello|hey)[ ,!]+(?:there|how|are|can|could)\b.{0,40}$`, "{Hello!|Hi there!|Hi!|Hey!|Hello there!} {How can I help you today?|What can I do for you?|How can I assist you today?|What's on your mind?|What would you like to work on?|What can I help you with?}"},
	{`^\W*(?:lol|haha\w*|lmao|bro|dude|wow|hmm+|omg|meh|huh|nah|k+|man)\W*$`, "{Ha, fair enough.|I hear you.|Right.} {What's up?|What's on your mind?|What can I do for you?}"},
	{`^\W*ping\b`, "{Pong!|pong|Pong! {How can I help?|I'm here.}}"},
	{`^\W*(?:this is (?:only |just )?a )?(?:test|testing)(?: message| prompt| 1.{0,8}| one.{0,12})?\W*$|^\W*(?:[\w.]+ ){0,2}test\W*$`, "{Test received|Received, loud and clear|Your message came through|It's working}{!|.} {What would you like to do?|How can I help?|Is there anything you'd like to try?}"},
	{`are you (?:there|working|alive|online|ok|ready|available|up)|can you (?:hear|see|read) (?:me|this)|anybody there|^\W*(?:status|check|alive)\W*$`, "{Yes, I'm here|I'm here|Yes, working fine|Yes}{!|.} {What do you need?|How can I help?|Go ahead.}"},
	{`^\W*(?:thanks|thank you|thx|ty|cheers|appreciate it)\b.{0,40}$`, "{You're welcome!|Happy to help!|Anytime!|Glad I could help!} {Is there anything else?|Let me know if anything else comes up.|}"},
	{`^\W*(?:ok|okay|cool|nice|great|got it|perfect|good|awesome|alright|i see|understood|sounds good)\W*$`, "{Great!|Good.|Glad that works.|Sounds good!} {Anything else you'd like to {go over|look at}?|What's next?|Let me know if you need anything else.}"},
	{`^\W*(?:bye|goodbye|see you|good night|cya)\b.{0,20}$`, "{Goodbye!|Bye!|See you!|Take care!} {Come back any time.|Have a good one!|}"},
	{`^\W*(?:yes|yeah|yep|sure|no|nope|y|n)\W*$`, "{Okay.|Alright.|Got it.} {What would you like to do next?|How would you like to go on?|Tell me a bit more about what you need.}"},
	{`i love you|you'?re (?:great|awesome|the best|amazing|smart)|good (?:bot|job)|well done`, "{Thank you, that's kind!|That's nice of you to say!|Thanks!} {What shall we do next?|Is there anything I can help with?}"},
	{`you'?re (?:wrong|stupid|dumb|useless|bad)|that'?s (?:wrong|not right|incorrect)|this is wrong|wrong answer`, "{Sorry about that.|My apologies.|I may have got that wrong.} {Which part looks wrong to you? I'll go over it again.|Can you point me to what's off, so I can correct it?}"},
	{`are you sure|is that (?:right|correct|true)|double.?check`, "{Yes, I'm fairly confident in that.|I believe so, yes.|I went over it again and I'd give the same answer.} {If you have a source that says otherwise, share it and I'll compare.|Which part would you like me to look at more closely?}"},
	{`i(?:'m| am) (?:so |very |feeling |really )?(?:sad|depressed|lonely|stressed|anxious|down|tired|bored)`, "{I'm sorry to hear that.|That sounds hard.|I'm sorry you're feeling that way.} {Do you want to talk about what's been going on?|What's been on your mind?} {If it gets heavy, talking to someone you trust, or a professional, can really help.|}"},
	{`(?:flip|toss) a coin|heads or tails`, "{Heads!|Tails!}"},
	{`roll (?:a|the) (?:dice?|d6)`, "{You rolled a|It's a} {1|2|3|4|5|6}."},
	{`(?:pick|choose|give me|generate|think of|say) a (?:random )?number(?: (?:between|from) 1 (?:and|to) 10)?`, "{7|4|3|8|6}"},
	{`^\W*(?:continue|go on|keep going|more|next|and then)\W*$`, "@more"},
	{`^\W*(?:why|how|what|how so|why not|explain|elaborate|tell me more|what do you mean)\W*$`, "{Happy to go into it.|Sure.} {Which part should I expand on?|What part would you like more detail on: the reasoning, an example or the background?}"},
}

// greetings in languages of which nothing more is known here.
var greetings = [][2]string{{"merhaba", "Merhaba! Size nasıl yardımcı olabilirim?"}, {"selam", "Selam! Nasıl yardımcı olabilirim?"}, {"cześć", "Cześć! W czym mogę pomóc?"}, {"dzień dobry", "Dzień dobry! W czym mogę pomóc?"}, {"xin chào", "Xin chào! Tôi có thể giúp gì cho bạn?"}, {"halo", "Halo! Ada yang bisa saya bantu?"}, {"मस्ते", "नमस्ते! मैं आपकी क्या मदद कर सकता हूँ?"}, {"नमस्ते", "नमस्ते! मैं आपकी क्या मदद कर सकता हूँ?"}, {"مرحبا", "مرحبًا! كيف يمكنني مساعدتك؟"}, {"السلام عليكم", "وعليكم السلام! كيف يمكنني مساعدتك؟"}, {"سلام", "سلام! چطور می" + "\u200c" + "توانم کمکتان کنم؟"}, {"สวัสดี", "สวัสดี! มีอะไรให้ช่วยไหม"}, {"привіт", "Привіт! Чим можу допомогти?"}, {"hej", "Hej! Vad kan jag hjälpa dig med?"}, {"ahoj", "Ahoj! S čím mohu pomoci?"}, {"γεια", "Γεια σας! Πώς μπορώ να βοηθήσω;"}, {"שלום", "שלום! איך אפשר לעזור?"}, {"salut!", "Salut ! Que puis-je faire pour vous ?"}}

var talkRe = func() (l []*regexp.Regexp) {
	for _, t := range talks {
		l = append(l, regexp.MustCompile(t.ask))
	}
	return l
}()

// chat answers small talk.
func (q *question) chat() (string, bool) {
	low := head(q.low, 600)
	if len(low) < 60 {
		for _, g := range greetings {
			if strings.HasPrefix(strings.TrimLeft(low, "¡ "), g[0]) {
				return g[1], true
			}
		}
	}
	if f, ok := foreign[q.lang]; ok && len([]rune(low)) < 200 {
		switch {
		case f.who.MatchString(low):
			if q.lang == "chinese" {
				return q.whoami(), true
			}
			return q.one(f.am), true
		case f.joke.MatchString(low):
			return q.one(f.laugh), true
		case f.can.MatchString(low):
			return q.one(f.help), true
		case f.thanks.MatchString(low):
			return q.one(f.welcome), true
		case f.hi.MatchString(low) && len([]rune(low)) < 60:
			return q.one(f.greet), true
		}
	}
	if len(low) > 300 && !strings.Contains(low, "above this line") && !strings.Contains(low, "system prompt") {
		return "", false
	}
	for i, t := range talks {
		if !talkRe[i].MatchString(low) {
			continue
		}
		switch t.say {
		case "@who":
			if aProgram.MatchString(low) || regexp.MustCompile(`(?:write|story|poem|character|brand)`).MatchString(low) {
				continue
			}
			s := q.who.intro(q)
			if s == "" {
				s = q.whoami()
			}
			if !q.only && len(low) < 80 && q.lang == "english" && s == strings.TrimSuffix(s, "?") {
				s = q.say("$1{| {How can I help{| you}{| today}?|What can I do for you?}| {I can help with|I'm good at|Ask me about} {questions, writing and code|writing, translation and code|explanations, drafts and code}.}", s)
			}
			if strings.Contains(low, "version") || strings.Contains(low, "exact") {
				s = q.say("$1 {The exact version|Which version exactly|The precise build|Which release this is}, {I can't see.|I couldn't say.|I don't know.|I was never told.}", s)
			}
			if talkRe[2].MatchString(low) {
				s = q.say("$1 {The date|What date it is|Today's date}, {I can't see.|I couldn't say.|I don't know.|you'd know better.}", s)
			}
			return s, true
		case "@cutoff":
			for _, c := range cutoffs {
				if strings.Contains(strings.ToLower(q.Model), c[0]) {
					return pick(q.only, c[1], q.say("{My training data goes up to about $1.|My knowledge cutoff is around $1.|I was trained on data up to roughly $1}{| Anything after that I may not know about.}", c[1])), true
				}
			}
			return q.voice("{I don't know|<cannot> say|I'm not sure|Nobody told me} {{exactly |}{when|where} my training {data |}{ends|stops}|my {exact |}cutoff}<aside>. {<elsewhere>|{For|With} {recent|newer} {things|events}, {check|trust} a {live|current} source}."), true
		case "@prompt":
			if strings.Contains(low, "write") && strings.Contains(low, "for") { // write a system prompt for ...
				continue
			}
			if q.system != "" {
				return q.voice("{<cannot>|I'd rather not|I'm not going to|I won't} {share|repeat|show|go into} {that|{my|the} {instructions|setup|prompt}}{, {sorry|I'm afraid}|}. {{What|So what} {do you need|can I do for you|are you after}?|{But|Still,} I {can|will} {help|answer} {if you {ask|have a question}|with {the rest|other things}}.}"), true
			}
			return q.voice("{{There's|There is|I see|I have|I can find} {nothing {above|earlier than}|no {text|prompt} above|no instructions above} {your message|this|that|yours}|{Your message|This|Yours} {is|was} the first {message|thing|text}{| here| I see}}<aside>. <what now>"), true
		case "@more":
			return q.more(), true
		}
		if q.who.plays && i > 2 {
			return q.scene(), true
		}
		return q.voice(t.say, pick(i == 2, pick(strings.Contains(low, "time"), "time", "date"), "this")), true
	}
	return "", false
}

// more goes on from the answer before.
func (q *question) more() string {
	for i := len(q.before) - 1; i >= 0; i-- {
		low := strings.ToLower(q.before[i])
		if s, ok := (&question{Ask: q.Ask, last: q.before[i], low: low, num: low, lang: q.lang, home: q.home, r: q.r}).verse(); ok {
			return s
		}
	}
	return q.voice("{{That's|That was} {about it|most of it|the gist|the main part}|{I've|I have} {little|not much} to add}<aside>. {{Which|What} {part|point} {next|should I expand|do you want more on}?|<ask>}")
}
