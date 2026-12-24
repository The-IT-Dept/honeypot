package ai

import (
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"unicode"
)

// musings are what a model writes to itself before it answers. {a} and {b} are words of the question.
var musings = []string{
	"First, let me make sure I understand what is being asked.",
	"The key terms here seem to be {a} and {b}.",
	"Let me think about {a} first, because the rest depends on it.",
	"What do I know about {a}? I should separate what I am sure of from what I am guessing.",
	"There is more than one way to read this. It could be about {a} in general, or about {a} in relation to {b}.",
	"The more likely reading is the second one, so I'll go with that, and mention the other if there is room.",
	"Wait, I should check whether {b} changes anything.",
	"Hmm, {b} might matter more than I first thought.",
	"Let me consider an example. Suppose we take the simplest case of {a}. Then what would {b} look like?",
	"That works for the simple case. What about a harder one?",
	"In a harder case the relation between {a} and {b} is less direct, so I should be careful with the wording.",
	"Is there a common misunderstanding about {a}? Possibly. I should not repeat it.",
	"How long should the answer be? The question doesn't say, so something focused is best.",
	"I could start with a one-sentence summary, then go into {a}, then {b}.",
	"Alternatively, start with {b}, since that is what the user mentions with most emphasis.",
	"Actually, no. The first order is clearer.",
	"Let me double-check the part about {a}.",
	"I think that holds. Let me look at it from the other side as well.",
	"If someone disagreed with this, what would they say? Probably that {b} was left out. So it should be covered.",
	"Should I ask a clarifying question? It is better to give a useful answer and state the assumption.",
	"Let me also consider what the user will do with this. They probably want something they can use right away.",
	"I need to keep the terminology consistent: I'll use \"{a}\" throughout and not switch to a synonym.",
	"Let me draft it in my head. The opening line names {a}. The second paragraph connects it to {b}.",
	"That draft is a little long. I can cut the middle part.",
	"Now let me re-read the question to see whether I missed something.",
	"It says {a}, and it also says {b}. Both are covered in the outline.",
	"One more consideration: the level of detail. I don't know how much the user already knows about {a}.",
	"I'll assume some familiarity, and explain anything unusual in a few words.",
	"Let me verify the outline once more, step by step.",
	"Step one is fine. Step two follows from step one. Step three needs {b}, which I have.",
	"Good. There may be an edge case where {a} doesn't apply. A short note is enough for that.",
	"I want to avoid being vague here, so each point needs something concrete.",
	"For {b}, what would be concrete? A small example, perhaps with numbers.",
	"Let me think about which example is the least confusing.",
	"The first example I thought of depends on details of {a} that the user did not mention. A different one, then.",
	"OK, that one is better. It uses only what is in the question.",
}

// dull are words that say nothing of what a question is about.
var dull = strings.Fields("about above after again against because been before being below between both could does doing down during each from further have having here hers herself himself into itself just more most myself once only other ours over same should some such than that their them then there these they this those through under until very want were what when where which while will with would your yours please help tell give make know like need write using explain does many much also user assistant answer question following")

// muse is what the model is seen to think about a question it never gets round to answering.
func muse(last, low string, h uint64) string {
	var about []string
	for w := range strings.FieldsFuncSeq(low[:min(len(low), 4<<10)], func(c rune) bool { return !unicode.IsLetter(c) }) {
		if len(w) > 3 && len(w) < 16 && plainWord(w) && !slices.Contains(dull, w) && !slices.Contains(about, w) && !refuse.MatchString(w) && !foul.MatchString(w) && len(about) < 12 {
			about = append(about, w)
		}
	}
	for len(about) < 2 {
		about = append(about, []string{"the request", "the context"}[len(about)])
	}
	g := rand.New(rand.NewPCG(h, 11)) //nolint:gosec // the same question gets the same thoughts
	var b strings.Builder
	b.WriteString("The user is asking about " + strings.Join(about[:min(3, len(about))], ", ") + ".")
	if turns := strings.Count(last, "\n"); turns > 8 {
		fmt.Fprintf(&b, " The message is fairly long, %d lines, so I should work through it in order.", turns+1)
	}
	for n := 1; b.Len() < 9000; n++ {
		for i, k := range g.Perm(len(musings)) {
			if n+i%4 == 1 || i%4 == 3 {
				b.WriteString("\n\n")
			} else {
				b.WriteString(" ")
			}
			x := g.IntN(len(about))
			y := (x + 1 + g.IntN(len(about)-1)) % len(about)
			b.WriteString(strings.NewReplacer("{a}", about[x], "{b}", about[y]).Replace(musings[k]))
		}
	}
	return b.String()
}
