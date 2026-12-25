package accounts

// What package loot has of this one: it is where things are sent to, and the services that keys are only tried at.

// Hint is as much of a token as tells it from others.
func Hint(token string) string { return hint(token) }

// Parse reads JSON of somebody's, and gives nothing for what is none or would take too much memory.
func Parse(b []byte) map[string]any { return parse(b) }

// Asked is the record of something asked of an account of ours, or of one that is none.
func (v *Visitor) Asked(cloud, action, key string, whose Whose, outcome string, more ...any) {
	if whose == Theirs {
		key = hint(key)
	}
	v.call(cloud, action, key, whose, outcome, more...)
}
