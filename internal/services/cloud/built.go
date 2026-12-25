package cloud

import (
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/story"
)

// built is the story's table: the shell says the same of these programs.
var built = story.Builds

func promVersion(m *identity.Machine) string { return m.Story.Release("prometheus").Version }
