package ai

import (
	"slices"

	"github.com/the-it-dept/honeypot/internal/bait"
	"github.com/the-it-dept/honeypot/internal/identity"
	"github.com/the-it-dept/honeypot/internal/world"
)

// The keys that these products hand out themselves. Those of model providers are in internal/world, with the files that hold them.
func init() {
	bait.Register(func(m *identity.Machine) []bait.Item {
		return slices.Concat(n8nBait(m), flowiseBait(m), []bait.Item{{Name: "Flowise API key", Value: flowiseKey(m)}, {Name: "Kestra password", Value: world.KestraPassword(m)}, {Name: "Qdrant key", Value: world.QdrantKey(m)}, {Name: "AnythingLLM API key", Value: anythingKey(m)}, {Name: "OpenClaw gateway token", Value: world.ClawToken(m)}})
	})
}
