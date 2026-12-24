// Package deploy holds the example configuration, which "honeypot init" starts from.
package deploy

import _ "embed"

// Example is honeypot.example.yaml.
//
//go:embed honeypot.example.yaml
var Example string
