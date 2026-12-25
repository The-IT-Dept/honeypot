package world

import "github.com/the-it-dept/honeypot/internal/identity"

// EveryDaemon names all services that have a program of their own.
func EveryDaemon() (l []string) {
	for _, d := range daemons {
		l = append(l, d.services)
	}
	return l
}

// Assistants are the homes and what is used in each.
func Assistants(m *identity.Machine) map[string][]string {
	l := map[string][]string{}
	for who, names := range assistants(m) {
		l[pick(who == 0, "/root", "/home/"+userOf(m, who))] = names
	}
	return l
}
