package world

// EveryDaemon names all services that have a program of their own.
func EveryDaemon() (l []string) {
	for _, d := range daemons {
		l = append(l, d.services)
	}
	return l
}
