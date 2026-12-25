package world

// EveryDaemon names all services that have a program of their own.
func EveryDaemon() (l []string) {
	for _, d := range daemons {
		l = append(l, d.services)
	}
	return l
}

// Files are the paths of the owner's wallets, from his home.
func (w *Wallets) Files() (l []string) {
	for _, f := range w.files {
		l = append(l, f.path)
	}
	return l
}
