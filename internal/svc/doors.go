package svc

import "net"

// Door is a port that a program of a visitor's listens on, in memory.
type Door struct {
	From *Session // the visitor's
	Port uint16
	// Call connects to the program over the two ends that wire makes. ok is false when it does not answer any more.
	Call func(wire func() (here, there net.Conn)) (c net.Conn, ok bool)
	Over <-chan struct{} // closed when it stops listening
}

// Doors opens such ports to the network for as long as the program listens. Open says whether it did.
type Doors interface{ Open(Door) bool }
