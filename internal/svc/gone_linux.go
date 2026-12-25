package svc

import (
	"encoding/binary"
	"syscall"
)

// hungUp reports whether the other end has closed the connection, whatever it sent before that is still unread.
func hungUp(c syscall.RawConn) (gone bool) {
	err := c.Control(func(fd uintptr) {
		n, err := syscall.GetsockoptInt(int(fd), syscall.IPPROTO_TCP, syscall.TCP_INFO) // of which this is the first word
		var b [4]byte
		binary.NativeEndian.PutUint32(b[:], uint32(n))
		switch b[0] { // tcpi_state
		case 7, 8, 9, 11: // CLOSE, CLOSE_WAIT, LAST_ACK, CLOSING
			gone = err == nil
		}
	})
	return gone || err != nil
}
