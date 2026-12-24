// Copyright 2012 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"io"
	"sync"
)

// buffer provides a linked list buffer for data exchange
// between producer and consumer. Theoretically the buffer is
// of unlimited capacity as it does no allocation of its own.
type buffer struct {
	// protects concurrent access to head, tail and closed
	*sync.Cond

	head *element // the buffer that will be read first
	tail *element // the buffer that will be read last

	closed  bool
	dropped bool // nobody will read any more
	held    int
}

// An element represents a single link in a linked list.
type element struct {
	buf  []byte
	next *element
}

// newBuffer returns an empty buffer that is not closed.
func newBuffer() *buffer {
	e := new(element)
	b := &buffer{
		Cond: sync.NewCond(new(sync.Mutex)),
		head: e,
		tail: e,
	}
	return b
}

// write makes buf available for Read to receive.
// buf must not be modified after the call to write.
//
// A small buf is copied to the end of the last element: a window filled one byte at a time would otherwise cost far
// more memory than it holds.
//
// It returns false, and keeps nothing, after drop.
func (b *buffer) write(buf []byte) bool {
	const small = 1024
	b.L.Lock()
	defer b.L.Unlock()
	if b.dropped {
		return false
	}
	b.held += len(buf)
	if len(buf) >= small {
		b.push(buf[:len(buf):len(buf)]) // the packet's memory is not for appending to
	} else {
		if cap(b.tail.buf)-len(b.tail.buf) < len(buf) {
			b.push(make([]byte, 0, 4*small))
		}
		b.tail.buf = append(b.tail.buf, buf...)
	}
	b.Signal()
	return true
}

// drop forgets what is unread, and says how much that was.
func (b *buffer) drop() int {
	b.L.Lock()
	defer b.L.Unlock()
	n := b.held
	b.head = new(element)
	b.tail, b.held, b.dropped, b.closed = b.head, 0, true, true
	b.Broadcast()
	return n
}

func (b *buffer) push(buf []byte) {
	e := &element{buf: buf}
	b.tail.next = e
	b.tail = e
}

// eof closes the buffer. Reads from the buffer once all
// the data has been consumed will receive io.EOF.
func (b *buffer) eof() {
	b.L.Lock()
	b.closed = true
	b.Signal()
	b.L.Unlock()
}

// Read reads data from the internal buffer in buf.  Reads will block
// if no data is available, or until the buffer is closed.
func (b *buffer) Read(buf []byte) (n int, err error) {
	b.L.Lock()
	defer b.L.Unlock()

	for len(buf) > 0 {
		// if there is data in b.head, copy it
		if len(b.head.buf) > 0 {
			r := copy(buf, b.head.buf)
			buf, b.head.buf = buf[r:], b.head.buf[r:]
			n += r
			b.held -= r
			continue
		}
		// if there is a next buffer, make it the head
		if len(b.head.buf) == 0 && b.head != b.tail {
			b.head = b.head.next
			continue
		}

		// if at least one byte has been copied, return
		if n > 0 {
			break
		}

		// if nothing was read, and there is nothing outstanding
		// check to see if the buffer is closed.
		if b.closed {
			err = io.EOF
			break
		}
		// out of buffers, wait for producer
		b.Wait()
	}
	return
}
