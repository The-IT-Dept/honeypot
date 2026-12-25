package cloud

import (
	"io"
	"sync"
)

// spool is what a task has printed. The first of it is kept for whoever asks later. What comes after that goes to the
// client that is joined to the task, which is waited for, so that a file of any size may be read out of a container and
// costs no more memory than a small one.
type spool struct {
	mu     sync.Mutex
	kept   []byte
	more   []byte        // comes after kept, and has not been taken
	past   bool          // kept is full
	joined bool          // a client is there, or on its way
	news   chan struct{} // closed when any of this changes
}

// change wakes who waits. The caller holds the lock.
func (s *spool) change() {
	if s.news != nil {
		close(s.news)
		s.news = nil
	}
}

// changed is closed at the next change. The caller holds the lock.
func (s *spool) changed() <-chan struct{} {
	if s.news == nil {
		s.news = make(chan struct{})
	}
	return s.news
}

func (s *spool) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.past && len(s.kept)+len(p) <= taskOutput {
		s.kept = append(s.kept, p...)
		s.change()
		return len(p), nil
	}
	s.past = true
	for s.joined && len(s.more) > 0 && len(s.more)+len(p) > taskOutput {
		c := s.changed()
		s.mu.Unlock()
		<-c // the client takes some, or goes: see leave
		s.mu.Lock()
	}
	if !s.joined {
		return 0, io.ErrShortWrite
	}
	s.more = append(s.more, p...)
	s.change()
	return len(p), nil
}

// join says that a client is about to take all there is. Of two, the first gets what is not kept.
func (s *spool) join() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.joined {
		return false
	}
	s.joined = true
	return true
}

func (s *spool) leave() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.joined, s.more = false, nil
	s.change()
}

// next is what there is after the first sent bytes, and a channel that is closed when there may be more.
func (s *spool) next(sent int, first bool) (string, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := s.changed()
	if sent < len(s.kept) {
		return string(s.kept[sent:]), c
	}
	if !first || len(s.more) == 0 {
		return "", c
	}
	out := string(s.more)
	s.more = s.more[:0]
	s.change()
	return out, c
}

func (s *spool) String() string { s.mu.Lock(); defer s.mu.Unlock(); return string(s.kept) }
