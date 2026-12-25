package svc

import (
	"context"
	"time"
)

// A connection has a longest time, which no real server knows. Somebody who carries off a file of many gigabytes would
// find it, so it does not hold while that goes on: file bytes are on their way, which the pace makes cheap.

const (
	stillMoving = 2 * time.Minute // since the last piece of a file
	longestMove = 96 * time.Hour  // that such a connection lasts all the same
)

// Moving notes that part of a file is on its way to the visitor.
func (s *Session) Moving() { s.moved.Store(time.Now().UnixNano()) }

func (s *Session) moving() bool {
	return time.Since(time.Unix(0, s.moved.Load())) < stillMoving
}

// lifetime ends the context it returns at the end of c, or once nothing of a file has moved for a while after that.
func (c *Conn) lifetime(ctx context.Context) (context.Context, context.CancelFunc) {
	c.timed = true
	ctx, end := context.WithCancelCause(ctx)
	last := time.Now().Add(longestMove)
	var t *time.Timer
	made := make(chan struct{})
	t = time.AfterFunc(time.Until(c.end), func() {
		<-made
		if ctx.Err() == nil && c.Sess.moving() && time.Now().Before(last) {
			t.Reset(stillMoving / 2)
			return
		}
		end(context.DeadlineExceeded)
	})
	close(made)
	return ctx, func() { t.Stop(); end(context.Canceled) }
}
