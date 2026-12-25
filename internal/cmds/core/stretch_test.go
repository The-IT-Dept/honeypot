package core

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/sha256"
	"testing"
	"time"
)

func TestStretched(t *testing.T) {
	for _, n := range []int{1, 32, 33, 80} {
		for _, iter := range []int{1, 2, 3000} {
			want, err := pbkdf2.Key(sha256.New, "pässword", []byte("salt"), iter, n)
			if got := stretched(t.Context(), sha256.New, []byte("pässword"), []byte("salt"), iter, n); err != nil || !bytes.Equal(got, want) {
				t.Errorf("%d bytes after %d: %x, want %x %v", n, iter, got, want, err)
			}
		}
	}
	ctx, stop := context.WithCancel(t.Context())
	stop()
	at := time.Now()
	if stretched(ctx, sha256.New, nil, nil, 1<<30, 32) != nil || time.Since(at) > time.Second {
		t.Error("it went on after its visitor had left")
	}
}
