package service

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestRunLeaderElectedFailsOver(t *testing.T) {
	lockPath := filepath.Join(t.TempDir(), "scheduler.lock")
	firstCtx, cancelFirst := context.WithCancel(context.Background())
	defer cancelFirst()
	firstStarted := make(chan struct{})
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- RunLeaderElected(firstCtx, lockPath, 20*time.Millisecond, zap.NewNop(), func(ctx context.Context) error {
			close(firstStarted)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	select {
	case <-firstStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("first leader did not start")
	}

	secondCtx, cancelSecond := context.WithCancel(context.Background())
	defer cancelSecond()
	secondStarted := make(chan struct{})
	secondDone := make(chan error, 1)
	go func() {
		secondDone <- RunLeaderElected(secondCtx, lockPath, 20*time.Millisecond, zap.NewNop(), func(ctx context.Context) error {
			close(secondStarted)
			<-ctx.Done()
			return ctx.Err()
		})
	}()
	select {
	case <-secondStarted:
		t.Fatal("second leader started while first held the lock")
	case <-time.After(100 * time.Millisecond):
	}

	cancelFirst()
	require.ErrorIs(t, <-firstDone, context.Canceled)
	select {
	case <-secondStarted:
	case <-time.After(2 * time.Second):
		t.Fatal("standby did not acquire leadership after leader exit")
	}
	cancelSecond()
	require.ErrorIs(t, <-secondDone, context.Canceled)
}
