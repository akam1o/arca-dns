package service

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/akam1o/arca-dns/internal/filelock"
	"go.uber.org/zap"
)

// RunLeaderElected runs fn only while this process holds the exclusive file
// lock at lockPath. Standby processes poll until the leader exits or crashes
// (the OS releases the lock when its process terminates).
func RunLeaderElected(ctx context.Context, lockPath string, retry time.Duration, logger *zap.Logger, fn func(context.Context) error) error {
	if logger == nil {
		logger = zap.NewNop()
	}
	if retry <= 0 {
		retry = time.Second
	}
	if err := os.MkdirAll(filepath.Dir(lockPath), 0700); err != nil {
		return fmt.Errorf("create leader lock directory: %w", err)
	}
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		lock, locked, err := filelock.TryLock(lockPath)
		if err != nil {
			logger.Warn("Failed to check scheduler leadership", zap.String("lock", lockPath), zap.Error(err))
		} else if locked {
			logger.Info("Acquired scheduler leadership", zap.String("lock", lockPath))
			done := make(chan error, 1)
			go func() { done <- fn(ctx) }()
			select {
			case <-ctx.Done():
				_ = lock.Unlock()
				<-done
				return ctx.Err()
			case err := <-done:
				_ = lock.Unlock()
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(retry):
		}
	}
}
