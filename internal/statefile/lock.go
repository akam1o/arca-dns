package statefile

import (
	"context"
	"path/filepath"

	"github.com/akam1o/arca-dns/internal/filelock"
)

// Lock is an exclusive advisory lock on a file in a state directory. It is
// used to serialize read-modify-write operations across controller processes
// that share the directory.
type Lock struct {
	inner *filelock.Lock
}

// AcquireLock takes an exclusive lock, waiting until ctx is done. The
// directory must already exist with safe permissions.
func AcquireLock(ctx context.Context, dir, name string) (*Lock, error) {
	if err := check(dir, name); err != nil {
		return nil, err
	}
	lock, err := filelock.Acquire(ctx, filepath.Join(dir, name))
	if err != nil {
		return nil, err
	}
	return &Lock{inner: lock}, nil
}

// TryLock takes an exclusive lock without waiting. It returns nil, false, nil
// when another process holds the lock.
func TryLock(dir, name string) (*Lock, bool, error) {
	if err := check(dir, name); err != nil {
		return nil, false, err
	}
	lock, locked, err := filelock.TryLock(filepath.Join(dir, name))
	if err != nil || !locked {
		return nil, locked, err
	}
	return &Lock{inner: lock}, true, nil
}

// Unlock releases the lock and closes its file descriptor.
func (l *Lock) Unlock() error {
	if l == nil || l.inner == nil {
		return nil
	}
	err := l.inner.Unlock()
	l.inner = nil
	return err
}
