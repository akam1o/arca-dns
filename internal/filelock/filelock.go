// Package filelock provides advisory process and host locks that work on
// shared filesystems such as NFS, where BSD flock may be client-local.
package filelock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

type processLock struct {
	token chan struct{}
}

var processLocks sync.Map // absolute path -> *processLock

func processLockFor(path string) *processLock {
	abs, err := filepath.Abs(path)
	if err == nil {
		path = abs
	}
	actual, _ := processLocks.LoadOrStore(path, &processLock{token: make(chan struct{}, 1)})
	return actual.(*processLock)
}

// Lock is an exclusive advisory lock held on a file descriptor.
type Lock struct {
	proc *processLock
	file *os.File
}

func tryFcntlLock(file *os.File) error {
	return unix.FcntlFlock(file.Fd(), unix.F_SETLK, &unix.Flock_t{
		Type:   unix.F_WRLCK,
		Whence: io.SeekStart,
		Start:  0,
		Len:    0,
	})
}

func lockContended(err error) bool {
	return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EACCES)
}

// Acquire takes an exclusive lock, waiting until ctx is done.
func Acquire(ctx context.Context, path string) (*Lock, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	proc := processLockFor(path)
	select {
	case proc.token <- struct{}{}:
	case <-ctx.Done():
		return nil, fmt.Errorf("lock %s: %w", path, ctx.Err())
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		<-proc.token
		return nil, fmt.Errorf("open lock file %s: %w", path, err)
	}
	for {
		err := tryFcntlLock(file)
		if err == nil {
			return &Lock{proc: proc, file: file}, nil
		}
		if !lockContended(err) {
			_ = file.Close()
			<-proc.token
			return nil, fmt.Errorf("lock %s: %w", path, err)
		}
		select {
		case <-ctx.Done():
			_ = file.Close()
			<-proc.token
			return nil, fmt.Errorf("lock %s: %w", path, ctx.Err())
		case <-time.After(25 * time.Millisecond):
		}
	}
}

// TryLock takes an exclusive lock without waiting.
func TryLock(path string) (*Lock, bool, error) {
	proc := processLockFor(path)
	select {
	case proc.token <- struct{}{}:
	default:
		return nil, false, nil
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		<-proc.token
		return nil, false, fmt.Errorf("open lock file %s: %w", path, err)
	}
	err = tryFcntlLock(file)
	if err != nil {
		_ = file.Close()
		<-proc.token
		if lockContended(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("lock %s: %w", path, err)
	}
	return &Lock{proc: proc, file: file}, true, nil
}

// Unlock releases the lock and closes its file descriptor.
func (l *Lock) Unlock() error {
	if l == nil {
		return nil
	}
	var err error
	if l.file != nil {
		unlockErr := unix.FcntlFlock(l.file.Fd(), unix.F_SETLK, &unix.Flock_t{
			Type:   unix.F_UNLCK,
			Whence: io.SeekStart,
			Start:  0,
			Len:    0,
		})
		closeErr := l.file.Close()
		l.file = nil
		err = errors.Join(unlockErr, closeErr)
	}
	if l.proc != nil {
		<-l.proc.token
		l.proc = nil
	}
	return err
}
