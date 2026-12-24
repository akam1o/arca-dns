package filelock

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestLockContentionAndRelease(t *testing.T) {
	path := filepath.Join(t.TempDir(), "test.lock")
	first, ok, err := TryLock(path)
	require.NoError(t, err)
	require.True(t, ok)

	second, ok, err := TryLock(path)
	require.NoError(t, err)
	require.False(t, ok)
	require.Nil(t, second)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = Acquire(ctx, path)
	require.ErrorIs(t, err, context.DeadlineExceeded)

	require.NoError(t, first.Unlock())
	third, ok, err := TryLock(path)
	require.NoError(t, err)
	require.True(t, ok)
	require.NoError(t, third.Unlock())
}
