package maintenance

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestStore(t *testing.T) {
	dir := t.TempDir()
	value, err := Read(dir, "a")
	require.NoError(t, err)
	require.Empty(t, value)
	for _, hold := range []bool{true, false} {
		policy := New("a", hold)
		require.Error(t, Write(dir, "b", policy))
		require.NoError(t, Write(dir, "a", policy))
		got, err := Read(dir, "a")
		require.NoError(t, err)
		require.Equal(t, policy, got)
		require.Equal(t, hold, Held(got))
	}
	require.Error(t, Write(dir, "../b", New("../b", false)))
	path := filepath.Join(dir, "a.policy")
	require.NoError(t, os.WriteFile(path, []byte("serve"), 0600))
	_, err = Read(dir, "a")
	require.Error(t, err)
	require.NoError(t, os.Symlink(path, filepath.Join(dir, "b.policy")))
	_, err = Read(dir, "b")
	require.Error(t, err)
	require.NoError(t, os.Chmod(dir, 0777))
	require.Error(t, Write(dir, "a", New("a", false)))
}
