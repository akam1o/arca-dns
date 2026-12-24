package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/akam1o/arca-dns/internal/agent/bird"
	"github.com/gofrs/flock"
	"github.com/spf13/cobra"
)

var errRouteLockBusy = errors.New("another process owns the route lock")

// Both processes must open the same, pre-provisioned inode. Never create a
// replacement if the host mount is missing.
func acquireRouteLock(path string, wait time.Duration) (*flock.Flock, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("--route-lock requires an absolute path")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("route lock must be a regular file: %s", path)
	}
	lock := flock.New(path, flock.SetFlag(os.O_RDONLY))
	var ok bool
	if wait > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), wait)
		defer cancel()
		ok, err = lock.TryLockContext(ctx, 50*time.Millisecond)
	} else {
		ok, err = lock.TryLock()
	}
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errRouteLockBusy
	}
	return lock, nil
}

func newRouteGuardCommand() *cobra.Command {
	var path, socket string
	cmd := &cobra.Command{
		Use:   "guard-routes --route-lock FILE PROTOCOL [PROTOCOL...]",
		Short: "Withdraw dedicated Static protocols when no agent holds the host lock",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			lock, err := acquireRouteLock(path, 0)
			if errors.Is(err, errRouteLockBusy) {
				return nil
			}
			if err != nil {
				return err
			}
			defer lock.Close()
			client, err := bird.NewClient(bird.ClientConfig{SocketPath: socket, Timeout: 2 * time.Second})
			if err != nil {
				return err
			}
			defer client.Close()
			return bird.WithdrawStatic(cmd.Context(), client, args)
		},
	}
	cmd.Flags().StringVar(&path, "route-lock", "", "Existing host lock file shared with the agent")
	cmd.Flags().StringVar(&socket, "socket", "/run/bird/bird.ctl", "Host BIRD socket")
	return cmd
}
