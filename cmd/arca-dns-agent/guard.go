package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/akam1o/arca-dns/internal/agent/bird"
	"github.com/akam1o/arca-dns/internal/agent/frr"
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
	var path, socket, backend string
	var asn uint32
	cmd := &cobra.Command{
		Use:   "guard-routes --route-lock FILE PREFIX [PREFIX...]",
		Short: "Withdraw dedicated FRR networks or BIRD protocols when the agent lock is free",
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
			// Preserve existing invocations with only BIRD protocol names.
			if !cmd.Flags().Changed("backend") && asn == 0 && !strings.Contains(args[0], "/") {
				backend = "bird"
			}
			if backend == "frr" {
				if socket == "" {
					socket = "/run/frr/bgpd.vty"
				}
				var errs []error
				for _, prefix := range args {
					route, err := frr.NewRoute(socket, asn, prefix, 2*time.Second)
					if err == nil {
						err = route.ForceWithdrawRoutes(cmd.Context())
					}
					if err != nil {
						errs = append(errs, err)
					}
				}
				return errors.Join(errs...)
			}
			if backend != "bird" || asn != 0 {
				return errors.New("expected FRR with --local-as or BIRD without it")
			}
			if socket == "" {
				socket = "/run/bird/bird.ctl"
			}
			client, err := bird.NewClient(bird.ClientConfig{SocketPath: socket, Timeout: 2 * time.Second})
			if err != nil {
				return err
			}
			defer client.Close()
			return bird.WithdrawStatic(cmd.Context(), client, args)
		},
	}
	cmd.Flags().StringVar(&path, "route-lock", "", "Existing host lock file shared with the agent")
	cmd.Flags().StringVar(&backend, "backend", "frr", "Routing backend (frr or bird)")
	cmd.Flags().Uint32Var(&asn, "local-as", 0, "FRR local AS")
	cmd.Flags().StringVar(&socket, "socket", "", "Override host routing socket")
	return cmd
}
