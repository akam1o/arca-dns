package main

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRouteGuardUsesSharedLockBeforeConnecting(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir) // Keep the Unix socket path below the platform length limit.
	path := filepath.Join(dir, "lock")
	if _, err := acquireRouteLock(path, 0); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing lock must not be created: %v", err)
	}
	if err := os.WriteFile(path, nil, 0440); err != nil {
		t.Fatal(err)
	}
	agent, err := acquireRouteLock(path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer agent.Close()
	guard := func() error {
		cmd := newRouteGuardCommand()
		cmd.SilenceErrors, cmd.SilenceUsage = true, true
		cmd.SetArgs([]string{"--route-lock", path, "--local-as", "65001", "--socket", "absent", "192.0.2.53/32"})
		return cmd.Execute()
	}
	if err := guard(); err != nil {
		t.Fatalf("guard contacted FRR while agent held lock: %v", err)
	}
	if _, err := acquireRouteLock(path, 0); !errors.Is(err, errRouteLockBusy) {
		t.Fatalf("expected exclusive ownership: %v", err)
	}
	if err := agent.Close(); err != nil {
		t.Fatal(err)
	}
	if err := guard(); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("idle guard should report missing socket: %v", err)
	}
}
