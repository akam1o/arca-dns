package sync

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestOfflineCheckpointLifecycle(t *testing.T) {
	requireTCPListener(t)
	const key = "controller-test-key-for-offline-checkpoints"
	const zone = "example.com"
	const body = "$ORIGIN example.com.\n$TTL 300\n@ SOA ns1 admin 42 3600 1800 604800 300\n"
	hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
	var outage atomic.Int32
	var deleted atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status := outage.Load(); status != 0 {
			w.WriteHeader(int(status))
			return
		}
		if r.URL.Path == "/api/v1/zones" {
			if deleted.Load() {
				_, _ = w.Write([]byte(`{"zones":[]}`))
			} else {
				_, _ = w.Write([]byte(`{"zones":[{"name":"example.com"}]}`))
			}
			return
		}
		w.Header().Set("ETag", `"`+hash+`"`)
		w.Header().Set("X-Zone-Serial", "42")
		w.Header().Set("X-Zone-Hash", hash)
		w.Header().Set("X-Zone-Hash8", hash[:8])
		w.Header().Set(zoneSignatureHeader, artifactSignature([]byte(body), key))
		w.Header().Set(zoneSignatureKeyIDHeader, "primary")
		if r.Header.Get("If-None-Match") != "" {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer server.Close()
	ctx := t.Context()
	dir := t.TempDir()
	path := filepath.Join(dir, checkpointFile)
	cfg := config.SyncConfig{
		RestoreOnStart: true, MaxOfflineDuration: time.Hour, MaxStaleness: time.Minute,
		VerifyChecksums: true, VerifySignatures: true, ControllerSignatureKeys: map[string]string{"primary": key},
	}
	var reloads int
	newAgent := func() *Syncer {
		client, err := NewClient(config.ControllerClientConfig{URL: server.URL, Timeout: time.Second})
		require.NoError(t, err)
		t.Cleanup(client.Close)
		logger := zap.NewNop()
		s := NewSyncer(client, NewFileManager(dir, 1, logger), cfg, logger)
		s.SetValidateZoneFile(func(context.Context, string, string) error { return nil })
		s.SetOnZoneApplied(func(context.Context, string) error { reloads++; return nil })
		s.SetVerifyRestoredSOA(func(_ context.Context, name string, serial uint32) error {
			require.Equal(t, zone, name)
			require.Equal(t, uint32(42), serial)
			return nil
		})
		return s
	}
	first := newAgent()
	require.NoError(t, first.SyncAll(ctx))
	require.NoError(t, first.SyncAll(ctx)) // Signed 304 must preserve recoverability.
	original, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotContains(t, string(original), key)
	require.Equal(t, 1, reloads)
	last := first.GetLastSuccessTime()
	scoped := newAgent()
	scoped.client.config.Site, scoped.client.config.NodeID = "east", "one"
	_, err = scoped.loadCheckpoint(last)
	require.ErrorContains(t, err, "assignment identity mismatch")
	first.client.config.Site, first.client.config.NodeID = "east", "one"
	first.assignmentRevision = "r1"
	require.NoError(t, first.saveCheckpoint())
	cp, err := scoped.loadCheckpoint(last)
	require.NoError(t, err)
	require.Equal(t, "r1", cp.AssignmentRevision)
	scoped.client.config.NodeID = "two"
	_, err = scoped.loadCheckpoint(last)
	require.ErrorContains(t, err, "assignment identity mismatch")
	first.client.config.Site, first.client.config.NodeID, first.assignmentRevision = "", "", ""
	require.NoError(t, os.WriteFile(path, original, 0600))
	_, err = first.loadCheckpoint(last.Add(time.Hour))
	require.Error(t, err)
	_, err = first.loadCheckpoint(last.Add(-time.Second))
	require.Error(t, err)

	outage.Store(http.StatusForbidden)
	rejected := newAgent()
	require.Error(t, rejected.SyncAll(ctx))
	require.False(t, rejected.Restored())
	outage.Store(http.StatusServiceUnavailable)
	retired := newAgent()
	retired.client.SetSignatureVerificationKeys(true, "", map[string]string{"new": "replacement-signature-key-for-rotation"})
	require.Error(t, retired.SyncAll(ctx))
	require.False(t, retired.Restored())
	require.Zero(t, retired.GetLastSuccessTime())
	second := newAgent()
	require.ErrorIs(t, second.SyncAll(ctx), errControllerUnavailable)
	require.True(t, second.Restored())
	require.True(t, second.GetLastSuccessTime().Equal(last))
	require.True(t, second.DataDeadline().Equal(first.DataDeadline()))
	require.True(t, second.EligibleZones(last)["example.com."])
	require.Error(t, second.SyncAll(ctx))
	require.Equal(t, 2, reloads)

	for _, tc := range []struct {
		name        string
		path        string
		replacement []byte
	}{
		{"tampered timestamp", path, bytes.Replace(original, []byte(`"Synced":"`), []byte(`"Synced":"9`), 1)},
		{"truncated", path, []byte("{")},
		{"missing", path, nil},
		{"corrupt zone", first.fileMgr.GetZonePath(zone), []byte(body + "@ A 192.0.2.1\n")},
		{"missing zone", first.fileMgr.GetZonePath(zone), nil},
		{"removed from index", first.fileMgr.managedZonesIndexPath(), []byte(`{"entries":[]}`)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			before, err := os.ReadFile(tc.path)
			require.NoError(t, err)
			t.Cleanup(func() { require.NoError(t, os.WriteFile(tc.path, before, 0600)) })
			if tc.replacement == nil {
				require.NoError(t, os.Remove(tc.path))
			} else {
				require.NoError(t, os.WriteFile(tc.path, tc.replacement, 0600))
			}
			s := newAgent()
			require.Error(t, s.SyncAll(ctx))
			require.Zero(t, s.GetLastSuccessTime())
			require.Empty(t, s.GetAllZoneStates())
			require.Equal(t, 2, reloads)
		})
	}
	wrongSerial := newAgent()
	wrongSerial.SetVerifyRestoredSOA(func(context.Context, string, uint32) error { return errors.New("wrong SOA") })
	require.Error(t, wrongSerial.SyncAll(ctx))
	require.False(t, wrongSerial.Restored())
	require.Zero(t, wrongSerial.DataDeadline())

	outage.Store(0)
	require.NoError(t, second.SyncAll(ctx))
	require.False(t, second.Restored())
	deleted.Store(true)
	second.SetOnZoneDeleted(func(context.Context, string) error {
		require.NoFileExists(t, path, "invalidate checkpoint before touching live services")
		return nil
	})
	require.NoError(t, second.SyncAll(ctx))
	require.NoFileExists(t, path)
	outage.Store(http.StatusServiceUnavailable)
	third := newAgent()
	require.Error(t, third.SyncAll(ctx))
	require.False(t, third.Restored())
	require.Empty(t, third.GetAllZoneStates())
}
