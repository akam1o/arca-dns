package sync

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestSitePlanRejectsIncompleteOrMisdirectedRemoval(t *testing.T) {
	requireTCPListener(t)
	const key = "test-site-plan-key-with-at-least-32-bytes"
	const zone = "keep.test."
	var mode atomic.Value
	var reads atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/nodes/n/assignment" {
			http.NotFound(w, r)
			return
		}
		a := model.NodeAssignment{NodeID: "n", Nonce: r.URL.Query().Get("nonce")}
		a.Site, a.Revision = "east", "next"
		a.Zones, a.Remove = []string{}, []string{zone}
		switch mode.Load() {
		case "reassigned":
			if reads.Add(1) > 1 {
				a.Revision = "newer"
				a.Zones, a.Remove = []string{zone}, []string{}
			}
		case "omitted":
			a.Remove = []string{}
		case "null":
			a.Zones = nil
		case "wrong site":
			a.Site = "west"
		case "wrong node":
			a.NodeID = "x"
		case "replay":
			a.Nonce = "previous"
		case "conflict":
			a.Zones = []string{zone}
		case "failed addition":
			a.Zones = []string{"missing.test."}
		}
		data, err := json.Marshal(a)
		if err != nil {
			t.Error(err)
			return
		}
		if mode.Load() != "unsigned" {
			w.Header().Set(zoneSignatureKeyIDHeader, "primary")
			w.Header().Set(zoneSignatureHeader, artifactSignature(append([]byte(model.AssignmentDomain), data...), key))
		}
		_, _ = w.Write(data)
	}))
	defer server.Close()
	c, err := NewClient(config.ControllerClientConfig{URL: server.URL, NodeID: "n", Site: "east", APIKey: "test", Timeout: time.Second})
	require.NoError(t, err)
	defer c.Close()
	dir := t.TempDir()
	fm := NewFileManager(dir, 1, zap.NewNop())
	require.NoError(t, fm.recordManagedZone(zone))
	path := ZoneFilePath(dir, zone)
	require.NoError(t, os.WriteFile(path, []byte("unchanged"), 0600))
	checkpointPath := filepath.Join(dir, checkpointFile)
	require.NoError(t, os.WriteFile(checkpointPath, []byte("previous"), 0600))
	s := NewSyncer(c, fm, config.SyncConfig{RestoreOnStart: true, VerifyChecksums: true, VerifySignatures: true, ControllerSignatureKeys: map[string]string{"primary": key}}, zap.NewNop())
	for _, v := range []string{"omitted", "null", "wrong site", "wrong node", "replay", "conflict", "unsigned", "reassigned", "failed addition"} {
		mode.Store(v)
		require.Error(t, s.SyncAll(t.Context()), v)
		require.Empty(t, s.AssignmentRevision())
		require.True(t, s.GetLastSuccessTime().IsZero())
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, "unchanged", string(data))
		if v != "failed addition" && v != "reassigned" {
			require.FileExists(t, checkpointPath)
		}
	}
	// Restart with only the durable file ownership index.
	mode.Store("explicit")
	s = NewSyncer(c, fm, s.config, zap.NewNop())
	require.NoError(t, s.SyncAll(t.Context()))
	require.Equal(t, "next", s.AssignmentRevision())
	require.NoFileExists(t, path)
	require.NoFileExists(t, checkpointPath)
}
