package api

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/internal/controller/service"
	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/dnssec"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestSignedCanary(t *testing.T) {
	store := backend.NewMemoryBackend()
	logger := zap.NewNop()
	master, err := dnssec.GenerateMasterKey()
	require.NoError(t, err)
	keys, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{KeyDirectory: t.TempDir(), MasterKey: master, Algorithm: 13})
	require.NoError(t, err)
	h := NewHandler(store, service.NewSigningService(store, keys, t.TempDir(), nil, logger), nil, BuildInfo{}, logger)
	h.SetArtifactSignatureKey("test-signature-key")
	cfg := siteConfig(t)
	call := siteRequest(t, SetupRouter(h, &cfg, logger))
	const zone = "zones/lab.test."
	const path = zone + "/rollout"
	const initZone = `{"name":"lab.test.","soa":{"mname":"ns.lab.test.","rname":"admin.lab.test.","refresh":3600,"retry":600,"expire":604800,"minimum":300},"records":[{"name":"@","type":"NS","ttl":300,"value":"ns.lab.test."},{"name":"ns","type":"A","ttl":300,"value":"192.0.2.1"}]}`
	const selection = `{"zones":["lab.test."],"remove":[]}`
	const change = `{"site":"east","changes":{"create":[{"name":"stage","type":"A","ttl":60,"value":"192.0.2.82"}]}}`
	base := call("POST", "zones", "ops", "", initZone, 201).Header().Get("ETag")
	var assignment model.SiteAssignment
	require.NoError(t, json.Unmarshal(call("PUT", "sites/east/assignment", "ops", "*", selection, 200).Body.Bytes(), &assignment))
	call("PUT", "sites/west/assignment", "ops", "*", selection, 200)
	call("POST", path, "one", base, change, 403)
	call("POST", path, "ops", `"old"`, change, 409)
	call("POST", path, "ops", base, `{"site":"east","changes":{}}`, 400)
	for _, action := range []string{"rollback", "promote"} {
		w := call("POST", path, "ops", base, change, 200)
		tag := w.Header().Get("ETag")
		var r rollout
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), &r))
		require.NotEmpty(t, tag)
		call("POST", path, "ops", base, change, 409)
		call("DELETE", zone, "ops", base, "", 409)
		call("PUT", "sites/east/assignment", "ops", formatETag(assignment.Revision), selection, 409)
		call("POST", path+"/promote", "ops", base, "", 412)
		call = siteRequest(t, SetupRouter(h, &cfg, logger))
		require.Equal(t, tag, call("GET", path, "ops", "", "", 200).Header().Get("ETag"))
		east := call("GET", zone+"/signed", "one", "", "", 200)
		require.Contains(t, east.Body.String(), "192.0.2.82")
		require.Contains(t, east.Body.String(), "RRSIG")
		require.Equal(t, signArtifact(east.Body.String(), "test-signature-key"), east.Header().Get("X-Zone-Signature"))
		require.Equal(t, east.Header().Get("ETag"), call("HEAD", zone+"/signed", "one", "", "", 200).Header().Get("ETag"))
		require.Contains(t, call("GET", zone+"/signed/metadata", "one", "", "", 200).Body.String(), r.Version)
		require.NotContains(t, call("GET", zone+"/signed", "two", "", "", 200).Body.String(), "192.0.2.82")
		require.Equal(t, base, call("GET", zone, "ops", "", "", 200).Header().Get("ETag"))
		valid := true
		p := model.NodeReport{Version: "test", BGPControl: "active", AssignmentRevision: assignment.Revision, DataValid: &valid, Serials: map[string]uint32{"lab.test.": r.Serial}}
		report := func() {
			p.LastSync = time.Now()
			p.LastCheck = time.Now()
			p.DataDeadline = p.LastSync.Add(time.Hour)
			data, err := json.Marshal(p)
			require.NoError(t, err)
			call("PUT", "nodes/first/status", "one", "", string(data), 204)
		}
		report()
		report()
		call("POST", path+"/promote", "ops", tag, "", 409)
		if action == "promote" {
			p.DNSHealthy = true
			report()
			call("POST", path+"/promote", "ops", tag, "", 409)
			report()
			require.Contains(t, call("GET", path, "ops", "", "", 200).Body.String(), `"ready":true`)
		}
		done := call("POST", path+"/"+action, "ops", tag, "", 200)
		base = done.Header().Get("ETag")
		var published model.Zone
		require.NoError(t, json.Unmarshal(done.Body.Bytes(), &published))
		require.Greater(t, published.SOA.Serial, r.Serial)
		call = siteRequest(t, SetupRouter(h, &cfg, logger))
		call("GET", path, "ops", "", "", 404)
		for _, key := range []string{"one", "two"} {
			body := call("GET", zone+"/signed", key, "", "", 200).Body.String()
			if action == "promote" {
				require.Contains(t, body, "192.0.2.82")
			} else {
				require.NotContains(t, body, "192.0.2.82")
			}
		}
	}
	require.NoError(t, os.WriteFile(filepath.Join(cfg.AssignmentDir, rolloutFile), []byte("corrupt"), 0600))
	call = siteRequest(t, SetupRouter(h, &cfg, logger))
	call("GET", zone+"/signed", "two", "", "", 503)
	call("DELETE", zone, "ops", base, "", 503)
}

func TestRolloutRequiresEveryCanaryNode(t *testing.T) {
	now := time.Now()
	prev := now.Add(-10 * time.Second)
	valid := true
	r := &rollout{Name: "example.org.", Site: "east", Serial: 55, Started: now.Add(-time.Minute), Expires: now.Add(time.Hour)}
	p := model.NodeReport{AssignmentRevision: "v", Serials: map[string]uint32{r.Name: r.Serial}, DataValid: &valid,
		DNSHealthy: true, DataDeadline: now.Add(time.Hour), LastCheck: now, LastSync: prev}
	first := p
	first.LastCheck = prev
	node := nodeView{Report: &p, Received: &now, previous: &first, previousAt: &prev}
	node.Site = r.Site
	inv := &inventory{now: func() time.Time { return now }, nodes: []nodeView{node, node}}
	a := &assignments{current: map[string]*snapshot{r.Site: {SiteAssignment: model.SiteAssignment{Revision: "v"}, allowed: map[string]bool{r.Name: true}}}}
	a.rollout.inv = inv
	require.True(t, a.canPromote(r))
	other := &inv.nodes[1]
	other.Report = nil
	require.False(t, a.canPromote(r))
	for _, mutate := range []func(*model.NodeReport){
		func(q *model.NodeReport) { q.Serials = nil },
		func(q *model.NodeReport) { q.AssignmentRevision = "old" },
		func(q *model.NodeReport) { q.SyncStale = true },
		func(q *model.NodeReport) { q.OfflineRestored = true },
		func(q *model.NodeReport) { q.LastCheck = prev },
		func(q *model.NodeReport) { q.DataDeadline = now },
		func(q *model.NodeReport) { q.DataValid = nil },
		func(q *model.NodeReport) { q.FailedZones = 1 },
	} {
		q := p
		mutate(&q)
		other.Report = &q
		require.False(t, a.canPromote(r))
	}
	other.Report = &p
	stale := now.Add(-30 * time.Second)
	other.previousAt = &stale
	require.False(t, a.canPromote(r))
	other.Site = "west"
	require.True(t, a.canPromote(r))
	r.Expires = now
	require.False(t, a.canPromote(r))
}
