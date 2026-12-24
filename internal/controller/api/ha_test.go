package api

import (
	"encoding/json"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/internal/controller/service"
	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/dnssec"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

type haController struct {
	router *gin.Engine
}

func (c *haController) do(method, path, key, etag, body string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "/api/v1/"+path, strings.NewReader(body))
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	if etag == "*" {
		req.Header.Set("If-None-Match", "*")
	} else if etag != "" {
		req.Header.Set("If-Match", etag)
	}
	w := httptest.NewRecorder()
	c.router.ServeHTTP(w, req)
	return w
}

func newHAControllers(t *testing.T) (*haController, *haController, *config.APIConfig, *backend.MemoryBackend, string) {
	t.Helper()
	logger := zap.NewNop()
	store := backend.NewMemoryBackend()
	cfg := siteConfig(t)
	cfg.MaintenanceDir = t.TempDir()
	artifactDir := t.TempDir()
	keyDir := t.TempDir()
	master, err := dnssec.GenerateMasterKey()
	require.NoError(t, err)

	makeController := func() *haController {
		keys, err := dnssec.NewKeyManager(dnssec.KeyManagerOptions{
			KeyDirectory: keyDir,
			MasterKey:    master,
			Algorithm:    13,
		})
		require.NoError(t, err)
		signing := service.NewSigningService(store, keys, artifactDir, nil, logger)
		h := NewHandler(store, signing, nil, BuildInfo{Version: "test"}, logger)
		h.SetArtifactSignatureKey("test-signature-key")
		return &haController{router: SetupRouter(h, &cfg, logger)}
	}
	return makeController(), makeController(), &cfg, store, artifactDir
}

func TestTwoControllersShareControlState(t *testing.T) {
	a, b, _, store, _ := newHAControllers(t)
	const zone = "zones/lab.test."
	const rolloutPath = zone + "/rollout"
	const initZone = `{"name":"lab.test.","soa":{"mname":"ns.lab.test.","rname":"admin.lab.test.","refresh":3600,"retry":600,"expire":604800,"minimum":300},"records":[{"name":"@","type":"NS","ttl":300,"value":"ns.lab.test."},{"name":"ns","type":"A","ttl":300,"value":"192.0.2.1"}]}`
	const selection = `{"zones":["lab.test."],"remove":[]}`
	const change = `{"site":"east","changes":{"create":[{"name":"stage","type":"A","ttl":60,"value":"192.0.2.82"}]}}`

	baseResp := a.do("POST", "zones", "ops", "", initZone)
	require.Equal(t, 201, baseResp.Code, baseResp.Body.String())
	base := baseResp.Header().Get("ETag")
	assignmentResp := a.do("PUT", "sites/east/assignment", "ops", "*", selection)
	require.Equal(t, 200, assignmentResp.Code, assignmentResp.Body.String())
	tag := assignmentResp.Header().Get("ETag")
	require.Equal(t, tag, b.do("GET", "sites/east/assignment", "ops", "", "").Header().Get("ETag"))

	// Concurrent CAS updates with the same ETag have one winner.
	results := make(chan int, 2)
	var wg sync.WaitGroup
	for _, c := range []*haController{a, b} {
		wg.Add(1)
		go func(c *haController) {
			defer wg.Done()
			results <- c.do("PUT", "sites/east/assignment", "ops", tag, selection).Code
		}(c)
	}
	wg.Wait()
	close(results)
	codes := map[int]int{}
	for code := range results {
		codes[code]++
	}
	require.Equal(t, map[int]int{200: 1, 412: 1}, codes)
	latestTagA := a.do("GET", "sites/east/assignment", "ops", "", "").Header().Get("ETag")
	latestTagB := b.do("GET", "sites/east/assignment", "ops", "", "").Header().Get("ETag")
	require.Equal(t, latestTagA, latestTagB)
	var latest model.SiteAssignment
	require.NoError(t, json.Unmarshal(a.do("GET", "sites/east/assignment", "ops", "", "").Body.Bytes(), &latest))

	// Node reports and maintenance policies are shared across controllers.
	now := time.Now().UTC()
	valid := true
	report := model.NodeReport{
		Version: "test", LastSync: now, LastCheck: now, DataDeadline: now.Add(time.Hour),
		DNSHealthy: true, DataValid: &valid, BGPControl: "active",
		AssignmentRevision: latest.Revision, Serials: map[string]uint32{"lab.test.": 1},
	}
	raw, err := json.Marshal(report)
	require.NoError(t, err)
	require.Equal(t, 204, a.do("PUT", "nodes/first/status", "one", "", string(raw)).Code)
	nodes := b.do("GET", "nodes", "ops", "", "").Body.String()
	require.Contains(t, nodes, `"state":"recent"`)
	require.Contains(t, nodes, `"dns_healthy":true`)

	setResp := a.do("PUT", "nodes/first/maintenance", "ops", "", `{"enabled":true}`)
	require.Equal(t, 202, setResp.Code, setResp.Body.String())
	var policyResp struct {
		Policy string `json:"requested_policy"`
	}
	require.NoError(t, json.Unmarshal(setResp.Body.Bytes(), &policyResp))
	report.AppliedPolicy = policyResp.Policy
	raw, err = json.Marshal(report)
	require.NoError(t, err)
	rec := b.do("PUT", "nodes/first/status", "one", "", string(raw))
	require.Equal(t, 204, rec.Code, rec.Body.String())
	require.Equal(t, policyResp.Policy, rec.Header().Get("X-Arca-Node-Policy"))

	// Stage a rollout on A, observe it on B, and promote using reports split
	// across both controllers.
	staged := a.do("POST", rolloutPath, "ops", base, change)
	require.Equal(t, 200, staged.Code, staged.Body.String())
	candidateTag := staged.Header().Get("ETag")
	var candidate rollout
	require.NoError(t, json.Unmarshal(staged.Body.Bytes(), &candidate))
	require.Equal(t, candidateTag, b.do("GET", rolloutPath, "ops", "", "").Header().Get("ETag"))
	// The active rollout blocks zone mutations and canary assignment changes
	// on the peer controller too.
	require.Equal(t, 409, b.do("DELETE", zone, "ops", base, "").Code)
	require.Equal(t, 409, b.do("PUT", "sites/east/assignment", "ops", latestTagB, selection).Code)

	report.Serials = map[string]uint32{"lab.test.": candidate.Serial}
	report.LastSync = time.Now().UTC()
	report.LastCheck = report.LastSync
	report.DataDeadline = report.LastSync.Add(time.Hour)
	raw, err = json.Marshal(report)
	require.NoError(t, err)
	require.Equal(t, 204, a.do("PUT", "nodes/first/status", "one", "", string(raw)).Code)
	time.Sleep(5 * time.Millisecond)
	report.LastSync = time.Now().UTC()
	report.LastCheck = report.LastSync
	report.DataDeadline = report.LastSync.Add(time.Hour)
	raw, err = json.Marshal(report)
	require.NoError(t, err)
	require.Equal(t, 204, b.do("PUT", "nodes/first/status", "one", "", string(raw)).Code)
	require.Contains(t, b.do("GET", rolloutPath, "ops", "", "").Body.String(), `"ready":true`)

	promoted := b.do("POST", rolloutPath+"/promote", "ops", candidateTag, "")
	require.Equal(t, 200, promoted.Code, promoted.Body.String())
	var published model.Zone
	require.NoError(t, json.Unmarshal(promoted.Body.Bytes(), &published))
	require.Greater(t, published.SOA.Serial, candidate.Serial)
	require.Equal(t, 404, a.do("GET", rolloutPath, "ops", "", "").Code)
	require.Equal(t, formatETag(published.Version), a.do("GET", zone, "ops", "", "").Header().Get("ETag"))
	require.Equal(t, formatETag(published.Version), b.do("GET", zone, "ops", "", "").Header().Get("ETag"))
	stored, err := store.GetZone(t.Context(), "lab.test.")
	require.NoError(t, err)
	require.Equal(t, published.SOA.Serial, stored.SOA.Serial)
}

func TestConcurrentZoneUpdateHasOneWinner(t *testing.T) {
	a, b, _, store, artifactDir := newHAControllers(t)
	const zonePath = "zones/race.test."
	const initZone = `{"name":"race.test.","soa":{"mname":"ns.race.test.","rname":"admin.race.test","refresh":3600,"retry":600,"expire":604800,"minimum":300},"records":[{"name":"@","type":"NS","ttl":300,"value":"ns.race.test."},{"name":"ns","type":"A","ttl":300,"value":"192.0.2.1"}]}`
	create := a.do("POST", "zones", "ops", "", initZone)
	require.Equal(t, 201, create.Code, create.Body.String())
	etag := create.Header().Get("ETag")
	before, err := store.GetZone(t.Context(), "race.test.")
	require.NoError(t, err)

	body := `{"name":"race.test.","soa":{"mname":"ns.race.test.","rname":"admin.race.test","serial":0,"refresh":7200,"retry":600,"expire":604800,"minimum":300}}`
	type result struct {
		code int
		tag  string
	}
	results := make(chan result, 2)
	var wg sync.WaitGroup
	for _, c := range []*haController{a, b} {
		wg.Add(1)
		go func(c *haController) {
			defer wg.Done()
			w := c.do("PUT", zonePath, "ops", etag, body)
			results <- result{code: w.Code, tag: w.Header().Get("ETag")}
		}(c)
	}
	wg.Wait()
	close(results)
	wins, conflicts := 0, 0
	var winner result
	for r := range results {
		switch r.code {
		case 200:
			wins++
			winner = r
		case 409:
			conflicts++
		default:
			t.Fatalf("unexpected status %d", r.code)
		}
	}
	require.Equal(t, 1, wins)
	require.Equal(t, 1, conflicts)
	require.NotEmpty(t, winner.tag)

	final, err := store.GetZone(t.Context(), "race.test.")
	require.NoError(t, err)
	require.Equal(t, before.SOA.Serial+1, final.SOA.Serial)
	require.Equal(t, winner.tag, formatETag(final.Version))
	require.Equal(t, winner.tag, a.do("GET", zonePath, "ops", "", "").Header().Get("ETag"))
	require.Equal(t, winner.tag, b.do("GET", zonePath, "ops", "", "").Header().Get("ETag"))

	artifacts, err := filepath.Glob(filepath.Join(artifactDir, "*", "*.zone.signed"))
	require.NoError(t, err)
	require.Len(t, artifacts, 2)
}
