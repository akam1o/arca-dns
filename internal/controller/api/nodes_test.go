package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestNodeInventoryAuthorization(t *testing.T) {
	logger := zap.NewNop()
	h := NewHandler(backend.NewMemoryBackend(), nil, nil, BuildInfo{}, logger)
	cfg := config.DefaultControllerConfig().API
	cfg.RateLimit.Enabled = false
	cfg.Auth.Enabled = true
	cfg.Auth.APIKeys = map[string]string{"ops": routerTestAPIKeyHash("admin-key"), "private-name": routerTestAPIKeyHash("node-key")}
	cfg.Auth.APIKeyRoles = map[string]string{"ops": "admin", "private-name": "agent"}
	router := SetupRouter(h, &cfg, logger)
	request := func(method, path, key, body string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/nodes"+path, strings.NewReader(body))
		req.Header.Set("X-API-Key", key)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, code, w.Code, w.Body.String())
		return w.Body.String()
	}
	request("GET", "", "admin-key", "", 404)
	cfg.Nodes = []config.NodeConfig{{ID: "a", Site: "east", Principal: "private-name"}, {ID: "b", Site: "west", Principal: "other"}}
	router = SetupRouter(h, &cfg, logger)
	request("GET", "", "", "", 401)
	request("GET", "", "node-key", "", 403)
	request("PUT", "/a/status", "admin-key", "", 403)
	request("PUT", "/b/status", "node-key", "", 403)
	request("PUT", "/missing/status", "node-key", "", 403)
	data, err := json.Marshal(model.NodeReport{Version: "test", LastCheck: time.Now(), BGPControl: "disabled", DNSHealthy: true})
	require.NoError(t, err)
	for _, bad := range []string{`{}`, `{"id":"b"}`, string(data) + `{}`, strings.Repeat(" ", 129<<10) + string(data)} {
		request("PUT", "/a/status", "node-key", bad, 400)
	}
	request("PUT", "/a/status", "node-key", string(data), 204)
	result := request("GET", "", "admin-key", "", 200)
	require.NotContains(t, result, "private-name")
	require.Contains(t, result, `"state":"recent"`)
	require.Contains(t, result, `"state":"unknown"`)
	require.Contains(t, result, `"dns_healthy":true`)
	request("PUT", "/a/maintenance", "admin-key", `{"enabled":true}`, 404)
	cfg.MaintenanceDir = t.TempDir()
	router = SetupRouter(h, &cfg, logger)
	set := func(body string) string {
		t.Helper()
		var response struct {
			Policy string `json:"requested_policy"`
		}
		require.NoError(t, json.Unmarshal([]byte(request("PUT", "/a/maintenance", "admin-key", body, 202)), &response))
		return response.Policy
	}
	const hold = `{"enabled":true}`
	request("PUT", "/a/maintenance", "node-key", hold, 403)
	request("PUT", "/missing/maintenance", "admin-key", hold, 404)
	for _, invalid := range []string{`{}`, `{"enabled":null}`, hold + hold, `{"enabled":false,"unknown":1}`} {
		request("PUT", "/a/maintenance", "admin-key", invalid, 400)
	}
	policy := set(hold)
	require.Contains(t, policy, "a:hold:")
	router = SetupRouter(h, &cfg, logger)
	require.Equal(t, policy, set(hold))
	check := func(confirmed bool) {
		t.Helper()
		var response struct {
			Nodes []nodeView `json:"nodes"`
		}
		require.NoError(t, json.Unmarshal([]byte(request("GET", "", "admin-key", "", 200)), &response))
		require.Equal(t, confirmed, response.Nodes[0].Confirmed)
		require.False(t, response.Nodes[1].Confirmed)
	}
	check(false)
	announced := false
	report := model.NodeReport{Version: "test", LastCheck: time.Now(), BGPControl: "active", AppliedPolicy: policy, Announced: &announced, Prefixes: map[string]bool{"192.0.2.53/32": true}}
	send := func() {
		t.Helper()
		raw, err := json.Marshal(report)
		require.NoError(t, err)
		request("PUT", "/a/status", "node-key", string(raw), 204)
	}
	send()
	check(false)
	report.Prefixes = nil
	send()
	check(true)
	require.Contains(t, set(`{"enabled":false}`), "a:serve:")
	check(false)
	require.NotEqual(t, policy, set(hold))
	send()
	check(false)
}

func TestInventoryExpiresByReceiptTime(t *testing.T) {
	now := time.Now()
	inv := inventory{now: func() time.Time { return now }, nodes: []nodeView{{NodeConfig: config.NodeConfig{ID: "n", Principal: "p"}}}}
	router := gin.New()
	router.PUT("/:id", func(c *gin.Context) {
		c.Set("auth_role", "agent")
		c.Set("auth_principal", "p")
		inv.update(c)
	})
	router.GET("/", inv.list)
	for range 2 {
		w := httptest.NewRecorder()
		router.ServeHTTP(w, httptest.NewRequest(http.MethodPut, "/n", strings.NewReader(`{"version":"test","last_health_check":"2099-01-01T00:00:00Z","bgp_control_status":"unknown"}`)))
		require.Equal(t, 204, w.Code)
		for _, state := range []string{"recent", "stale"} {
			w = httptest.NewRecorder()
			router.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
			require.Contains(t, w.Body.String(), `"state":"`+state+`"`)
			now = now.Add(30 * time.Second)
		}
	}
}
