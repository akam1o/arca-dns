package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func siteConfig(t *testing.T) config.APIConfig {
	t.Helper()
	cfg := config.DefaultControllerConfig().API
	cfg.Auth.Enabled = true
	cfg.RateLimit.Enabled = false
	cfg.Auth.APIKeys = map[string]string{"admin": routerTestAPIKeyHash("ops"), "a": routerTestAPIKeyHash("one"), "b": routerTestAPIKeyHash("two")}
	cfg.Auth.APIKeyRoles = map[string]string{"admin": "admin", "a": "agent", "b": "agent"}
	cfg.Nodes = []config.NodeConfig{{ID: "first", Site: "east", Principal: "a"}, {ID: "second", Site: "west", Principal: "b"}}
	cfg.AssignmentDir = t.TempDir()
	return cfg
}

func siteRequest(t *testing.T, router *gin.Engine) func(string, string, string, string, string, int) *httptest.ResponseRecorder {
	t.Helper()
	return func(method, path, key, etag, body string, code int) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequest(method, "/api/v1/"+path, strings.NewReader(body))
		req.Header.Set("X-API-Key", key)
		req.Header.Set("Content-Type", "application/json")
		if etag == "*" {
			req.Header.Set("If-None-Match", "*")
		} else if etag != "" {
			req.Header.Set("If-Match", etag)
		}
		w := httptest.NewRecorder()
		router.ServeHTTP(w, req)
		require.Equal(t, code, w.Code, w.Body.String())
		return w
	}
}

func TestSiteAssignmentAPI(t *testing.T) {
	logger := zap.NewNop()
	h := NewHandler(backend.NewMemoryBackend(), nil, nil, BuildInfo{}, logger)
	h.SetArtifactSignatureKey("test-signature-key")
	cfg := siteConfig(t)
	router := SetupRouter(h, &cfg, logger)
	call := siteRequest(t, router)
	const path = "sites/east/assignment"
	const node = "nodes/first/assignment?nonce=unique"
	const initial = `{"zones":["lab.test."],"remove":[]}`
	const empty = `{"zones":[],"remove":[]}`
	call("GET", node, "one", "", "", 503)
	call("GET", path, "one", "", "", 403)
	call("PUT", path, "one", "*", initial, 403)
	call("PUT", path, "ops", "", initial, 412)
	for _, body := range []string{`{}`, `{"zones":[]}`, `{"zones":null,"remove":[]}`, `{"zones":["lab.test."],"remove":["lab.test."]}`, `{"zones":["Lab.test"],"remove":[]}`, empty + empty} {
		call("PUT", path, "ops", "*", body, 400)
	}
	tag := call("PUT", path, "ops", "*", initial, 200).Header().Get("ETag")
	require.NotEmpty(t, tag)
	call = siteRequest(t, SetupRouter(h, &cfg, logger))
	require.Equal(t, tag, call("GET", path, "ops", "", "", 200).Header().Get("ETag"))
	call("GET", node, "two", "", "", 403)
	call("GET", "zones?fields=summary", "one", "", "", 403)
	call("GET", "zones?fields=summary", "ops", "", "", 200)
	call("HEAD", "zones/other.test./signed", "one", "", "", 403)
	call("GET", "zones/other.test./signed/metadata", "one", "", "", 403)
	call("GET", "zones/lab.test./signed", "one", "", "", 404) // allowed, no backend fixture
	w := call("GET", node, "one", "", "", 200)
	require.Equal(t, signArtifact(model.AssignmentDomain+w.Body.String(), "test-signature-key"), w.Header().Get("X-Zone-Signature"))
	var a model.NodeAssignment
	require.NoError(t, json.Unmarshal(w.Body.Bytes(), &a))
	require.Equal(t, "unique", a.Nonce)
	require.Equal(t, "east", a.Site)
	call("PUT", path, "ops", tag, empty, 409)
	next := call("PUT", path, "ops", tag, `{"zones":[],"remove":["lab.test."]}`, 200).Header().Get("ETag")
	call("GET", "zones/lab.test./signed", "one", "", "", 403)
	call("PUT", path, "ops", tag, initial, 412)
	retained := call("PUT", path, "ops", next, empty, 200)
	require.Contains(t, retained.Body.String(), `"remove":["lab.test."]`)
	require.Contains(t, call("PUT", path, "ops", retained.Header().Get("ETag"), initial, 200).Body.String(), `"remove":[]`)
}
