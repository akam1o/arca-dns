package sync

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/model"
)

func TestReportNodeNoRetries(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "PUT" || req.URL.Path != "/api/v1/nodes/eu-1/status" || req.Header.Get("X-API-Key") != "test-key" {
			t.Error("unexpected node request")
		}
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	c, err := NewClient(config.ControllerClientConfig{NodeID: "eu-1", URL: server.URL, APIKey: "test-key", RetryAttempts: 3})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.ReportNode(t.Context(), model.NodeReport{}); err == nil || calls.Load() != 1 {
		t.Fatal("failed observation should be discarded without retry")
	}
	if _, err := c.ReportNode(t.Context(), model.NodeReport{}); err != nil {
		t.Fatal(err)
	}
}

func requireTCPListener(t *testing.T) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("tcp listen not permitted in this environment: %v", err)
		return
	}
	_ = ln.Close()
}

func TestNewClient(t *testing.T) {
	cfg := config.ControllerClientConfig{
		URL:           "http://localhost:8080",
		Timeout:       30 * time.Second,
		RetryAttempts: 3,
		RetryDelay:    1 * time.Second,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	if client == nil {
		t.Fatal("Expected non-nil client")
	}

	if client.baseURL != cfg.URL {
		t.Errorf("Expected baseURL %s, got %s", cfg.URL, client.baseURL)
	}
	if client.maxResponseBytes != config.DefaultControllerClientMaxResponseBytes {
		t.Errorf("Expected maxResponseBytes %d, got %d", config.DefaultControllerClientMaxResponseBytes, client.maxResponseBytes)
	}
}

func TestNewClient_NormalizesTrailingSlash(t *testing.T) {
	cfg := config.ControllerClientConfig{
		URL:           "http://localhost:8080/",
		Timeout:       30 * time.Second,
		RetryAttempts: 3,
		RetryDelay:    1 * time.Second,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}

	if client.baseURL != "http://localhost:8080" {
		t.Errorf("Expected normalized baseURL http://localhost:8080, got %s", client.baseURL)
	}
}

func TestNewClient_APIKeyTransport(t *testing.T) {
	tests := []struct {
		name    string
		cfg     config.ControllerClientConfig
		wantErr string
	}{
		{
			name: "rejects remote http with api key",
			cfg: config.ControllerClientConfig{
				URL:    "http://controller.example.com",
				APIKey: "secret",
			},
			wantErr: "plaintext HTTP",
		},
		{
			name: "allows loopback http with api key",
			cfg: config.ControllerClientConfig{
				URL:    "http://localhost:8080",
				APIKey: "secret",
			},
		},
		{
			name: "allows explicit plaintext opt in",
			cfg: config.ControllerClientConfig{
				URL:                  "http://controller.example.com",
				APIKey:               "secret",
				AllowPlaintextAPIKey: true,
			},
		},
		{
			name: "allows https with api key",
			cfg: config.ControllerClientConfig{
				URL:    "https://controller.example.com",
				APIKey: "secret",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.cfg)
			if tc.wantErr != "" {
				if err == nil {
					t.Fatal("Expected NewClient to fail")
				}
				if !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("Expected error to contain %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}
		})
	}
}

func TestNewClient_RejectsIncompleteClientAuthTLS(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.ControllerClientConfig
		want string
	}{
		{
			name: "client auth without tls",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					ClientAuth: true,
					CertFile:   "/tmp/client.crt",
					KeyFile:    "/tmp/client.key",
				},
			},
			want: "client_auth requires TLS",
		},
		{
			name: "ca file without tls",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					CAFile: "/tmp/controller-ca.crt",
				},
			},
			want: "TLS must be enabled",
		},
		{
			name: "client cert without client auth",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					Enabled:  true,
					CertFile: "/tmp/client.crt",
					KeyFile:  "/tmp/client.key",
				},
			},
			want: "client_auth is required",
		},
		{
			name: "tls enabled with http url",
			cfg: config.ControllerClientConfig{
				URL: "http://localhost:8080",
				TLS: config.TLSConfig{
					Enabled: true,
				},
			},
			want: "https controller URL",
		},
		{
			name: "client auth without cert",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					Enabled:    true,
					ClientAuth: true,
					KeyFile:    "/tmp/client.key",
				},
			},
			want: "cert_file",
		},
		{
			name: "client auth without key",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					Enabled:    true,
					ClientAuth: true,
					CertFile:   "/tmp/client.crt",
				},
			},
			want: "key_file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.cfg)
			if err == nil {
				t.Fatal("Expected NewClient to fail")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Expected error to contain %q, got %v", tc.want, err)
			}
		})
	}
}

func TestNewClient_RejectsUnsafeTLSFilePaths(t *testing.T) {
	tests := []struct {
		name string
		cfg  config.ControllerClientConfig
		want string
	}{
		{
			name: "relative ca file",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					Enabled: true,
					CAFile:  "controller-ca.crt",
				},
			},
			want: "ca_file",
		},
		{
			name: "cert file with surrounding whitespace",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					Enabled:    true,
					ClientAuth: true,
					CertFile:   " /tmp/client.crt ",
					KeyFile:    "/tmp/client.key",
				},
			},
			want: "cert_file",
		},
		{
			name: "key file with newline",
			cfg: config.ControllerClientConfig{
				URL: "https://localhost:8080",
				TLS: config.TLSConfig{
					Enabled:    true,
					ClientAuth: true,
					CertFile:   "/tmp/client.crt",
					KeyFile:    "/tmp/client.key\nextra",
				},
			},
			want: "key_file",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(tc.cfg)
			if err == nil {
				t.Fatal("Expected NewClient to fail")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Expected error to contain %q, got %v", tc.want, err)
			}
		})
	}
}

func TestNewClient_RejectsSymlinkedTLSCAFile(t *testing.T) {
	tmpDir := t.TempDir()
	realPath := filepath.Join(tmpDir, "ca.crt.real")
	linkPath := filepath.Join(tmpDir, "ca.crt")
	if err := os.WriteFile(realPath, []byte("not a certificate"), 0644); err != nil {
		t.Fatalf("write real CA file: %v", err)
	}
	if err := os.Symlink(realPath, linkPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	_, err := NewClient(config.ControllerClientConfig{
		URL: "https://localhost:8080",
		TLS: config.TLSConfig{
			Enabled: true,
			CAFile:  linkPath,
		},
	})
	if err == nil {
		t.Fatal("Expected NewClient to fail")
	}
	if !strings.Contains(err.Error(), "CA certificate") || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Expected symlink CA certificate error, got %v", err)
	}
}

func TestNewClient_RejectsSymlinkedTLSClientCertificateFile(t *testing.T) {
	tmpDir := t.TempDir()
	realCertPath := filepath.Join(tmpDir, "client.crt.real")
	certPath := filepath.Join(tmpDir, "client.crt")
	keyPath := filepath.Join(tmpDir, "client.key")
	if err := os.WriteFile(realCertPath, []byte("not a certificate"), 0644); err != nil {
		t.Fatalf("write real cert file: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("not a key"), 0600); err != nil {
		t.Fatalf("write key file: %v", err)
	}
	if err := os.Symlink(realCertPath, certPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	_, err := NewClient(config.ControllerClientConfig{
		URL: "https://localhost:8080",
		TLS: config.TLSConfig{
			Enabled:    true,
			ClientAuth: true,
			CertFile:   certPath,
			KeyFile:    keyPath,
		},
	})
	if err == nil {
		t.Fatal("Expected NewClient to fail")
	}
	if !strings.Contains(err.Error(), "client certificate") || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Expected symlink client certificate error, got %v", err)
	}
}

func TestNewClient_RejectsSymlinkedTLSClientKeyFile(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "client.crt")
	realKeyPath := filepath.Join(tmpDir, "client.key.real")
	keyPath := filepath.Join(tmpDir, "client.key")
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0644); err != nil {
		t.Fatalf("write cert file: %v", err)
	}
	if err := os.WriteFile(realKeyPath, []byte("not a key"), 0600); err != nil {
		t.Fatalf("write real key file: %v", err)
	}
	if err := os.Symlink(realKeyPath, keyPath); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}

	_, err := NewClient(config.ControllerClientConfig{
		URL: "https://localhost:8080",
		TLS: config.TLSConfig{
			Enabled:    true,
			ClientAuth: true,
			CertFile:   certPath,
			KeyFile:    keyPath,
		},
	})
	if err == nil {
		t.Fatal("Expected NewClient to fail")
	}
	if !strings.Contains(err.Error(), "client key") || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("Expected symlink client key error, got %v", err)
	}
}

func TestReadRegularTLSFileRejectsOversizedFile(t *testing.T) {
	tmpDir := t.TempDir()
	caPath := filepath.Join(tmpDir, "ca.crt")
	file, err := os.OpenFile(caPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		t.Fatalf("create oversized CA file: %v", err)
	}
	if err := file.Truncate(maxTLSFileSize + 1); err != nil {
		_ = file.Close()
		t.Fatalf("size oversized CA file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close oversized CA file: %v", err)
	}

	_, err = readRegularTLSFile(caPath, "CA certificate file")
	if err == nil {
		t.Fatal("Expected oversized CA certificate file to fail")
	}
	if !strings.Contains(err.Error(), "CA certificate") || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("Expected oversized CA certificate error, got %v", err)
	}
}

func TestReadRegularTLSPrivateKeyFileRejectsOversizedFile(t *testing.T) {
	tmpDir := t.TempDir()
	keyPath := filepath.Join(tmpDir, "client.key")
	file, err := os.OpenFile(keyPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		t.Fatalf("create oversized key file: %v", err)
	}
	if err := file.Truncate(maxTLSFileSize + 1); err != nil {
		_ = file.Close()
		t.Fatalf("size oversized key file: %v", err)
	}
	if err := file.Close(); err != nil {
		t.Fatalf("close oversized key file: %v", err)
	}

	_, err = readRegularTLSPrivateKeyFile(keyPath)
	if err == nil {
		t.Fatal("Expected oversized client key file to fail")
	}
	if !strings.Contains(err.Error(), "client key") || !strings.Contains(err.Error(), "exceeds maximum size") {
		t.Fatalf("Expected oversized client key error, got %v", err)
	}
}

func TestNewClient_RejectsWorldReadableTLSClientKeyFile(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "client.crt")
	keyPath := filepath.Join(tmpDir, "client.key")
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0644); err != nil {
		t.Fatalf("write cert file: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("not a key"), 0644); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	_, err := NewClient(config.ControllerClientConfig{
		URL: "https://localhost:8080",
		TLS: config.TLSConfig{
			Enabled:    true,
			ClientAuth: true,
			CertFile:   certPath,
			KeyFile:    keyPath,
		},
	})
	if err == nil {
		t.Fatal("Expected NewClient to fail")
	}
	if !strings.Contains(err.Error(), "client key") ||
		!strings.Contains(err.Error(), "permissions") ||
		!strings.Contains(err.Error(), "other access") {
		t.Fatalf("Expected client key permission error, got %v", err)
	}
}

func TestNewClient_AllowsGroupReadableTLSClientKeyFile(t *testing.T) {
	tmpDir := t.TempDir()
	certPath := filepath.Join(tmpDir, "client.crt")
	keyPath := filepath.Join(tmpDir, "client.key")
	if err := os.WriteFile(certPath, []byte("not a certificate"), 0644); err != nil {
		t.Fatalf("write cert file: %v", err)
	}
	if err := os.WriteFile(keyPath, []byte("not a key"), 0640); err != nil {
		t.Fatalf("write key file: %v", err)
	}

	_, err := NewClient(config.ControllerClientConfig{
		URL: "https://localhost:8080",
		TLS: config.TLSConfig{
			Enabled:    true,
			ClientAuth: true,
			CertFile:   certPath,
			KeyFile:    keyPath,
		},
	})
	if err == nil {
		t.Fatal("Expected NewClient to fail while parsing placeholder certificate")
	}
	if strings.Contains(err.Error(), "permissions") || strings.Contains(err.Error(), "other access") {
		t.Fatalf("Expected key permissions to pass before certificate parse error, got %v", err)
	}
}

func TestListZones(t *testing.T) {
	requireTCPListener(t)
	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/zones" {
			t.Errorf("Expected path /api/v1/zones, got %s", r.URL.Path)
		}

		if r.Method != http.MethodGet {
			t.Errorf("Expected GET method, got %s", r.Method)
		}

		if fields := r.URL.Query().Get("fields"); fields != "summary" {
			t.Errorf("Expected fields summary, got %s", fields)
		}

		// Return mock zone list
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{
			"zones": [
				{
					"name": "example.com.",
					"version": "v01ARZ3NDEKTSV4RRFFQ69G5FAV",
					"soa": {
						"mname": "ns1.example.com.",
						"rname": "admin.example.com.",
						"serial": 2024122801,
						"refresh": 3600,
						"retry": 1800,
						"expire": 604800,
						"minimum": 86400
					},
					"records": [],
					"created_at": "2024-12-28T00:00:00Z",
					"updated_at": "2024-12-28T00:00:00Z"
				}
			]
		}`)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	zones, err := client.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones failed: %v", err)
	}

	if len(zones) != 1 {
		t.Fatalf("Expected 1 zone, got %d", len(zones))
	}

	if zones[0].Name != "example.com." {
		t.Errorf("Expected zone name example.com., got %s", zones[0].Name)
	}

	if zones[0].Version != "v01ARZ3NDEKTSV4RRFFQ69G5FAV" {
		t.Errorf("Expected version v01ARZ3NDEKTSV4RRFFQ69G5FAV, got %s", zones[0].Version)
	}
}

func TestListZones_Paginates(t *testing.T) {
	requireTCPListener(t)

	var offsets []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/zones" {
			t.Errorf("Expected path /api/v1/zones, got %s", r.URL.Path)
		}

		if r.Method != http.MethodGet {
			t.Errorf("Expected GET method, got %s", r.Method)
		}

		if fields := r.URL.Query().Get("fields"); fields != "summary" {
			t.Errorf("Expected fields summary, got %s", fields)
		}

		limit := r.URL.Query().Get("limit")
		if limit != "1000" {
			t.Errorf("Expected limit 1000, got %s", limit)
		}

		offset := r.URL.Query().Get("offset")
		offsets = append(offsets, offset)

		switch offset {
		case "0":
			writeListZonesPage(w, 0, 1000)
		case "1000":
			writeListZonesPage(w, 1000, 1)
		default:
			t.Errorf("Unexpected offset %s", offset)
			writeListZonesPage(w, 0, 0)
		}
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	zones, err := client.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones failed: %v", err)
	}

	if len(zones) != 1001 {
		t.Fatalf("Expected 1001 zones, got %d", len(zones))
	}

	expectedOffsets := []string{"0", "1000"}
	if len(offsets) != len(expectedOffsets) {
		t.Fatalf("Expected offsets %v, got %v", expectedOffsets, offsets)
	}
	for i := range expectedOffsets {
		if offsets[i] != expectedOffsets[i] {
			t.Fatalf("Expected offsets %v, got %v", expectedOffsets, offsets)
		}
	}

	if zones[1000].Name != "zone-1000.example.com." {
		t.Errorf("Expected final zone name zone-1000.example.com., got %s", zones[1000].Name)
	}
}

func TestListZonesRejectsInvalidPagination(t *testing.T) {
	requireTCPListener(t)

	tests := []struct {
		name string
		body string
		want string
	}{
		{
			name: "offset mismatch",
			body: `{"zones":[],"pagination":{"offset":1,"limit":1000,"count":0}}`,
			want: "pagination offset",
		},
		{
			name: "limit mismatch",
			body: `{"zones":[],"pagination":{"offset":0,"limit":999,"count":0}}`,
			want: "pagination limit",
		},
		{
			name: "negative count",
			body: `{"zones":[],"pagination":{"offset":0,"limit":1000,"count":-1}}`,
			want: "pagination count",
		},
		{
			name: "count mismatch",
			body: `{"zones":[],"pagination":{"offset":0,"limit":1000,"count":1000}}`,
			want: "pagination count",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var requests int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				atomic.AddInt32(&requests, 1)
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, tc.body)
			}))
			defer server.Close()

			client, err := NewClient(config.ControllerClientConfig{
				URL:           server.URL,
				Timeout:       5 * time.Second,
				RetryAttempts: 0,
			})
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}
			defer client.Close()

			_, err = client.ListZones(context.Background())
			if err == nil {
				t.Fatal("expected ListZones to reject invalid pagination")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("expected error containing %q, got %v", tc.want, err)
			}
			if got := atomic.LoadInt32(&requests); got != 1 {
				t.Fatalf("expected invalid pagination to stop after one request, got %d", got)
			}
		})
	}
}

func TestListZones_NormalizesTrailingSlash(t *testing.T) {
	requireTCPListener(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/zones" {
			t.Errorf("Expected path /api/v1/zones, got %s", r.URL.Path)
		}

		writeListZonesPage(w, 0, 0)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL + "/",
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	if _, err := client.ListZones(context.Background()); err != nil {
		t.Fatalf("ListZones failed: %v", err)
	}
}

func TestListZones_FollowsSameOriginRedirectWithAPIKey(t *testing.T) {
	requireTCPListener(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/zones":
			http.Redirect(w, r, "/redirected-zones", http.StatusFound)
		case "/redirected-zones":
			if got := r.Header.Get("X-API-Key"); got != "secret-api-key" {
				t.Fatalf("X-API-Key=%q, want secret-api-key", got)
			}
			writeListZonesPage(w, 0, 0)
		default:
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		APIKey:        "secret-api-key",
		Timeout:       5 * time.Second,
		RetryAttempts: 0,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	if _, err := client.ListZones(context.Background()); err != nil {
		t.Fatalf("ListZones failed: %v", err)
	}
}

func TestListZones_DoesNotFollowCrossOriginRedirectWithAPIKey(t *testing.T) {
	requireTCPListener(t)

	redirectTargetCalled := false
	redirectTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetCalled = true
		if got := r.Header.Get("X-API-Key"); got != "" {
			t.Fatalf("X-API-Key leaked to redirect target: %q", got)
		}
		writeListZonesPage(w, 0, 0)
	}))
	defer redirectTarget.Close()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/zones" {
			t.Fatalf("unexpected path: %s", r.URL.Path)
		}
		http.Redirect(w, r, redirectTarget.URL+"/leak", http.StatusFound)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		APIKey:        "secret-api-key",
		Timeout:       5 * time.Second,
		RetryAttempts: 0,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, err = client.ListZones(context.Background())
	if err == nil {
		t.Fatal("expected ListZones to fail on cross-origin redirect")
	}
	if !strings.Contains(err.Error(), "unexpected status code: 302") {
		t.Fatalf("unexpected error: %v", err)
	}
	if redirectTargetCalled {
		t.Fatal("cross-origin redirect target was called")
	}
}

func writeListZonesPage(w http.ResponseWriter, offset, count int) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, `{"zones":[`)
	for i := 0; i < count; i++ {
		if i > 0 {
			fmt.Fprint(w, ",")
		}
		zoneID := offset + i
		fmt.Fprintf(w, `{"name":"zone-%d.example.com.","version":"v%04d","records":[]}`, zoneID, zoneID)
	}
	fmt.Fprintf(w, `],"pagination":{"offset":%d,"limit":1000,"count":%d}}`, offset, count)
}

func TestFetchSignedZone_Success(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400
example.com. 3600 IN NS ns1.example.com.
www.example.com. 300 IN A 192.0.2.1
`

	// Compute hash
	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])[:8]

	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/zones/example.com./signed" {
			t.Errorf("Expected path /api/v1/zones/example.com./signed, got %s", r.URL.Path)
		}

		if r.Method != http.MethodGet {
			t.Errorf("Expected GET method, got %s", r.Method)
		}

		// Return zone file with headers
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hex.EncodeToString(hash[:]))
		w.Header().Set("X-Zone-Hash8", hashHex)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	content, etag, notModified, err := client.FetchSignedZone(context.Background(), "example.com.", "")
	if err != nil {
		t.Fatalf("FetchSignedZone failed: %v", err)
	}

	if notModified {
		t.Error("Expected notModified to be false")
	}

	if etag != "v01ARZ3NDEKTSV4RRFFQ69G5FAV" {
		t.Errorf("Expected ETag v01ARZ3NDEKTSV4RRFFQ69G5FAV, got %s", etag)
	}

	if content != zoneContent {
		t.Errorf("Zone content mismatch")
	}
}

func TestFetchSignedZone_EscapesZoneNamePathSegment(t *testing.T) {
	requireTCPListener(t)

	var requestURI string
	var rawQuery string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requestURI = r.RequestURI
		rawQuery = r.URL.RawQuery
		w.WriteHeader(http.StatusTeapot)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 0,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com?admin=true", "")
	if err == nil {
		t.Fatal("Expected fetch to fail with mock error status")
	}
	if rawQuery != "" {
		t.Fatalf("Expected zone name query delimiter to be escaped, raw query = %q", rawQuery)
	}
	if !strings.Contains(requestURI, "/api/v1/zones/example.com%3Fadmin=true/signed") {
		t.Fatalf("RequestURI = %q, want escaped zone name path segment", requestURI)
	}
}

func TestFetchSignedZone_RejectsResponseBodyOverLimit(t *testing.T) {
	requireTCPListener(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "0123456789")
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:              server.URL,
		Timeout:          5 * time.Second,
		RetryAttempts:    1,
		RetryDelay:       100 * time.Millisecond,
		MaxResponseBytes: 8,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected oversized response body to fail")
	}
	if !strings.Contains(err.Error(), "response body exceeds limit of 8 bytes") {
		t.Fatalf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZoneArtifact_RejectsSerialHeaderMismatch(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400
example.com. 3600 IN NS ns1.example.com.
`
	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+hashHex+`"`)
		w.Header().Set("X-Zone-Serial", "2024122701")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, err = client.FetchSignedZoneArtifact(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected mismatched X-Zone-Serial to fail")
	}
	if !strings.Contains(err.Error(), "zone serial header mismatch") {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_NotModified(t *testing.T) {
	requireTCPListener(t)
	currentETag := strings.Repeat("a", sha256.Size*2)
	// Create mock server
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		expectedIfNoneMatch := `"` + currentETag + `"`
		if r.Header.Get("If-None-Match") != expectedIfNoneMatch {
			t.Errorf("Expected If-None-Match header %s, got %s", expectedIfNoneMatch, r.Header.Get("If-None-Match"))
		}

		// Return 304 Not Modified
		w.Header().Set("ETag", currentETag)
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", currentETag)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	content, etag, notModified, err := client.FetchSignedZone(context.Background(), "example.com.", currentETag)
	if err != nil {
		t.Fatalf("FetchSignedZone failed: %v", err)
	}

	if !notModified {
		t.Error("Expected notModified to be true")
	}

	if content != "" {
		t.Error("Expected empty content for 304 response")
	}

	if etag != currentETag {
		t.Errorf("Expected ETag %s, got %s", currentETag, etag)
	}
}

func TestFetchSignedZone_DoesNotSendUnsafeConditionalETag(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	tests := []string{
		"*",
		`"*"`,
		"etag,other",
		`bad\etag`,
		`bad"etag`,
		"bad\x7fetag",
	}

	for _, currentETag := range tests {
		t.Run(currentETag, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get("If-None-Match"); got != "" {
					t.Errorf("Expected unsafe ETag %q not to be sent, got If-None-Match %q", currentETag, got)
				}

				w.Header().Set("ETag", `"`+hashHex+`"`)
				w.Header().Set("X-Zone-Serial", "2024122801")
				w.Header().Set("X-Zone-Hash", hashHex)
				w.Header().Set("X-Zone-Hash8", hashHex[:8])
				w.Header().Set("Content-Type", "text/plain")
				w.WriteHeader(http.StatusOK)
				fmt.Fprint(w, zoneContent)
			}))
			defer server.Close()

			client, err := NewClient(config.ControllerClientConfig{
				URL:           server.URL,
				Timeout:       5 * time.Second,
				RetryAttempts: 1,
				RetryDelay:    100 * time.Millisecond,
			})
			if err != nil {
				t.Fatalf("NewClient failed: %v", err)
			}
			defer client.Close()

			content, etag, notModified, err := client.FetchSignedZone(context.Background(), "example.com.", currentETag)
			if err != nil {
				t.Fatalf("FetchSignedZone failed: %v", err)
			}
			if notModified {
				t.Fatal("Expected unsafe conditional ETag to force a full fetch")
			}
			if content != zoneContent {
				t.Errorf("Expected zone content %q, got %q", zoneContent, content)
			}
			if etag != `"`+hashHex+`"` {
				t.Errorf("Expected ETag %q, got %q", `"`+hashHex+`"`, etag)
			}
		})
	}
}

func TestFetchSignedZone_NotModifiedRejectsShortChecksum(t *testing.T) {
	requireTCPListener(t)
	currentETag := strings.Repeat("a", sha256.Size*2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", currentETag)
		w.Header().Set("X-Zone-Hash", "a3f5c2e9")
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", currentETag)
	if err == nil {
		t.Fatal("Expected short checksum header in 304 response to fail")
	}
	if !strings.Contains(err.Error(), "invalid checksum header length") {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_NotModifiedRejectsChecksumETagMismatch(t *testing.T) {
	requireTCPListener(t)
	currentETag := strings.Repeat("a", sha256.Size*2)
	otherHash := strings.Repeat("b", sha256.Size*2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", currentETag)
		w.Header().Set("X-Zone-Hash", otherHash)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", currentETag)
	if err == nil {
		t.Fatal("Expected mismatched checksum header in 304 response to fail")
	}
	if !strings.Contains(err.Error(), "checksum header mismatch") {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_NotModifiedRejectsMissingETag(t *testing.T) {
	requireTCPListener(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "\"v01ARZ3NDEKTSV4RRFFQ69G5FAV\"" {
			t.Errorf("Expected If-None-Match header \"v01ARZ3NDEKTSV4RRFFQ69G5FAV\", got %s", r.Header.Get("If-None-Match"))
		}
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
	if err == nil {
		t.Fatal("Expected missing ETag in 304 response to fail")
	}
	if !strings.Contains(err.Error(), "missing ETag") {
		t.Errorf("Expected missing ETag error, got %v", err)
	}
}

func TestFetchSignedZone_NotModifiedRejectsMismatchedETag(t *testing.T) {
	requireTCPListener(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "\"v01ARZ3NDEKTSV4RRFFQ69G5FAV\"" {
			t.Errorf("Expected If-None-Match header \"v01ARZ3NDEKTSV4RRFFQ69G5FAV\", got %s", r.Header.Get("If-None-Match"))
		}
		w.Header().Set("ETag", "v01DIFFERENT")
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
	if err == nil {
		t.Fatal("Expected mismatched ETag in 304 response to fail")
	}
	if !strings.Contains(err.Error(), "ETag mismatch") {
		t.Errorf("Expected ETag mismatch error, got %v", err)
	}
}

func TestFetchSignedZone_ChecksumVerification(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	badHash := strings.Repeat("0", sha256.Size*2)

	// Create mock server with incorrect hash
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", badHash)
		w.Header().Set("X-Zone-Hash8", badHash[:8])
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected checksum verification to fail")
	}

	// Just check that it's a checksum verification error
	// The actual hash value depends on the content
	if !strings.HasPrefix(err.Error(), "checksum verification failed: expected ") {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_ShortChecksumRejected(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", "a3f5c2e9")
		w.Header().Set("X-Zone-Hash8", "a3f5c2e9")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected short checksum header to fail")
	}
	if !strings.Contains(err.Error(), "invalid checksum header length") {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_MissingChecksumRejected(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected missing checksum header to fail")
	}
	if err.Error() != "missing full checksum header in response" {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_ChecksumVerificationDisabled(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetVerifyChecksums(false)

	content, _, _, err := client.FetchSignedZone(context.Background(), "example.com.", "")
	if err != nil {
		t.Fatalf("FetchSignedZone failed with checksum verification disabled: %v", err)
	}
	if content != zoneContent {
		t.Errorf("Zone content mismatch")
	}
}

func TestFetchSignedZone_SignatureVerification(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	signatureKey := "test-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), signatureKey))
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerification(true, signatureKey)

	content, _, _, err := client.FetchSignedZone(context.Background(), "example.com.", "")
	if err != nil {
		t.Fatalf("FetchSignedZone failed with valid signature: %v", err)
	}
	if content != zoneContent {
		t.Errorf("Zone content mismatch")
	}
}

func TestFetchSignedZone_SignatureVerificationUsesLegacyKeyWithKeyID(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	signatureKey := "test-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), signatureKey))
		w.Header().Set("X-Zone-Signature-Key-ID", "primary")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerification(true, signatureKey)

	content, _, _, err := client.FetchSignedZone(context.Background(), "example.com.", "")
	if err != nil {
		t.Fatalf("FetchSignedZone failed with legacy signature key and key id: %v", err)
	}
	if content != zoneContent {
		t.Errorf("Zone content mismatch")
	}
}

func TestFetchSignedZone_SignatureVerificationUsesKeyIDRing(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	previousKey := "previous-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), previousKey))
		w.Header().Set("X-Zone-Signature-Key-ID", "previous")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerificationKeys(true, "", map[string]string{
		"current":  "current-signature-key",
		"previous": previousKey,
	})

	content, _, _, err := client.FetchSignedZone(context.Background(), "example.com.", "")
	if err != nil {
		t.Fatalf("FetchSignedZone failed with key ring signature: %v", err)
	}
	if content != zoneContent {
		t.Errorf("Zone content mismatch")
	}
}

func TestFetchSignedZone_UnknownSignatureKeyIDRejected(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	signatureKey := "test-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), signatureKey))
		w.Header().Set("X-Zone-Signature-Key-ID", "unknown")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerificationKeys(true, "", map[string]string{"primary": signatureKey})

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected unknown signature key id to fail")
	}
	if err.Error() != "unknown signature key id: unknown" {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_SignatureVerificationForcesFullFetch(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	signatureKey := "test-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") != "" {
			t.Errorf("Expected signature verification to force a full fetch, got If-None-Match %s", r.Header.Get("If-None-Match"))
		}

		w.Header().Set("ETag", `"`+hashHex+`"`)
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), signatureKey))
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerification(true, signatureKey)

	content, etag, notModified, err := client.FetchSignedZone(context.Background(), "example.com.", hashHex)
	if err != nil {
		t.Fatalf("FetchSignedZone failed with valid signature: %v", err)
	}
	if notModified {
		t.Fatal("Expected signed fetch to return a full artifact")
	}
	if etag != `"`+hashHex+`"` {
		t.Errorf("Expected ETag %q, got %q", `"`+hashHex+`"`, etag)
	}
	if content != zoneContent {
		t.Errorf("Zone content mismatch")
	}
}

func TestFetchSignedZone_SignatureVerificationUsesConditionalFetchWithCurrentBody(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	signatureKey := "test-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])
	expectedIfNoneMatch := `"` + hashHex + `"`

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("If-None-Match"); got != expectedIfNoneMatch {
			t.Errorf("If-None-Match = %q, want %q", got, expectedIfNoneMatch)
		}

		w.Header().Set("ETag", expectedIfNoneMatch)
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), signatureKey))
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerification(true, signatureKey)

	content, etag, notModified, err := client.FetchSignedZoneWithCurrent(context.Background(), "example.com.", hashHex, zoneContent)
	if err != nil {
		t.Fatalf("FetchSignedZoneWithCurrent failed: %v", err)
	}
	if !notModified {
		t.Fatal("Expected signed conditional fetch to return not modified")
	}
	if content != "" {
		t.Errorf("Expected empty content for 304, got %q", content)
	}
	if etag != hashHex {
		t.Errorf("Expected ETag %q, got %q", hashHex, etag)
	}
}

func TestFetchSignedZone_SignatureVerificationRejectsUnsignedNotModified(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`
	signatureKey := "test-signature-key"

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"`+hashHex+`"`)
		w.Header().Set("X-Zone-Hash", hashHex)
		w.WriteHeader(http.StatusNotModified)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerification(true, signatureKey)

	_, _, _, err = client.FetchSignedZoneWithCurrent(context.Background(), "example.com.", hashHex, zoneContent)
	if err == nil {
		t.Fatal("Expected unsigned 304 response to fail")
	}
	if !strings.Contains(err.Error(), "signature header") {
		t.Errorf("Expected signature header error, got %v", err)
	}
}

func TestFetchSignedZone_MissingSignatureRejected(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerification(true, "test-signature-key")

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected missing signature header to fail")
	}
	if err.Error() != "missing signature header in response" {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestFetchSignedZone_InvalidSignatureRejected(t *testing.T) {
	requireTCPListener(t)
	zoneContent := `example.com. 3600 IN SOA ns1.example.com. admin.example.com. 2024122801 3600 1800 604800 86400`

	hash := sha256.Sum256([]byte(zoneContent))
	hashHex := hex.EncodeToString(hash[:])

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", "v01ARZ3NDEKTSV4RRFFQ69G5FAV")
		w.Header().Set("X-Zone-Serial", "2024122801")
		w.Header().Set("X-Zone-Hash", hashHex)
		w.Header().Set("X-Zone-Hash8", hashHex[:8])
		w.Header().Set("X-Zone-Signature", artifactSignature([]byte(zoneContent), "wrong-signature-key"))
		w.Header().Set("X-Zone-Signature-Key-ID", "primary")
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, zoneContent)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 1,
		RetryDelay:    100 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()
	client.SetSignatureVerificationKeys(true, "", map[string]string{"primary": "test-signature-key"})

	_, _, _, err = client.FetchSignedZone(context.Background(), "example.com.", "")
	if err == nil {
		t.Fatal("Expected invalid signature to fail")
	}
	if err.Error() != "signature verification failed" {
		t.Errorf("Unexpected error message: %v", err)
	}
}

func TestRetryLogic(t *testing.T) {
	requireTCPListener(t)
	attempts := 0

	// Create mock server that fails twice then succeeds
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		if attempts < 3 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintf(w, `{"zones": []}`)
	}))
	defer server.Close()

	cfg := config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 3,
		RetryDelay:    10 * time.Millisecond,
	}

	client, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	_, err = client.ListZones(context.Background())
	if err != nil {
		t.Fatalf("ListZones failed after retries: %v", err)
	}

	if attempts != 3 {
		t.Errorf("Expected 3 attempts, got %d", attempts)
	}
}

func TestRetryDelayHonorsContextCancellation(t *testing.T) {
	requireTCPListener(t)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()

	client, err := NewClient(config.ControllerClientConfig{
		URL:           server.URL,
		Timeout:       5 * time.Second,
		RetryAttempts: 3,
		RetryDelay:    time.Hour,
	})
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, err = client.ListZones(ctx)
	if err == nil {
		t.Fatal("expected ListZones to fail after context cancellation")
	}
	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("ListZones ignored context during retry delay; elapsed=%s", elapsed)
	}
}
