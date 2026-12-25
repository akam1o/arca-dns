package unbound

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"go.uber.org/zap"
)

func TestNewController(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:        true,
		ControlPath:    "/usr/sbin/unbound-control",
		CheckconfPath:  "/usr/sbin/unbound-checkconf",
		EDNSBufferSize: 1232,
		ReloadTimeout:  10 * time.Second,
	}

	ctrl := NewController(cfg, logger)

	if ctrl == nil {
		t.Fatal("Expected non-nil controller")
	}

	if ctrl.config.ControlPath != cfg.ControlPath {
		t.Errorf("Expected ControlPath %s, got %s", cfg.ControlPath, ctrl.config.ControlPath)
	}
}

func TestController_Disabled(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:       false, // Disabled
		ReloadTimeout: 10 * time.Second,
	}

	ctrl := NewController(cfg, logger)

	// All operations should succeed but do nothing when disabled
	if err := ctrl.Reload(); err != nil {
		t.Errorf("Reload should succeed when disabled: %v", err)
	}

	if err := ctrl.CheckConfig(); err != nil {
		t.Errorf("CheckConfig should succeed when disabled: %v", err)
	}

	if err := ctrl.UpdateStubZoneConfig("example.com."); err != nil {
		t.Errorf("UpdateStubZoneConfig should succeed when disabled: %v", err)
	}

	if err := ctrl.DeleteStubZoneConfig("example.com."); err != nil {
		t.Errorf("DeleteStubZoneConfig should succeed when disabled: %v", err)
	}

	if err := ctrl.FlushZone("example.com."); err != nil {
		t.Errorf("FlushZone should succeed when disabled: %v", err)
	}

	status, err := ctrl.Status()
	if err != nil {
		t.Errorf("Status should succeed when disabled: %v", err)
	}
	if status != "disabled" {
		t.Errorf("Expected status 'disabled', got '%s'", status)
	}

	if ctrl.IsRunning() {
		t.Error("IsRunning should return false when disabled")
	}
}

func TestController_RejectsUnsafeCommandPaths(t *testing.T) {
	tmpDir := t.TempDir()
	validConfig := func() config.UnboundConfig {
		return config.UnboundConfig{
			Enabled:       true,
			ConfigPath:    filepath.Join(tmpDir, "unbound.conf"),
			ControlPath:   filepath.Join(tmpDir, "unbound-control"),
			CheckconfPath: filepath.Join(tmpDir, "unbound-checkconf"),
			ReloadTimeout: time.Second,
		}
	}

	tests := []struct {
		name   string
		mutate func(*config.UnboundConfig)
		call   func(*Controller) error
		want   string
	}{
		{
			name: "reload rejects relative control path",
			mutate: func(cfg *config.UnboundConfig) {
				cfg.ControlPath = "unbound-control"
			},
			call: func(ctrl *Controller) error {
				return ctrl.Reload()
			},
			want: "invalid unbound.control_path: must be an absolute path",
		},
		{
			name: "status rejects relative control path",
			mutate: func(cfg *config.UnboundConfig) {
				cfg.ControlPath = "unbound-control"
			},
			call: func(ctrl *Controller) error {
				_, err := ctrl.Status()
				return err
			},
			want: "invalid unbound.control_path: must be an absolute path",
		},
		{
			name: "flush zone rejects relative control path",
			mutate: func(cfg *config.UnboundConfig) {
				cfg.ControlPath = "unbound-control"
			},
			call: func(ctrl *Controller) error {
				return ctrl.FlushZone("example.com.")
			},
			want: "invalid unbound.control_path: must be an absolute path",
		},
		{
			name: "check config rejects relative checkconf path",
			mutate: func(cfg *config.UnboundConfig) {
				cfg.CheckconfPath = "unbound-checkconf"
			},
			call: func(ctrl *Controller) error {
				return ctrl.CheckConfig()
			},
			want: "invalid unbound.checkconf_path: must be an absolute path",
		},
		{
			name: "check config rejects control characters in checkconf path",
			mutate: func(cfg *config.UnboundConfig) {
				cfg.CheckconfPath = filepath.Join(tmpDir, "unbound\ncheckconf")
			},
			call: func(ctrl *Controller) error {
				return ctrl.CheckConfig()
			},
			want: "invalid unbound.checkconf_path: contains control characters",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validConfig()
			tt.mutate(&cfg)
			ctrl := NewController(cfg, zap.NewNop())

			err := tt.call(ctrl)
			if err == nil {
				t.Fatal("controller command should reject unsafe command path")
			}
			if err.Error() != tt.want {
				t.Fatalf("unexpected error: got %q want %q", err.Error(), tt.want)
			}
		})
	}
}

func TestController_GenerateStubZoneConfig(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:        true,
		EDNSBufferSize: 1232,
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}

	ctrl := NewController(cfg, logger)

	stubConfig, err := ctrl.GenerateStubZoneConfig("example.com.")
	if err != nil {
		t.Fatalf("GenerateStubZoneConfig failed: %v", err)
	}

	if stubConfig == "" {
		t.Error("Expected non-empty stub config")
	}

	// Check that config contains expected values
	expectedStrings := []string{
		"example.com.",
		"127.0.0.1",
		"5353",
		"local-zone:",
		"domain-insecure:",
		"stub-zone:",
		"name:",
		"stub-addr:",
		"stub-prime: no",
	}

	for _, expected := range expectedStrings {
		if !contains(stubConfig, expected) {
			t.Errorf("Expected stub config to contain '%s', got: %s", expected, stubConfig)
		}
	}
}

func TestController_RejectsInvalidStubZoneName(t *testing.T) {
	tmpDir := t.TempDir()
	ctrl := NewController(config.UnboundConfig{
		Enabled:    true,
		ConfigPath: filepath.Join(tmpDir, "unbound.conf"),
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}, zap.NewNop())

	invalidZoneName := "bad.com\"\ninclude: \"/tmp/pwn\""
	if _, err := ctrl.GenerateStubZoneConfig(invalidZoneName); err == nil {
		t.Fatal("GenerateStubZoneConfig should reject invalid zone names")
	} else if !strings.Contains(err.Error(), "invalid zone name") {
		t.Fatalf("Unexpected error: %v", err)
	}

	if err := ctrl.UpdateStubZoneConfig(invalidZoneName); err == nil {
		t.Fatal("UpdateStubZoneConfig should reject invalid zone names")
	} else if !strings.Contains(err.Error(), "invalid zone name") {
		t.Fatalf("Unexpected error: %v", err)
	}
}

func TestController_RejectsUnsafeStubZoneTarget(t *testing.T) {
	tests := []struct {
		name       string
		nsdAddress string
		nsdPort    int
	}{
		{
			name:       "empty address",
			nsdAddress: "",
			nsdPort:    5353,
		},
		{
			name:       "newline address",
			nsdAddress: "127.0.0.1\nserver:",
			nsdPort:    5353,
		},
		{
			name:       "address with embedded port",
			nsdAddress: "127.0.0.1@5353",
			nsdPort:    5353,
		},
		{
			name:       "malformed address",
			nsdAddress: "server:",
			nsdPort:    5353,
		},
		{
			name:       "zero port",
			nsdAddress: "127.0.0.1",
			nsdPort:    0,
		},
		{
			name:       "port too high",
			nsdAddress: "127.0.0.1",
			nsdPort:    65536,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctrl := NewController(config.UnboundConfig{
				Enabled: true,
				StubZoneConfig: config.StubZoneConfig{
					NSDAddress: tt.nsdAddress,
					NSDPort:    tt.nsdPort,
				},
			}, zap.NewNop())

			_, err := ctrl.GenerateStubZoneConfig("example.com.")
			if err == nil {
				t.Fatal("GenerateStubZoneConfig should reject unsafe stub-zone targets")
			}
			if !strings.Contains(err.Error(), "unbound.stub_zone") {
				t.Fatalf("Unexpected error: %v", err)
			}
		})
	}
}

func TestController_DeleteStubZoneConfig(t *testing.T) {
	tmpDir := t.TempDir()
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:    true,
		ConfigPath: filepath.Join(tmpDir, "unbound.conf"),
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}

	ctrl := NewController(cfg, logger)
	stubPath := filepath.Join(tmpDir, "arca-dns", "stub-zone-example.com.conf")

	if err := ctrl.UpdateStubZoneConfig("example.com."); err != nil {
		t.Fatalf("UpdateStubZoneConfig failed: %v", err)
	}
	if _, err := os.Stat(stubPath); err != nil {
		t.Fatalf("expected stub-zone file to exist: %v", err)
	}

	if err := ctrl.DeleteStubZoneConfig("example.com."); err != nil {
		t.Fatalf("DeleteStubZoneConfig failed: %v", err)
	}
	if _, err := os.Stat(stubPath); !os.IsNotExist(err) {
		t.Fatalf("expected stub-zone file to be removed, got err=%v", err)
	}

	if err := ctrl.DeleteStubZoneConfig("example.com."); err != nil {
		t.Fatalf("DeleteStubZoneConfig should be idempotent: %v", err)
	}
}

func TestController_UpdateStubZoneConfigCreatesConfigDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "missing", "unbound.conf")
	ctrl := NewController(config.UnboundConfig{
		Enabled:    true,
		ConfigPath: configPath,
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}, zap.NewNop())

	if err := ctrl.UpdateStubZoneConfig("example.com."); err != nil {
		t.Fatalf("UpdateStubZoneConfig failed: %v", err)
	}

	stubPath := filepath.Join(filepath.Dir(configPath), "arca-dns", "stub-zone-example.com.conf")
	if _, err := os.Stat(stubPath); err != nil {
		t.Fatalf("expected stub-zone file to exist: %v", err)
	}
	if _, err := os.Stat(stubPath + ".tmp"); !os.IsNotExist(err) {
		t.Fatalf("expected temp stub-zone file to be absent, got err=%v", err)
	}
}

func TestController_UpdateStubZoneConfigRejectsSymlinkedConfigDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	targetDir := filepath.Join(tmpDir, "target")
	configDir := filepath.Join(tmpDir, "unbound.d")
	if err := os.Mkdir(targetDir, 0755); err != nil {
		t.Fatalf("failed to create target dir: %v", err)
	}
	if err := os.Symlink(targetDir, configDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	ctrl := NewController(config.UnboundConfig{
		Enabled:    true,
		ConfigPath: filepath.Join(tmpDir, "unbound.conf"),
		StubZoneConfig: config.StubZoneConfig{
			Directory:  configDir,
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}, zap.NewNop())

	err := ctrl.UpdateStubZoneConfig("example.com.")
	if err == nil {
		t.Fatal("UpdateStubZoneConfig should reject symlinked config directory")
	}
	if !strings.Contains(err.Error(), "config directory") || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("UpdateStubZoneConfig error=%v, want symlinked config directory error", err)
	}
	if _, statErr := os.Stat(filepath.Join(targetDir, "stub-zone-example.com.conf")); !os.IsNotExist(statErr) {
		t.Fatalf("stub-zone config should not be written through symlink, stat err=%v", statErr)
	}
}

func TestController_UpdateStubZoneConfigDoesNotFollowPredictableTempSymlink(t *testing.T) {
	tmpDir := t.TempDir()
	ctrl := NewController(config.UnboundConfig{
		Enabled:    true,
		ConfigPath: filepath.Join(tmpDir, "unbound.conf"),
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}, zap.NewNop())

	stubPath := filepath.Join(tmpDir, "arca-dns", "stub-zone-example.com.conf")
	if err := os.MkdirAll(filepath.Dir(stubPath), 0755); err != nil {
		t.Fatalf("failed to create stub-zone directory: %v", err)
	}
	sentinelPath := filepath.Join(tmpDir, "sentinel")
	sentinel := []byte("keep")
	if err := os.WriteFile(sentinelPath, sentinel, 0600); err != nil {
		t.Fatalf("failed to write sentinel: %v", err)
	}
	if err := os.Symlink(sentinelPath, stubPath+".tmp"); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	if err := ctrl.UpdateStubZoneConfig("example.com."); err != nil {
		t.Fatalf("UpdateStubZoneConfig failed: %v", err)
	}

	got, err := os.ReadFile(sentinelPath)
	if err != nil {
		t.Fatalf("failed to read sentinel: %v", err)
	}
	if string(got) != string(sentinel) {
		t.Fatalf("sentinel = %q, want %q", got, sentinel)
	}

	linkInfo, err := os.Lstat(stubPath + ".tmp")
	if err != nil {
		t.Fatalf("expected predictable temp symlink to remain untouched: %v", err)
	}
	if linkInfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("expected predictable temp path to remain a symlink, mode=%v", linkInfo.Mode())
	}
}

func TestController_DeleteStubZoneConfigRejectsSymlinkedConfigDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	targetDir := filepath.Join(tmpDir, "target")
	configDir := filepath.Join(tmpDir, "unbound.d")
	if err := os.Mkdir(targetDir, 0755); err != nil {
		t.Fatalf("failed to create target dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(targetDir, "stub-zone-example.com.conf"), []byte("keep"), 0644); err != nil {
		t.Fatalf("failed to write target stub-zone config: %v", err)
	}
	if err := os.Symlink(targetDir, configDir); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}

	ctrl := NewController(config.UnboundConfig{
		Enabled:        true,
		ConfigPath:     filepath.Join(tmpDir, "unbound.conf"),
		StubZoneConfig: config.StubZoneConfig{Directory: configDir},
	}, zap.NewNop())

	err := ctrl.DeleteStubZoneConfig("example.com.")
	if err == nil {
		t.Fatal("DeleteStubZoneConfig should reject symlinked config directory")
	}
	if !strings.Contains(err.Error(), "config directory") || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("DeleteStubZoneConfig error=%v, want symlinked config directory error", err)
	}
	if _, statErr := os.Stat(filepath.Join(targetDir, "stub-zone-example.com.conf")); statErr != nil {
		t.Fatalf("stub-zone config should not be deleted through symlink, stat err=%v", statErr)
	}
}

func TestController_UpdateStubZoneConfigCleansTempFileWhenRenameFails(t *testing.T) {
	tmpDir := t.TempDir()
	ctrl := NewController(config.UnboundConfig{
		Enabled:    true,
		ConfigPath: filepath.Join(tmpDir, "unbound.conf"),
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}, zap.NewNop())

	if err := os.MkdirAll(filepath.Join(tmpDir, "arca-dns"), 0755); err != nil {
		t.Fatalf("failed to create stub-zone directory: %v", err)
	}
	stubPath := filepath.Join(tmpDir, "arca-dns", "stub-zone-example.com.conf")
	if err := os.Mkdir(stubPath, 0755); err != nil {
		t.Fatalf("failed to create rename-blocking directory: %v", err)
	}

	err := ctrl.UpdateStubZoneConfig("example.com.")
	if err == nil {
		t.Fatal("UpdateStubZoneConfig should fail when target path is a directory")
	}
	if _, statErr := os.Stat(stubPath + ".tmp"); !os.IsNotExist(statErr) {
		t.Fatalf("expected temp stub-zone file to be removed, got err=%v", statErr)
	}
	tempPattern := filepath.Join(filepath.Dir(stubPath), "."+filepath.Base(stubPath)+".*.tmp")
	matches, globErr := filepath.Glob(tempPattern)
	if globErr != nil {
		t.Fatalf("temp stub-zone glob failed: %v", globErr)
	}
	if len(matches) != 0 {
		t.Fatalf("expected temp stub-zone files to be removed, got %v", matches)
	}
}

func TestController_EnsureEDNSBufferSize_Correct(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:        true,
		EDNSBufferSize: 1232, // Correct value
	}

	ctrl := NewController(cfg, logger)

	if err := ctrl.EnsureEDNSBufferSize(); err != nil {
		t.Errorf("EnsureEDNSBufferSize should succeed with correct value: %v", err)
	}
}

func TestController_EnsureEDNSBufferSize_Incorrect(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:        true,
		EDNSBufferSize: 4096, // Incorrect value (not ECMP-safe)
	}

	ctrl := NewController(cfg, logger)

	err := ctrl.EnsureEDNSBufferSize()
	if err == nil {
		t.Error("EnsureEDNSBufferSize should fail with incorrect value")
	}

	expectedError := "EDNS buffer size mismatch: expected 1232, got 4096"
	if err.Error() != expectedError {
		t.Errorf("Expected error '%s', got '%s'", expectedError, err.Error())
	}
}

func TestController_Timeout(t *testing.T) {
	logger, _ := zap.NewDevelopment()
	cfg := config.UnboundConfig{
		Enabled:       true,
		ControlPath:   "/bin/sleep", // Use sleep to simulate timeout
		ReloadTimeout: 100 * time.Millisecond,
	}

	ctrl := NewController(cfg, logger)

	// This should timeout
	err := ctrl.Reload()
	if err == nil {
		t.Error("Expected timeout error")
	}

	if err != nil && !isTimeoutError(err) {
		t.Errorf("Expected timeout error, got: %v", err)
	}
}

// Helper functions

func contains(s, substr string) bool {
	return len(s) >= len(substr) && (s == substr || len(s) > len(substr) && indexString(s, substr) >= 0)
}

func indexString(s, substr string) int {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return i
		}
	}
	return -1
}

func isTimeoutError(err error) bool {
	errStr := err.Error()
	return errStr == "signal: killed" ||
		errStr == "context deadline exceeded" ||
		(len(errStr) > 25 && errStr[:25] == "unbound-control reload fa")
}

func TestController_ValidateRuntimeSettings(t *testing.T) {
	tmpDir := t.TempDir()
	checkconf := filepath.Join(tmpDir, "unbound-checkconf")
	script := `#!/bin/sh
if [ "$1" = "-o" ] && [ "$2" = "edns-buffer-size" ]; then
  echo "${TEST_EDNS:-1232}"
  exit 0
fi
if [ "$1" = "-o" ] && [ "$2" = "do-not-query-localhost" ]; then
  echo "${TEST_LOCALHOST:-no}"
  exit 0
fi
exit 1
`
	if err := os.WriteFile(checkconf, []byte(script), 0755); err != nil {
		t.Fatal(err)
	}
	cfg := config.UnboundConfig{
		Enabled:       true,
		ConfigPath:    filepath.Join(tmpDir, "unbound.conf"),
		CheckconfPath: checkconf,
		StubZoneConfig: config.StubZoneConfig{
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}
	t.Setenv("TEST_EDNS", "1232")
	t.Setenv("TEST_LOCALHOST", "no")
	if err := NewController(cfg, zap.NewNop()).ValidateRuntimeSettings(); err != nil {
		t.Fatalf("expected valid runtime settings: %v", err)
	}
	t.Setenv("TEST_EDNS", "4096")
	if err := NewController(cfg, zap.NewNop()).ValidateRuntimeSettings(); err == nil || !strings.Contains(err.Error(), "edns-buffer-size") {
		t.Fatalf("expected edns-buffer-size error, got %v", err)
	}
	t.Setenv("TEST_EDNS", "1232")
	t.Setenv("TEST_LOCALHOST", "yes")
	if err := NewController(cfg, zap.NewNop()).ValidateRuntimeSettings(); err == nil || !strings.Contains(err.Error(), "do-not-query-localhost") {
		t.Fatalf("expected do-not-query-localhost error, got %v", err)
	}
	cfg.StubZoneConfig.NSDAddress = "192.0.2.53"
	if err := NewController(cfg, zap.NewNop()).ValidateRuntimeSettings(); err != nil {
		t.Fatalf("non-loopback stub target should not require localhost override: %v", err)
	}
}

func TestController_GenerateStubZoneConfigCustomDirectoryValidation(t *testing.T) {
	ctrl := NewController(config.UnboundConfig{
		Enabled: true,
		StubZoneConfig: config.StubZoneConfig{
			Directory:  "relative/arca-dns",
			NSDAddress: "127.0.0.1",
			NSDPort:    5353,
		},
	}, zap.NewNop())
	if _, err := ctrl.GenerateStubZoneConfig("example.com."); err == nil || !strings.Contains(err.Error(), "unbound.stub_zone.directory") {
		t.Fatalf("expected relative directory error, got %v", err)
	}
}
