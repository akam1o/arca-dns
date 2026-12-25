package deployments

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestEdgeAgentHostAccess(t *testing.T) {
	var ds struct {
		Spec struct {
			UpdateStrategy struct{ Type string } `yaml:"updateStrategy"`
			Template       struct {
				Spec struct {
					HostNetwork bool              `yaml:"hostNetwork"`
					Selector    map[string]string `yaml:"nodeSelector"`
					Token       *bool             `yaml:"automountServiceAccountToken"`
					Containers  []struct {
						Mounts []struct {
							Name     string
							ReadOnly bool `yaml:"readOnly"`
						} `yaml:"volumeMounts"`
					}
					Volumes []struct {
						Name string
						Host struct{ Path, Type string } `yaml:"hostPath"`
					}
				}
			}
		}
	}
	if err := yaml.Unmarshal([]byte(readFixture(t, "kubernetes", "agent", "daemonset.yaml")), &ds); err != nil {
		t.Fatal(err)
	}
	p := ds.Spec.Template.Spec
	if !p.HostNetwork || p.Selector["arca-dns.io/edge"] != "true" || p.Token == nil || *p.Token ||
		ds.Spec.UpdateStrategy.Type != "OnDelete" || len(p.Containers) != 1 {
		t.Fatal("expected one host-network agent on opted-in nodes, manual replacement and no API token")
	}
	paths := map[string]bool{
		"/etc/arca-edge/agent.yaml": true, "/run/frr": true, "/run/nsd": true,
		"/var/lib/nsd/zones": false, "/etc/nsd/arca": false, "/var/lib/arca-agent-maintenance": false,
	}
	mounts := make(map[string]bool)
	for _, m := range p.Containers[0].Mounts {
		mounts[m.Name] = m.ReadOnly
	}
	for _, v := range p.Volumes {
		want, known := paths[v.Host.Path]
		got, mounted := mounts[v.Name]
		validType := v.Host.Type == "Directory" || v.Host.Type == "File"
		if v.Host.Path == "/run/frr" && v.Host.Type != "Directory" {
			validType = false
		}
		if !known || !mounted || got != want || !validType {
			t.Errorf("unexpected host access: %+v readOnly=%v", v, got)
		}
		delete(paths, v.Host.Path)
	}
	if len(paths) > 0 {
		t.Errorf("missing host paths: %v", paths)
	}
}

func TestPackagePreservesOperatorConfiguration(t *testing.T) {
	config := readFixture(t, "..", ".goreleaser.yaml")
	for _, service := range []string{"agent", "controller"} {
		assertContainsAll(t, "package configuration", config, []string{
			"dst: /etc/arca-dns/" + service + ".yaml\n        type: config|noreplace",
		})
	}
}

func TestAgentDoesNotTakeOwnershipOfControllerDirectories(t *testing.T) {
	agent := readFixture(t, "..", "packaging", "systemd", "arca-dns-agent.service")
	for _, line := range strings.Split(agent, "\n") {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch key {
		case "StateDirectory", "RuntimeDirectory", "LogsDirectory":
			for _, dir := range strings.Fields(value) {
				if dir == "arca-dns" {
					t.Errorf("root agent must not manage controller directory: %s", line)
				}
			}
		}
	}
}

func TestControllerIngressExampleIncludesRateLimiting(t *testing.T) {
	ingress := readFixture(t, "kubernetes", "controller", "examples", "ingress.yaml")

	assertContainsAll(t, "controller ingress example", ingress, []string{
		`nginx.ingress.kubernetes.io/limit-rps: "20"`,
		`nginx.ingress.kubernetes.io/limit-burst-multiplier: "5"`,
		`nginx.ingress.kubernetes.io/limit-req-status-code: "429"`,
		"name: arca-dns-controller",
		"number: 8080",
	})
}

func TestDeploymentDocsDescribeIngressRateLimiting(t *testing.T) {
	docs := map[string]string{
		"English deployment guide":  readFixture(t, "..", "docs", "deployment.md"),
		"Japanese deployment guide": readFixture(t, "..", "docs", "deployment.ja.md"),
		"deployment README":         readFixture(t, "README.md"),
	}

	for name, doc := range docs {
		assertContainsAll(t, name, doc, []string{
			"process-local",
			"ingress",
			"load balancer",
			"rate-limit",
		})
	}
}

func readFixture(t *testing.T, path ...string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join(path...))
	if err != nil {
		t.Fatalf("read fixture %s: %v", filepath.Join(path...), err)
	}

	return string(data)
}

func assertContainsAll(t *testing.T, name string, got string, want []string) {
	t.Helper()

	for _, item := range want {
		if !strings.Contains(got, item) {
			t.Fatalf("%s does not contain %q", name, item)
		}
	}
}

func TestAgentExampleEnablesTwoTierDNSCacheByDefault(t *testing.T) {
	var cfg struct {
		NSD struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"nsd"`
		Unbound struct {
			Enabled bool `yaml:"enabled"`
		} `yaml:"unbound"`
	}
	if err := yaml.Unmarshal([]byte(readFixture(t, "..", "configs", "agent.example.yaml")), &cfg); err != nil {
		t.Fatal(err)
	}
	if !cfg.NSD.Enabled || !cfg.Unbound.Enabled {
		t.Fatalf("expected NSD and Unbound enabled by default: nsd=%v unbound=%v", cfg.NSD.Enabled, cfg.Unbound.Enabled)
	}
}
