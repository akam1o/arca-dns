//go:build integration && linux

package bird

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

// Both peers run on loopback. There is no kernel protocol or host route change.
func startBirdPeer(t *testing.T, local, remote int, extra string) Client {
	t.Helper()
	dir := t.TempDir()
	socket := filepath.Join(dir, "bird.ctl")
	conf := filepath.Join(dir, "bird.conf")
	body := fmt.Sprintf(`
log stderr all;
router id 192.0.2.%[1]d;
protocol device {}
%[3]s
protocol bgp peer {
  local 127.0.0.%[1]d port 1179 as 6451%[1]d;
  neighbor 127.0.0.%[2]d port 1179 as 6451%[2]d;
  strict bind on;
  multihop 2;
  connect retry time 1;
  connect delay time 1;
  ipv4 { import all; export where source = RTS_STATIC && net = 192.0.2.53/32; };
}
`, local, remote, extra)
	require.NoError(t, os.WriteFile(conf, []byte(body), 0600))
	cmd := exec.CommandContext(t.Context(), "bird", "-f", "-c", conf, "-s", socket, "-P", filepath.Join(dir, "bird.pid"))
	cmd.Stderr = os.Stderr
	require.NoError(t, cmd.Start())
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	require.Eventually(t, func() bool {
		_, err := os.Stat(socket)
		return err == nil
	}, 5*time.Second, 50*time.Millisecond)
	client, err := NewClient(ClientConfig{SocketPath: socket, Timeout: 2 * time.Second})
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client
}

func TestBIRDPeerRouteLifecycle(t *testing.T) {
	ctx := t.Context()
	sender := startBirdPeer(t, 1, 2, `protocol static { ipv4; route 192.0.2.53/32 blackhole; }`)
	receiver := startBirdPeer(t, 2, 1, "")
	routes, err := NewRouteManager(sender, []string{"peer"})
	require.NoError(t, err)
	require.NoError(t, routes.Reconcile(ctx))
	logger := zap.NewNop()
	sm := NewStateMachine(StateMachineConfig{FailureThreshold: 2, RecoveryThreshold: 2}, logger)
	loop := NewControlLoop(sm, routes, logger)
	checkRoute := func(want bool) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			resp, err := receiver.Exec(ctx, "show route protocol peer")
			require.NoError(c, err)
			require.False(c, resp.IsError(), resp.RawText)
			require.Equal(c, want, strings.Contains(resp.RawText, "192.0.2.53/32"), resp.RawText)
		}, 15*time.Second, 100*time.Millisecond)
		t.Logf("receiver has 192.0.2.53/32: %t", want)
	}
	checkRoute(true)
	fail := HealthSignal{HardFail: true, Reason: "DNS unavailable"}
	loop.processSignal(ctx, fail)
	require.True(t, routes.IsAnnounced())
	loop.processSignal(ctx, fail)
	checkRoute(false)
	loop.processSignal(ctx, HealthSignal{})
	require.False(t, routes.IsAnnounced())
	loop.processSignal(ctx, HealthSignal{})
	checkRoute(true)
	loop.shutdown()
	checkRoute(false)
}
