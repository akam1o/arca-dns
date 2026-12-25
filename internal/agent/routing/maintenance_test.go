package routing

import (
	"errors"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/internal/maintenance"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestMaintenanceGatesEveryPrefix(t *testing.T) {
	ctx := t.Context()
	dir := t.TempDir()
	routes := []*fakeRouteControl{{changed: true}, {changed: true}}
	p := &PrefixLoop{eligible: func(time.Time) map[string]bool { return nil }}
	for _, route := range routes {
		sm := NewStateMachine(StateMachineConfig{FailureThreshold: 3, RecoveryThreshold: 2}, zap.NewNop())
		p.routes = append(p.routes, prefixRoute{loop: NewControlLoop(sm, route, zap.NewNop())})
	}
	m, err := AttachMaintenance(ctx, p, dir, "n")
	require.NoError(t, err)
	require.Equal(t, 1, routes[0].forceWithdraws)
	require.Equal(t, 1, routes[1].forceWithdraws)
	healthy := func() { p.processSignal(ctx, HealthSignal{ObservedAt: time.Now().Add(time.Second)}) }
	require.True(t, p.LastCycle().IsZero())
	healthy()
	require.False(t, p.LastCycle().IsZero(), "maintenance must not suppress liveness")
	healthy()
	require.False(t, p.IsAnnounced())
	require.NoError(t, m.Apply(ctx, maintenance.New("n", false)))
	healthy()
	healthy()
	require.True(t, p.IsAnnounced())
	routes[0].forceErr = errors.New("socket")
	hold := maintenance.New("n", true)
	require.Error(t, m.Apply(ctx, hold))
	require.Empty(t, m.Applied())
	require.Equal(t, 2, routes[1].forceWithdraws)
	routes[0].forceErr = nil
	require.NoError(t, m.Apply(ctx, hold))
	require.Equal(t, hold, m.Applied())
	m, err = AttachMaintenance(ctx, p, dir, "n")
	require.NoError(t, err)
	require.Equal(t, hold, m.Applied())
	require.Error(t, m.Apply(ctx, maintenance.New("other", false)))
	require.Error(t, m.Apply(ctx, ""))
	healthy()
	healthy()
	require.False(t, p.IsAnnounced())
	old := HealthSignal{ObservedAt: time.Now().Add(-time.Minute)}
	require.NoError(t, m.Apply(ctx, maintenance.New("n", false)))
	p.processSignal(ctx, old)
	p.processSignal(ctx, old)
	healthy()
	require.False(t, p.IsAnnounced())
	p.completed.Store(nil)
	p.processSignal(ctx, HealthSignal{ObservedAt: time.Now().Add(time.Second), HardFail: true})
	require.False(t, p.LastCycle().IsZero(), "completed unhealthy checks still count")
	healthy()
	require.False(t, p.IsAnnounced())
	healthy()
	require.True(t, p.IsAnnounced())
}
