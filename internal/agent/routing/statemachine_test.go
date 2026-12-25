package routing

import (
	"context"
	"testing"
	"time"

	"go.uber.org/zap"
)

func TestStateMachine_ProcessSignal_HardFailBeforeThresholdDoesNotAnnounce(t *testing.T) {
	sm := NewStateMachine(StateMachineConfig{FailureThreshold: 3, RecoveryThreshold: 2}, zap.NewNop())
	shouldAnnounce, shouldWithdraw := sm.ProcessSignal(HealthSignal{HardFail: true, Reason: "sync unhealthy"})
	if shouldAnnounce || shouldWithdraw {
		t.Fatalf("expected no route change before threshold, got announce=%v withdraw=%v", shouldAnnounce, shouldWithdraw)
	}
	if got := sm.GetState(); got != StateHealthy {
		t.Fatalf("expected state healthy, got %s", got)
	}
}

func TestStateMachine_ProcessSignal_HardFailAtThresholdWithdraws(t *testing.T) {
	sm := NewStateMachine(StateMachineConfig{FailureThreshold: 3, RecoveryThreshold: 2}, zap.NewNop())
	for i := 0; i < 2; i++ {
		if a, w := sm.ProcessSignal(HealthSignal{HardFail: true}); a || w {
			t.Fatalf("failure %d before threshold returned announce=%v withdraw=%v", i+1, a, w)
		}
	}
	shouldAnnounce, shouldWithdraw := sm.ProcessSignal(HealthSignal{HardFail: true})
	if shouldAnnounce || !shouldWithdraw {
		t.Fatalf("threshold failure returned announce=%v withdraw=%v", shouldAnnounce, shouldWithdraw)
	}
	if got := sm.GetState(); got != StateUnhealthy {
		t.Fatalf("expected unhealthy, got %s", got)
	}
}

func TestStateMachine_ProcessSignal_SuccessStillAnnouncesFromHealthy(t *testing.T) {
	sm := NewStateMachine(StateMachineConfig{FailureThreshold: 3, RecoveryThreshold: 2}, zap.NewNop())
	shouldAnnounce, shouldWithdraw := sm.ProcessSignal(HealthSignal{Reason: "healthy"})
	if !shouldAnnounce || shouldWithdraw {
		t.Fatalf("healthy signal returned announce=%v withdraw=%v", shouldAnnounce, shouldWithdraw)
	}
}

type fakeRouteControl struct {
	announced      bool
	announces      int
	withdraws      int
	forceWithdraws int
	changed        bool
	lastChange     time.Time
	forceErr       error
}

func (r *fakeRouteControl) AnnounceRoutesChanged(context.Context) (bool, error) {
	r.announces++
	if r.changed {
		r.announced = true
	}
	return r.changed, nil
}
func (r *fakeRouteControl) WithdrawRoutesChanged(context.Context) (bool, error) {
	r.withdraws++
	r.announced = false
	return true, nil
}
func (r *fakeRouteControl) ForceWithdrawRoutes(context.Context) error {
	r.forceWithdraws++
	r.announced = false
	return r.forceErr
}
func (r *fakeRouteControl) IsAnnounced() bool         { return r.announced }
func (r *fakeRouteControl) LastChangeTime() time.Time { return r.lastChange }

func TestControlLoop_ReconcilesAnnouncedRouteDuringDebounce(t *testing.T) {
	routes := &fakeRouteControl{announced: true, changed: true}
	stateMachine := NewStateMachine(StateMachineConfig{FailureThreshold: 1, RecoveryThreshold: 1, MinStateDuration: time.Hour}, zap.NewNop())
	controlLoop := NewControlLoop(stateMachine, routes, zap.NewNop())
	stateMachine.MarkRouteChanged()
	controlLoop.processSignal(context.Background(), HealthSignal{Reason: "healthy"})
	if routes.announces != 1 || routes.withdraws != 0 {
		t.Fatalf("announces=%d withdraws=%d, want 1/0", routes.announces, routes.withdraws)
	}
}

func TestControlLoop_WithdrawsWhenSignalChannelCloses(t *testing.T) {
	routes := &fakeRouteControl{announced: true}
	stateMachine := NewStateMachine(StateMachineConfig{FailureThreshold: 1, RecoveryThreshold: 1}, zap.NewNop())
	controlLoop := NewControlLoop(stateMachine, routes, zap.NewNop())
	signalChan := make(chan HealthSignal)
	close(signalChan)
	if err := controlLoop.Run(context.Background(), signalChan); err != nil {
		t.Fatalf("control loop returned error: %v", err)
	}
	if routes.withdraws != 1 || routes.IsAnnounced() {
		t.Fatalf("withdraws=%d announced=%v, want withdrawn", routes.withdraws, routes.IsAnnounced())
	}
}
