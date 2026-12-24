package bird

import (
	"context"
	"time"

	"github.com/akam1o/arca-dns/internal/maintenance"
	"go.uber.org/zap"
)

// RouteControl is shared by the FRR network and BIRD protocol drivers.
type RouteControl interface {
	AnnounceRoutesChanged(context.Context) (bool, error)
	WithdrawRoutesChanged(context.Context) (bool, error)
	ForceWithdrawRoutes(context.Context) error
	IsAnnounced() bool
	LastChangeTime() time.Time
}

// ControlLoop manages the BGP control loop, connecting health checks to route management.
type ControlLoop struct {
	maintenance  *Maintenance
	stateMachine *StateMachine
	routeManager RouteControl
	logger       *zap.Logger
}

// NewControlLoop creates a new control loop.
func NewControlLoop(
	stateMachine *StateMachine,
	routeManager RouteControl,
	logger *zap.Logger,
) *ControlLoop {
	return &ControlLoop{
		stateMachine: stateMachine,
		routeManager: routeManager,
		logger:       logger,
	}
}

// Run runs the control loop, processing health signals and managing routes.
// The signalChan should receive HealthSignal from the health engine.
func (cl *ControlLoop) Run(ctx context.Context, signalChan <-chan HealthSignal) error {
	cl.logger.Info("BGP control loop starting")

	// Initial state logging
	cl.logger.Info("Initial state",
		zap.String("state", string(cl.stateMachine.GetState())),
		zap.Bool("routes_announced", cl.routeManager.IsAnnounced()))

	for {
		select {
		case <-ctx.Done():
			cl.shutdown()
			return ctx.Err()

		case signal, ok := <-signalChan:
			if !ok {
				cl.logger.Info("Signal channel closed, stopping control loop")
				cl.shutdown()
				return nil
			}
			cl.processSignal(ctx, signal)
		}
	}
}

func (cl *ControlLoop) shutdown() {
	cl.logger.Info("BGP control loop stopping")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	changed, err := cl.routeManager.WithdrawRoutesChanged(shutdownCtx)
	if err != nil {
		cl.logger.Error("Failed to withdraw routes on shutdown", zap.Error(err))
		return
	}
	if changed {
		cl.logger.Info("Routes withdrawn successfully")
	}
}

// processSignal processes a health signal and takes appropriate route action.
func (cl *ControlLoop) processSignal(ctx context.Context, signal HealthSignal) {
	if m := cl.maintenance; m != nil {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.applied == "" || maintenance.Held(m.applied) || !signal.ObservedAt.After(m.released) {
			return
		}
	}
	// Process signal through state machine
	shouldAnnounce, shouldWithdraw := cl.stateMachine.ProcessSignal(signal)

	// Execute route action if needed
	if shouldAnnounce {
		changed, err := cl.routeManager.AnnounceRoutesChanged(ctx)
		if err != nil {
			cl.logger.Error("Failed to announce routes",
				zap.Error(err),
				zap.String("state", string(cl.stateMachine.GetState())))
		} else if changed {
			cl.logger.Info("Routes announced",
				zap.String("state", string(cl.stateMachine.GetState())),
				zap.String("reason", signal.Reason))
			cl.stateMachine.MarkRouteChanged()
		}
	}

	if shouldWithdraw {
		changed, err := cl.routeManager.WithdrawRoutesChanged(ctx)
		if err != nil {
			cl.logger.Error("Failed to withdraw routes",
				zap.Error(err),
				zap.String("state", string(cl.stateMachine.GetState())))
		} else if changed {
			cl.logger.Info("Routes withdrawn",
				zap.String("state", string(cl.stateMachine.GetState())),
				zap.String("reason", signal.Reason))
			cl.stateMachine.MarkRouteChanged()
		}
	}

	// Reconcile a healthy announced route on every signal even while the
	// state-machine debounce suppresses a transition. A restarted routing
	// daemon can lose its runtime configuration without changing DNS health.
	if !shouldAnnounce && !shouldWithdraw && cl.routeManager.IsAnnounced() {
		if state := cl.stateMachine.GetState(); state == StateHealthy || state == StateDegraded {
			changed, err := cl.routeManager.AnnounceRoutesChanged(ctx)
			if err != nil {
				cl.logger.Error("Failed to reconcile announced routes",
					zap.Error(err),
					zap.String("state", string(state)))
			} else if changed {
				cl.logger.Info("Routes announced",
					zap.String("state", string(state)),
					zap.String("reason", "reconciled after routing state change"))
				cl.stateMachine.MarkRouteChanged()
			}
		}
	}

	// Log current status
	if shouldAnnounce || shouldWithdraw {
		stats := cl.stateMachine.GetStats()
		cl.logger.Debug("State machine stats", zap.Any("stats", stats))
	}
}
