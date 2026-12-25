package routing

import (
	"context"
	"errors"
	"strings"
	"sync/atomic"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"go.uber.org/zap"
)

type prefixRoute struct {
	policy config.PrefixPolicy
	loop   *ControlLoop
}

// PrefixLoop controls dedicated routing entries while BGP sessions stay up.
type PrefixLoop struct {
	routes    []prefixRoute
	eligible  func(time.Time) map[string]bool
	completed atomic.Pointer[time.Time]
}

// LastCycle reports progress independently of DNS health or route state.
// Reading it must not wait for a stalled routing command or maintenance lock.
func (p *PrefixLoop) LastCycle() time.Time {
	if t := p.completed.Load(); t != nil {
		return *t
	}
	return time.Time{}
}

// NewManagedPrefixLoop creates one route controller per configured prefix.
func NewManagedPrefixLoop(ctx context.Context, policies []config.PrefixPolicy, thresholds config.StateMachineConfig, eligible func(time.Time) map[string]bool, logger *zap.Logger, makeRoute func(config.PrefixPolicy) (RouteControl, error)) (*PrefixLoop, error) {
	p := &PrefixLoop{eligible: eligible}
	for _, policy := range policies {
		manager, err := makeRoute(policy)
		if err != nil {
			return nil, err
		}
		log := logger.With(zap.String("prefix", policy.Prefix))
		sm := NewStateMachine(StateMachineConfig(thresholds), log)
		p.routes = append(p.routes, prefixRoute{policy, NewControlLoop(sm, manager, log)})
	}
	// A previous agent may have exited without withdrawing its routes.
	var errs []error
	for _, route := range p.routes {
		if err := route.loop.routeManager.ForceWithdrawRoutes(ctx); err != nil {
			errs = append(errs, err)
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return p, nil
}

func (p *PrefixLoop) processSignal(ctx context.Context, dns HealthSignal) {
	zones := p.eligible(time.Now())
	for _, route := range p.routes {
		signal := dns
		var missing []string
		for _, name := range route.policy.RequiredZones {
			if !zones[name] {
				missing = append(missing, name)
			}
		}
		if len(missing) > 0 {
			signal.HardFail = true
			signal.Reason = "required zones unavailable: " + strings.Join(missing, ", ")
		}
		route.loop.processSignal(ctx, signal)
	}
	now := time.Now()
	p.completed.Store(&now)
}

func (p *PrefixLoop) Run(ctx context.Context, signals <-chan HealthSignal) error {
	defer func() {
		for _, route := range p.routes {
			route.loop.shutdown()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case signal, ok := <-signals:
			if !ok {
				return nil
			}
			p.processSignal(ctx, signal)
		}
	}
}

func (p *PrefixLoop) Announcements() map[string]bool {
	result := make(map[string]bool, len(p.routes))
	for _, route := range p.routes {
		result[route.policy.Prefix] = route.loop.routeManager.IsAnnounced()
	}
	return result
}

// Unconfirmed prevents a stale cached announcement from passing a rollout
// check after a failed FRR command.
func (p *PrefixLoop) Unconfirmed() bool {
	for _, route := range p.routes {
		if r, ok := route.loop.routeManager.(interface{ Unconfirmed() bool }); ok && r.Unconfirmed() {
			return true
		}
	}
	return false
}

func (p *PrefixLoop) IsAnnounced() bool {
	for _, route := range p.routes {
		if !route.loop.routeManager.IsAnnounced() {
			return false
		}
	}
	return len(p.routes) > 0
}

func (p *PrefixLoop) LastChangeTime() time.Time {
	var latest time.Time
	for _, route := range p.routes {
		if ts := route.loop.routeManager.LastChangeTime(); ts.After(latest) {
			latest = ts
		}
	}
	return latest
}
