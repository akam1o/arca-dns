package routing

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/akam1o/arca-dns/internal/maintenance"
)

// Maintenance serializes operator instructions with health-driven routing commands.
type Maintenance struct {
	mu       sync.Mutex
	loops    []*ControlLoop
	dir, id  string
	applied  string
	released time.Time
}

// AttachMaintenance must run before the health loop starts. Missing or invalid
// local state cannot authorize an announcement.
func AttachMaintenance(ctx context.Context, loop any, dir, id string) (*Maintenance, error) {
	m := &Maintenance{dir: dir, id: id}
	switch l := loop.(type) {
	case *ControlLoop:
		m.loops = []*ControlLoop{l}
	case *PrefixLoop:
		for _, r := range l.routes {
			m.loops = append(m.loops, r.loop)
		}
	}
	if len(m.loops) == 0 {
		return nil, errors.New("maintenance requires active routing control")
	}
	for _, l := range m.loops {
		l.maintenance = m
	}
	if err := m.withdraw(ctx); err != nil {
		return nil, err
	}
	policy, err := maintenance.Read(dir, id)
	if err != nil {
		return nil, err
	}
	m.applied = policy
	m.released = time.Now()
	return m, nil
}

func (m *Maintenance) withdraw(ctx context.Context) error {
	var errs []error
	for _, l := range m.loops {
		if err := l.routeManager.ForceWithdrawRoutes(ctx); err != nil {
			errs = append(errs, err)
		}
		l.stateMachine.resetForMaintenance()
	}
	return errors.Join(errs...)
}

func (m *Maintenance) Applied() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.applied
}

func (m *Maintenance) Apply(ctx context.Context, policy string) error {
	if !maintenance.Valid(m.id, policy) {
		return errors.New("missing or invalid controller maintenance policy")
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if policy == m.applied {
		return nil
	}
	m.applied = ""
	if maintenance.Held(policy) {
		// Persist a hold even if routing control is temporarily unreachable. Retry unacknowledged
		// withdrawals on the next report, without permitting health-driven enables.
		err := maintenance.Write(m.dir, m.id, policy)
		if err = errors.Join(err, m.withdraw(ctx)); err != nil {
			return err
		}
	} else {
		if err := maintenance.Write(m.dir, m.id, policy); err != nil {
			return err
		}
		m.released = time.Now()
	}
	m.applied = policy
	return nil
}

func (sm *StateMachine) resetForMaintenance() {
	sm.mu.Lock()
	defer sm.mu.Unlock()
	sm.state = StateUnhealthy
	sm.consecutiveOKs, sm.consecutiveFails = 0, 0
	sm.lastTransition = time.Now()
}
