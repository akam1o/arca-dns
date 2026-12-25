package service

import (
	"context"
	"fmt"
	"time"

	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/dnssec"
	"go.uber.org/zap"
)

// SetRolloverPolicy enables or disables scheduled DNSSEC key rollover.
func (s *SigningService) SetRolloverPolicy(enabled bool, policy dnssec.RolloverPolicy) {
	if s == nil {
		return
	}
	s.rolloverEnabled = enabled
	s.rolloverPolicy = policy
}

// ProcessRollovers advances active rollover state machines and starts scheduled
// rollovers. It is called by the leader-elected scheduler.
func (s *SigningService) ProcessRollovers(ctx context.Context) error {
	if s == nil || s.keyManager == nil || !s.rolloverEnabled {
		return nil
	}
	zones, err := s.store.ListZones(ctx, backend.ListOptions{})
	if err != nil {
		return fmt.Errorf("list zones for rollover: %w", err)
	}
	now := time.Now().UTC()
	for _, zone := range zones {
		if zone.DNSSEC == nil || !zone.DNSSEC.Enabled {
			continue
		}
		if err := s.processZoneRollover(ctx, zone.Name, now); err != nil {
			s.logger.Error("DNSSEC rollover processing failed",
				zap.String("zone", zone.Name),
				zap.Error(err))
		}
	}
	return nil
}

func (s *SigningService) processZoneRollover(ctx context.Context, zoneName string, now time.Time) error {
	lock, err := s.acquireZoneLock(ctx, zoneName)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	rec, err := s.keyManager.RolloverStatusContext(ctx, zoneName)
	if err != nil {
		return err
	}
	if _, ok := rec.LastCompleted[string(dnssec.KeyRoleZSK)]; !ok {
		if err := s.keyManager.InitializeRolloverScheduleContext(ctx, zoneName, now); err != nil {
			return err
		}
		rec, err = s.keyManager.RolloverStatusContext(ctx, zoneName)
		if err != nil {
			return err
		}
	}
	if rec.NeedsResign {
		if err := s.reconcileRolloverResign(ctx, zoneName); err != nil {
			return err
		}
	}
	if rec.Active == nil {
		return s.maybeStartRollover(ctx, zoneName, rec, now)
	}
	return s.advanceRollover(ctx, zoneName, rec.Active, now)
}

func (s *SigningService) reconcileRolloverResign(ctx context.Context, zoneName string) error {
	zone, err := s.store.GetZone(ctx, zoneName)
	if err != nil {
		return fmt.Errorf("load zone for rollover re-sign: %w", err)
	}
	if zone.DNSSEC == nil || !zone.DNSSEC.Enabled {
		return fmt.Errorf("DNSSEC disabled for zone %s", zoneName)
	}
	if _, err := s.resignAndStoreZoneLocked(ctx, zone); err != nil {
		return fmt.Errorf("re-sign zone for rollover: %w", err)
	}
	if err := s.keyManager.ClearRolloverNeedsResignContext(ctx, zoneName); err != nil {
		return fmt.Errorf("clear rollover recovery flag: %w", err)
	}
	s.logger.Info("DNSSEC rollover re-signed zone", zap.String("zone", zoneName))
	return nil
}

func (s *SigningService) maybeStartRollover(ctx context.Context, zoneName string, rec dnssec.RolloverRecord, now time.Time) error {
	start := func(role dnssec.KeyRole, interval time.Duration, last time.Time) (bool, error) {
		if interval <= 0 || last.IsZero() || now.Sub(last) < interval {
			return false, nil
		}
		state, err := s.keyManager.StartRolloverContext(ctx, zoneName, role, now)
		if err != nil {
			return false, err
		}
		s.logger.Info("Started DNSSEC key rollover",
			zap.String("zone", zoneName),
			zap.String("role", string(role)),
			zap.Uint16("old_tag", state.OldTag),
			zap.Uint16("new_tag", state.NewTag))
		if err := s.reconcileRolloverResign(ctx, zoneName); err != nil {
			return true, err
		}
		return true, nil
	}
	if started, err := start(dnssec.KeyRoleZSK, s.rolloverPolicy.ZSKInterval, rec.LastCompleted[string(dnssec.KeyRoleZSK)]); started || err != nil {
		return err
	}
	_, err := start(dnssec.KeyRoleKSK, s.rolloverPolicy.KSKInterval, rec.LastCompleted[string(dnssec.KeyRoleKSK)])
	return err
}

func (s *SigningService) advanceRollover(ctx context.Context, zoneName string, st *dnssec.RolloverState, now time.Time) error {
	switch st.Role {
	case dnssec.KeyRoleZSK:
		switch st.Phase {
		case dnssec.RolloverPhasePrePublish:
			if now.Before(st.PhaseStartedAt.Add(s.rolloverPolicy.PublishWait)) {
				return nil
			}
			if err := s.keyManager.SetRolloverPhaseContext(ctx, zoneName, dnssec.KeyRoleZSK,
				dnssec.RolloverPhasePrePublish, dnssec.RolloverPhaseActivate, now, st.NewTag, true); err != nil {
				return err
			}
			s.logger.Info("Activated new DNSSEC ZSK", zap.String("zone", zoneName), zap.Uint16("new_tag", st.NewTag))
			return s.reconcileRolloverResign(ctx, zoneName)
		case dnssec.RolloverPhaseActivate:
			if now.Before(st.PhaseStartedAt.Add(s.rolloverPolicy.RetireWait)) {
				return nil
			}
			if err := s.keyManager.CompleteRolloverContext(ctx, zoneName, dnssec.KeyRoleZSK, now); err != nil {
				return err
			}
			if err := s.reconcileRolloverResign(ctx, zoneName); err != nil {
				return err
			}
			if _, err := s.keyManager.RemoveOldKeysContext(ctx, zoneName); err != nil {
				s.logger.Warn("Failed to clean old DNSSEC keys after ZSK rollover",
					zap.String("zone", zoneName), zap.Error(err))
			}
			s.logger.Info("Completed DNSSEC ZSK rollover", zap.String("zone", zoneName), zap.Uint16("new_tag", st.NewTag))
			return nil
		default:
			return fmt.Errorf("unknown ZSK rollover phase %q", st.Phase)
		}
	case dnssec.KeyRoleKSK:
		switch st.Phase {
		case dnssec.RolloverPhasePrePublish:
			if now.Before(st.PhaseStartedAt.Add(s.rolloverPolicy.PublishWait)) {
				return nil
			}
			if err := s.keyManager.SetRolloverPhaseContext(ctx, zoneName, dnssec.KeyRoleKSK,
				dnssec.RolloverPhasePrePublish, dnssec.RolloverPhaseAwaitDS, now, 0, false); err != nil {
				return err
			}
			s.logger.Info("KSK rollover is awaiting parent DS publication",
				zap.String("zone", zoneName), zap.Uint16("new_tag", st.NewTag))
			return nil
		case dnssec.RolloverPhaseAwaitDS:
			return nil
		case dnssec.RolloverPhaseDoubleSign:
			if now.Before(st.PhaseStartedAt.Add(s.rolloverPolicy.RetireWait)) {
				return nil
			}
			if err := s.keyManager.CompleteRolloverContext(ctx, zoneName, dnssec.KeyRoleKSK, now); err != nil {
				return err
			}
			if err := s.reconcileRolloverResign(ctx, zoneName); err != nil {
				return err
			}
			if _, err := s.keyManager.RemoveOldKeysContext(ctx, zoneName); err != nil {
				s.logger.Warn("Failed to clean old DNSSEC keys after KSK rollover",
					zap.String("zone", zoneName), zap.Error(err))
			}
			s.logger.Info("Completed DNSSEC KSK rollover", zap.String("zone", zoneName), zap.Uint16("new_tag", st.NewTag))
			return nil
		default:
			return fmt.Errorf("unknown KSK rollover phase %q", st.Phase)
		}
	default:
		return fmt.Errorf("unknown rollover role %q", st.Role)
	}
}
