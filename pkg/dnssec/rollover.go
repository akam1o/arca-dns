package dnssec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

const (
	rolloverFileName = "rollover.json"

	RolloverPhasePrePublish = "pre_publish"
	RolloverPhaseActivate   = "activate"
	RolloverPhaseAwaitDS    = "await_ds"
	RolloverPhaseDoubleSign = "double_sign"
)

var (
	// ErrRolloverActive indicates that a zone already has an unfinished rollover.
	ErrRolloverActive = errors.New("DNSSEC rollover already active")
	// ErrNoRollover indicates that a zone has no active rollover.
	ErrNoRollover = errors.New("no active DNSSEC rollover")
)

// RolloverPolicy controls scheduled rollover timing.
type RolloverPolicy struct {
	PublishWait time.Duration
	RetireWait  time.Duration
	ZSKInterval time.Duration
	KSKInterval time.Duration
}

// RolloverState is the durable state of one active key rollover.
type RolloverState struct {
	Role           KeyRole   `json:"role"`
	Phase          string    `json:"phase"`
	OldTag         uint16    `json:"old_tag"`
	NewTag         uint16    `json:"new_tag"`
	StartedAt      time.Time `json:"started_at"`
	PhaseStartedAt time.Time `json:"phase_started_at"`
}

// RolloverRecord is stored per zone in rollover.json.
type RolloverRecord struct {
	Zone          string               `json:"zone"`
	Active        *RolloverState       `json:"active,omitempty"`
	LastCompleted map[string]time.Time `json:"last_completed,omitempty"`
	NeedsResign   bool                 `json:"needs_resign,omitempty"`
}

func (km *KeyManager) readRolloverLocked(zoneFQDN string) (RolloverRecord, error) {
	rec := RolloverRecord{Zone: zoneFQDN, LastCompleted: map[string]time.Time{}}
	zoneDir, err := km.getZoneDir(zoneFQDN)
	if err != nil {
		return rec, err
	}
	path := filepath.Join(zoneDir, rolloverFileName)
	data, err := readRegularKeyFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return rec, nil
		}
		return rec, fmt.Errorf("read rollover.json: %w", err)
	}
	if err := json.Unmarshal(data, &rec); err != nil {
		return RolloverRecord{}, fmt.Errorf("parse rollover.json: %w", err)
	}
	if rec.Zone != "" && rec.Zone != zoneFQDN {
		return RolloverRecord{}, fmt.Errorf("rollover.json zone mismatch: %q", rec.Zone)
	}
	rec.Zone = zoneFQDN
	if rec.LastCompleted == nil {
		rec.LastCompleted = map[string]time.Time{}
	}
	if rec.Active != nil {
		st := rec.Active
		if (st.Role != KeyRoleKSK && st.Role != KeyRoleZSK) || st.OldTag == 0 || st.NewTag == 0 || st.OldTag == st.NewTag ||
			st.Phase == "" || st.StartedAt.IsZero() || st.PhaseStartedAt.IsZero() {
			return RolloverRecord{}, errors.New("invalid rollover state")
		}
	}
	return rec, nil
}

func (km *KeyManager) writeRolloverLocked(rec RolloverRecord) error {
	zoneDir, err := km.getZoneDir(rec.Zone)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(zoneDir, 0700); err != nil {
		return fmt.Errorf("create zone directory: %w", err)
	}
	if rec.LastCompleted == nil {
		rec.LastCompleted = map[string]time.Time{}
	}
	data, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal rollover.json: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(zoneDir, rolloverFileName), data, 0600); err != nil {
		return fmt.Errorf("write rollover.json: %w", err)
	}
	return nil
}

func (km *KeyManager) ensureActiveKeysLocked(zoneFQDN string) (activeKeys, error) {
	active, err := km.readActiveKeys(zoneFQDN)
	if err != nil {
		return activeKeys{}, err
	}
	if active.ActiveKSKTag == 0 || active.ActiveZSKTag == 0 {
		if _, _, err := km.ensureZoneKeysLocked(zoneFQDN); err != nil {
			return activeKeys{}, err
		}
		active, err = km.readActiveKeys(zoneFQDN)
		if err != nil {
			return activeKeys{}, err
		}
	}
	if active.ActiveKSKTag == 0 || active.ActiveZSKTag == 0 {
		return activeKeys{}, errors.New("active DNSSEC keys unavailable")
	}
	return active, nil
}

func uniqueTags(tags ...uint16) []uint16 {
	out := make([]uint16, 0, len(tags))
	seen := map[uint16]bool{}
	for _, tag := range tags {
		if tag == 0 || seen[tag] {
			continue
		}
		seen[tag] = true
		out = append(out, tag)
	}
	return out
}

// SigningKeySetContext returns the active keys and any additional published
// keys for an in-progress rollover.
func (km *KeyManager) SigningKeySetContext(ctx context.Context, zone string) (*SigningKeySet, error) {
	var set *SigningKeySet
	err := km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		active, err := km.ensureActiveKeysLocked(zoneFQDN)
		if err != nil {
			return err
		}
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		kskTags := []uint16{active.ActiveKSKTag}
		zskTags := []uint16{active.ActiveZSKTag}
		if rec.Active != nil {
			switch rec.Active.Role {
			case KeyRoleZSK:
				zskTags = uniqueTags(rec.Active.OldTag, rec.Active.NewTag)
			case KeyRoleKSK:
				kskTags = uniqueTags(rec.Active.OldTag, rec.Active.NewTag)
			}
		}
		result := &SigningKeySet{ActiveKSKTag: active.ActiveKSKTag, ActiveZSKTag: active.ActiveZSKTag}
		for _, tag := range kskTags {
			kp, err := km.loadKeyByTag(zoneFQDN, KeyRoleKSK, tag)
			if err != nil {
				return fmt.Errorf("load published KSK %d: %w", tag, err)
			}
			result.KSKs = append(result.KSKs, kp)
		}
		for _, tag := range zskTags {
			kp, err := km.loadKeyByTag(zoneFQDN, KeyRoleZSK, tag)
			if err != nil {
				return fmt.Errorf("load published ZSK %d: %w", tag, err)
			}
			result.ZSKs = append(result.ZSKs, kp)
		}
		set = result
		return nil
	})
	return set, err
}

// LoadKeyByTagContext loads a specific key by role and tag.
func (km *KeyManager) LoadKeyByTagContext(ctx context.Context, zone string, role KeyRole, tag uint16) (*KeyPair, error) {
	var key *KeyPair
	err := km.withZoneKeyLock(ctx, zone, false, func(zoneFQDN string) error {
		var err error
		key, err = km.loadKeyByTag(zoneFQDN, role, tag)
		return err
	})
	return key, err
}

// RolloverStatusContext reads the rollover record for a zone.
func (km *KeyManager) RolloverStatusContext(ctx context.Context, zone string) (RolloverRecord, error) {
	var rec RolloverRecord
	err := km.withZoneKeyLock(ctx, zone, false, func(zoneFQDN string) error {
		var err error
		rec, err = km.readRolloverLocked(zoneFQDN)
		return err
	})
	return rec, err
}

// InitializeRolloverScheduleContext records a baseline completion time for
// roles that have no prior rollover record, so enabling the schedule does not
// immediately roll every existing zone.
func (km *KeyManager) InitializeRolloverScheduleContext(ctx context.Context, zone string, now time.Time) error {
	return km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		changed := false
		for _, role := range []KeyRole{KeyRoleZSK, KeyRoleKSK} {
			if _, ok := rec.LastCompleted[string(role)]; !ok {
				rec.LastCompleted[string(role)] = now.UTC()
				changed = true
			}
		}
		if !changed {
			return nil
		}
		return km.writeRolloverLocked(rec)
	})
}

// StartRolloverContext generates a new key for role and persists the
// pre-publish phase. The returned record has NeedsResign set.
func (km *KeyManager) StartRolloverContext(ctx context.Context, zone string, role KeyRole, now time.Time) (*RolloverState, error) {
	var state *RolloverState
	err := km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		active, err := km.ensureActiveKeysLocked(zoneFQDN)
		if err != nil {
			return err
		}
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		if rec.Active != nil {
			return ErrRolloverActive
		}
		var oldTag, newTag uint16
		switch role {
		case KeyRoleZSK:
			oldTag = active.ActiveZSKTag
			kp, err := km.generateKeyLocked(zoneFQDN, KeyRoleZSK, km.zskBits, dnskeyZSKFlags, false)
			if err != nil {
				return fmt.Errorf("generate new ZSK: %w", err)
			}
			newTag = kp.ID.KeyTag
		case KeyRoleKSK:
			oldTag = active.ActiveKSKTag
			kp, err := km.generateKeyLocked(zoneFQDN, KeyRoleKSK, km.kskBits, dnskeyKSKFlags, false)
			if err != nil {
				return fmt.Errorf("generate new KSK: %w", err)
			}
			newTag = kp.ID.KeyTag
		default:
			return fmt.Errorf("invalid rollover role: %s", role)
		}
		st := &RolloverState{
			Role:           role,
			Phase:          RolloverPhasePrePublish,
			OldTag:         oldTag,
			NewTag:         newTag,
			StartedAt:      now.UTC(),
			PhaseStartedAt: now.UTC(),
		}
		rec.Active = st
		rec.NeedsResign = true
		if err := km.writeRolloverLocked(rec); err != nil {
			return err
		}
		state = st
		return nil
	})
	return state, err
}

// SetRolloverPhaseContext advances an active rollover phase. When activateTag
// is non-zero, active.json is updated atomically in the same critical section.
func (km *KeyManager) SetRolloverPhaseContext(ctx context.Context, zone string, role KeyRole, fromPhase, toPhase string, now time.Time, activateTag uint16, needsResign bool) error {
	return km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		if rec.Active == nil {
			return ErrNoRollover
		}
		if rec.Active.Role != role || rec.Active.Phase != fromPhase {
			return fmt.Errorf("rollover is in phase %s/%s, expected %s/%s", rec.Active.Role, rec.Active.Phase, role, fromPhase)
		}
		if activateTag != 0 {
			active, err := km.readActiveKeys(zoneFQDN)
			if err != nil {
				return err
			}
			active.Algorithm = km.algorithm
			switch role {
			case KeyRoleKSK:
				active.ActiveKSKTag = activateTag
			case KeyRoleZSK:
				active.ActiveZSKTag = activateTag
			default:
				return fmt.Errorf("invalid rollover role: %s", role)
			}
			if err := km.writeActiveKeys(zoneFQDN, active); err != nil {
				return err
			}
		}
		rec.Active.Phase = toPhase
		rec.Active.PhaseStartedAt = now.UTC()
		rec.NeedsResign = needsResign
		return km.writeRolloverLocked(rec)
	})
}

// ConfirmRolloverDSContext advances a KSK rollover from await_ds to double_sign.
func (km *KeyManager) ConfirmRolloverDSContext(ctx context.Context, zone string, now time.Time) error {
	return km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		if rec.Active == nil {
			return ErrNoRollover
		}
		if rec.Active.Role != KeyRoleKSK || rec.Active.Phase != RolloverPhaseAwaitDS {
			return fmt.Errorf("rollover is in phase %s/%s, expected KSK/%s", rec.Active.Role, rec.Active.Phase, RolloverPhaseAwaitDS)
		}
		rec.Active.Phase = RolloverPhaseDoubleSign
		rec.Active.PhaseStartedAt = now.UTC()
		return km.writeRolloverLocked(rec)
	})
}

// CompleteRolloverContext activates the new key, clears the active rollover
// and marks the zone for one final re-sign with only the new key set.
func (km *KeyManager) CompleteRolloverContext(ctx context.Context, zone string, role KeyRole, now time.Time) error {
	return km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		if rec.Active == nil {
			return ErrNoRollover
		}
		if rec.Active.Role != role {
			return fmt.Errorf("rollover role %s, expected %s", rec.Active.Role, role)
		}
		active, err := km.readActiveKeys(zoneFQDN)
		if err != nil {
			return err
		}
		active.Algorithm = km.algorithm
		switch role {
		case KeyRoleKSK:
			active.ActiveKSKTag = rec.Active.NewTag
		case KeyRoleZSK:
			active.ActiveZSKTag = rec.Active.NewTag
		default:
			return fmt.Errorf("invalid rollover role: %s", role)
		}
		if err := km.writeActiveKeys(zoneFQDN, active); err != nil {
			return err
		}
		rec.Active = nil
		rec.NeedsResign = true
		rec.LastCompleted[string(role)] = now.UTC()
		return km.writeRolloverLocked(rec)
	})
}

// ClearRolloverNeedsResignContext clears the recovery flag after the zone has
// been re-signed with the current published key set.
func (km *KeyManager) ClearRolloverNeedsResignContext(ctx context.Context, zone string) error {
	return km.withZoneKeyLock(ctx, zone, true, func(zoneFQDN string) error {
		rec, err := km.readRolloverLocked(zoneFQDN)
		if err != nil {
			return err
		}
		if !rec.NeedsResign {
			return nil
		}
		rec.NeedsResign = false
		return km.writeRolloverLocked(rec)
	})
}
