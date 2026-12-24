package sync

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/akam1o/arca-dns/pkg/model"
	"go.uber.org/zap"
)

// Keep the checkpoint separate from the file ownership index. The latter is
// updated on individual writes and cannot attest to a complete reconciliation.
const checkpointFile = ".arca-dns-checkpoint.json"
const checkpointDomain = "arca-dns/agent-checkpoint/v1\x00"

type checkpointZone struct {
	Name, Version, Signature, KeyID string
	Checked                         time.Time
	Serial                          uint32
	Digest                          [sha256.Size]byte
}

type checkpoint struct {
	Site, NodeID, AssignmentRevision string
	Controller                       string
	Synced                           time.Time
	OfflineLimit                     time.Duration
	Zones                            []checkpointZone
}

type checkpointEnvelope struct {
	Payload          json.RawMessage
	KeyID, Signature string
}

// Restored reports whether the last full reconciliation was loaded from disk.
func (s *Syncer) Restored() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.restored
}

func (s *Syncer) sameZoneSet(names map[string]struct{}) bool {
	managed, err := s.fileMgr.readManagedZones()
	if err != nil || len(names) != len(managed) {
		return false
	}
	for name := range names {
		if managed[SafeZoneFilename(name)] != model.NormalizeZoneName(name) {
			return false
		}
	}
	return true
}

func (s *Syncer) invalidateCheckpoint() error {
	dir := s.fileMgr.zoneDir
	if err := s.fileMgr.validateZoneDirectoryIfExists(); err != nil {
		return err
	}
	if err := os.Remove(filepath.Join(dir, checkpointFile)); err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("invalidate offline checkpoint: %w", err)
	}
	return s.fileMgr.fsyncDir(dir)
}

// saveCheckpoint runs under reconcileMu after all writes and service hooks succeed.
func (s *Syncer) saveCheckpoint() error {
	states := s.GetAllZoneStates()
	if len(states) == 0 {
		return s.invalidateCheckpoint()
	}
	cp := checkpoint{Controller: s.client.baseURL, Synced: s.GetLastSuccessTime(), OfflineLimit: s.config.MaxOfflineDuration}
	if s.client.config.Site != "" {
		cp.Site, cp.NodeID, cp.AssignmentRevision = s.client.config.Site, s.client.config.NodeID, s.AssignmentRevision()
	}
	for name, state := range states {
		cp.Zones = append(cp.Zones, checkpointZone{
			Name: name, Version: state.Version, Signature: state.signature, KeyID: state.keyID,
			Checked: state.lastReconciled, Serial: state.appliedSerial, Digest: state.appliedDigest,
		})
	}
	sort.Slice(cp.Zones, func(i, j int) bool { return cp.Zones[i].Name < cp.Zones[j].Name })
	payload, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	keyID := cp.Zones[0].KeyID
	key, err := artifactSignatureVerificationKey(keyID, s.client.signatureKey, s.client.signatureKeys)
	if err != nil {
		return err
	}
	data, err := json.Marshal(checkpointEnvelope{
		Payload: payload, KeyID: keyID, Signature: artifactSignature(append([]byte(checkpointDomain), payload...), key),
	})
	if err != nil {
		return err
	}
	if int64(len(data)) > maxSyncFileSize {
		return errors.New("checkpoint exceeds size limit")
	}
	dir := s.fileMgr.zoneDir
	if s.fileMgr.minFreeBytes > 0 {
		if err := s.fileMgr.checkDiskSpace(s.fileMgr.minFreeBytes); err != nil {
			return err
		}
	}
	tmp, err := writeTempFileSync(dir, checkpointFile+".*.tmp", data, 0600)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, checkpointFile)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return s.fileMgr.fsyncDir(dir)
}

func (s *Syncer) loadCheckpoint(now time.Time) (*checkpoint, error) {
	if err := s.fileMgr.validateZoneDirectoryIfExists(); err != nil {
		return nil, err
	}
	data, _, err := readRegularSyncFile(filepath.Join(s.fileMgr.zoneDir, checkpointFile), "offline checkpoint")
	if err != nil {
		return nil, err
	}
	var envelope checkpointEnvelope
	if err := json.Unmarshal(data, &envelope); err != nil {
		return nil, err
	}
	signed := append([]byte(checkpointDomain), envelope.Payload...)
	if err := verifyArtifactSignature(signed, envelope.Signature, envelope.KeyID, s.client.signatureKey, s.client.signatureKeys); err != nil {
		return nil, err
	}
	var cp checkpoint
	if err := json.Unmarshal(envelope.Payload, &cp); err != nil {
		return nil, err
	}
	if cp.Site != s.client.config.Site || (cp.Site != "" && (cp.NodeID != s.client.config.NodeID || cp.AssignmentRevision == "")) {
		return nil, errors.New("checkpoint assignment identity mismatch")
	}
	if cp.Controller != s.client.baseURL || len(cp.Zones) == 0 || cp.OfflineLimit < s.config.MaxOfflineDuration {
		return nil, errors.New("checkpoint does not match controller, zone set or offline limit")
	}
	if cp.Synced.After(now) || !now.Before(cp.Synced.Add(s.config.MaxOfflineDuration)) {
		return nil, errors.New("checkpoint is expired or in the future")
	}
	names := make(map[string]struct{}, len(cp.Zones))
	for _, z := range cp.Zones {
		if _, err := validateControllerZoneName(z.Name); err != nil {
			return nil, err
		}
		names[z.Name] = struct{}{}
	}
	if len(names) != len(cp.Zones) || !s.sameZoneSet(names) {
		return nil, errors.New("checkpoint and managed zone index disagree")
	}
	return &cp, nil
}

// restoreCheckpoint runs only if the controller list is unavailable before
// initial sync. Do not publish partial state or select an older backup.
func (s *Syncer) restoreCheckpoint(ctx context.Context) error {
	if s.validateZoneFile == nil || s.onZoneApplied == nil || s.verifyRestoredSOA == nil {
		return errors.New("offline restore requires zone validation, reload and SOA checks")
	}
	now := time.Now()
	cp, err := s.loadCheckpoint(now)
	if err != nil {
		return err
	}
	states := make(map[string]*ZoneSyncState, len(cp.Zones))
	for _, z := range cp.Zones {
		if z.Checked.After(cp.Synced) || !now.Before(z.Checked.Add(s.config.MaxOfflineDuration)) {
			return fmt.Errorf("invalid offline timestamp for %s", z.Name)
		}
		body, err := s.fileMgr.ReadZoneFile(z.Name)
		if err != nil {
			return err
		}
		if sha256.Sum256([]byte(body)) != z.Digest {
			return fmt.Errorf("checkpoint checksum mismatch for %s", z.Name)
		}
		if err := verifyArtifactSignature([]byte(body), z.Signature, z.KeyID, s.client.signatureKey, s.client.signatureKeys); err != nil {
			return fmt.Errorf("verify %s: %w", z.Name, err)
		}
		expiry, err := earliestSignatureExpiry(z.Name, body, now)
		if err != nil {
			return err
		}
		if err := s.validateZoneFile(ctx, z.Name, s.fileMgr.GetZonePath(z.Name)); err != nil {
			return err
		}
		states[z.Name] = &ZoneSyncState{
			ZoneName: z.Name, Version: z.Version, LastSync: z.Checked, LastAttempt: z.Checked,
			lastReconciled: z.Checked, signatureExpiry: expiry, appliedDigest: z.Digest,
			appliedSerial: z.Serial, signature: z.Signature, keyID: z.KeyID,
		}
	}
	for _, z := range cp.Zones {
		if err := s.onZoneApplied(ctx, z.Name); err != nil {
			return fmt.Errorf("reload %s: %w", z.Name, err)
		}
	}
	for _, z := range cp.Zones {
		if err := s.verifyRestoredSOA(ctx, z.Name, z.Serial); err != nil {
			return fmt.Errorf("check restored SOA for %s: %w", z.Name, err)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// Reloading a large set may have consumed the remaining offline window.
	now = time.Now()
	for _, state := range states {
		if !now.Before(state.lastReconciled.Add(s.config.MaxOfflineDuration)) ||
			(!state.signatureExpiry.IsZero() && !now.Before(state.signatureExpiry)) {
			return fmt.Errorf("zone expired during recovery: %s", state.ZoneName)
		}
	}
	s.mu.Lock()
	s.zoneStates, s.lastSuccess, s.restored = states, cp.Synced, true
	s.assignmentRevision = cp.AssignmentRevision
	s.mu.Unlock()
	s.logger.Info("Restored verified offline checkpoint", zap.Int("zones", len(states)), zap.Time("last_sync", cp.Synced))
	return nil
}
