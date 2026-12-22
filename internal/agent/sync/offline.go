package sync

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/miekg/dns"
)

var errVerifiedRollback = errors.New("previous zone restored and verified")

// SetVerifyRestoredSOA registers a live authoritative check after service rollback.
func (s *Syncer) SetVerifyRestoredSOA(fn func(context.Context, string, uint32) error) {
	s.verifyRestoredSOA = fn
}

func (s *Syncer) verifyRollback(ctx context.Context, zone string, rejectedSerial uint32) error {
	state := s.GetZoneState(zone)
	if state == nil || state.LastSync.IsZero() {
		return errors.New("no previously applied version")
	}
	if state.appliedSerial == rejectedSerial {
		return errors.New("SOA serial cannot distinguish the two versions")
	}
	content, err := s.fileMgr.ReadZoneFile(zone)
	if err != nil {
		return err
	}
	if sha256.Sum256([]byte(content)) != state.appliedDigest {
		return errors.New("restored file differs from previously applied version")
	}
	return s.verifyRestoredSOA(ctx, zone, state.appliedSerial)
}

// Parse only changed artifacts. A 304 must never extend the signature lifetime.
func earliestSignatureExpiry(zone, content string, now time.Time) (time.Time, error) {
	parser := dns.NewZoneParser(strings.NewReader(content), dns.Fqdn(zone), "")
	var earliest time.Time
	for rr, ok := parser.Next(); ok; rr, ok = parser.Next() {
		sig, ok := rr.(*dns.RRSIG)
		if !ok {
			continue
		}
		// RRSIG timestamps wrap every 2^32 seconds (RFC 4034 section 3.1.5).
		remaining := int32(sig.Expiration - uint32(now.Unix()))
		if remaining <= 0 {
			return time.Time{}, fmt.Errorf("expired RRSIG for %s", sig.Hdr.Name)
		}
		expiry := time.Unix(now.Unix()+int64(remaining), 0)
		if earliest.IsZero() || expiry.Before(earliest) {
			earliest = expiry
		}
	}
	return earliest, parser.Err()
}

// EligibleZones takes a single snapshot for all prefix decisions. Each zone
// checked successfully in SyncAll refreshes its own offline window.
func (s *Syncer) EligibleZones(now time.Time) map[string]bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	eligible := make(map[string]bool)
	if s.lastSuccess.IsZero() || s.config.MaxOfflineDuration <= 0 {
		return eligible
	}
	for name, state := range s.zoneStates {
		zone := model.NormalizeZoneName(name)
		ok := !state.lastReconciled.IsZero() && now.Before(state.lastReconciled.Add(s.config.MaxOfflineDuration)) &&
			(state.FailCount == 0 || state.verifiedRollback) &&
			(state.signatureExpiry.IsZero() || now.Before(state.signatureExpiry))
		if _, duplicate := eligible[zone]; duplicate {
			ok = false
		}
		eligible[zone] = ok
	}
	return eligible
}

// DataDeadline is the aggregate deadline for the default, shared routing policy.
func (s *Syncer) DataDeadline() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.config.MaxOfflineDuration == 0 || s.lastSuccess.IsZero() || len(s.zoneStates) == 0 {
		return time.Time{}
	}
	deadline := s.lastSuccess.Add(s.config.MaxOfflineDuration)
	if expiry := s.earliestExpiryLocked(); !expiry.IsZero() && expiry.Before(deadline) {
		return expiry
	}
	return deadline
}

// SignatureExpiry returns zero when no signature expiration is tracked.
func (s *Syncer) SignatureExpiry() time.Time {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.earliestExpiryLocked()
}

func (s *Syncer) earliestExpiryLocked() time.Time {
	var deadline time.Time
	for _, state := range s.zoneStates {
		if expiry := state.signatureExpiry; !expiry.IsZero() && (deadline.IsZero() || expiry.Before(deadline)) {
			deadline = expiry
		}
	}
	return deadline
}
