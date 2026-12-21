package sync

import (
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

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

// DataDeadline is the first time the offline routing policy disallows advertising.
// All zones on this agent currently share one BIRD routing decision.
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
