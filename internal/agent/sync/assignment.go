package sync

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"

	"github.com/akam1o/arca-dns/pkg/model"
)

func (c *Client) sitePlan(ctx context.Context) ([]ZoneInfo, *model.NodeAssignment, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	nonce := rand.Text()
	endpoint := c.baseURL + "/api/v1/nodes/" + url.PathEscape(c.config.NodeID) + "/assignment?nonce=" + nonce
	body, headers, err := c.getList(ctx, endpoint, true)
	if err != nil {
		return nil, nil, err
	}
	signed := append([]byte(model.AssignmentDomain), body...)
	if err := verifyArtifactSignature(signed, headers.Get(zoneSignatureHeader), headers.Get(zoneSignatureKeyIDHeader), c.signatureKey, c.signatureKeys); err != nil {
		return nil, nil, fmt.Errorf("verify assignment: %w", err)
	}
	var a model.NodeAssignment
	if json.Unmarshal(body, &a) != nil || a.NodeID != c.config.NodeID || a.Site != c.config.Site || a.Nonce != nonce || a.Revision == "" {
		return nil, nil, errors.New("invalid site assignment or request mismatch")
	}
	if err := a.Validate(); err != nil {
		return nil, nil, err
	}
	zones := make([]ZoneInfo, 0, len(a.Zones))
	for _, name := range a.Zones {
		zones = append(zones, ZoneInfo{Name: name})
	}
	return zones, &a, nil
}

// Check both the running inventory and the durable index before any mutation.
// A missing name is not an instruction to remove a zone.
func (s *Syncer) checkCoverage(a *model.NodeAssignment) (bool, error) {
	covered := a.Covered()
	remove := make(map[string]bool, len(a.Remove))
	for _, name := range a.Remove {
		remove[name] = true
	}
	pending := false
	managed, err := s.fileMgr.listManagedZones()
	if err != nil {
		return false, err
	}
	for _, z := range managed {
		name := model.NormalizeZoneName(z.ZoneName)
		if !covered[name] || z.SafeName != SafeZoneFilename(name) {
			return false, fmt.Errorf("unaccounted managed zone %s in assignment", z.ZoneName)
		}
		pending = pending || remove[name]
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for name := range s.zoneStates {
		canonical := model.NormalizeZoneName(name)
		if !covered[canonical] {
			return false, fmt.Errorf("assignment omits synchronized zone %s without explicit removal", name)
		}
		pending = pending || remove[canonical]
	}
	return pending, nil
}

func (s *Syncer) AssignmentRevision() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.assignmentRevision
}
