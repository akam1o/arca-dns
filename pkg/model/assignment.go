package model

import (
	"fmt"
)

const AssignmentDomain = "arca-dns/site-assignment/v1\x00"

// ZoneSelection explicitly accounts for both desired zones and removals.
type ZoneSelection struct {
	Zones  []string `json:"zones"`
	Remove []string `json:"remove"`
}

type SiteAssignment struct {
	ZoneSelection
	Site     string `json:"site"`
	Revision string `json:"revision"`
}

type NodeAssignment struct {
	SiteAssignment
	NodeID string `json:"node_id"`
	Nonce  string `json:"nonce"`
}

// Validate requires canonical names so aliases cannot appear on both lists.
func (s ZoneSelection) Validate() error {
	if s.Zones == nil || s.Remove == nil {
		return fmt.Errorf("zones and remove must both be arrays")
	}
	seen := make(map[string]bool)
	for _, names := range [][]string{s.Zones, s.Remove} {
		for _, name := range names {
			if NormalizeZoneName(name) != name || ValidateZoneName(name) != nil || seen[name] {
				return fmt.Errorf("invalid, noncanonical or duplicate zone %q", name)
			}
			seen[name] = true
		}
	}
	return nil
}

func (s ZoneSelection) Covered() map[string]bool {
	names := make(map[string]bool, len(s.Zones)+len(s.Remove))
	for _, name := range s.Zones {
		names[name] = true
	}
	for _, name := range s.Remove {
		names[name] = true
	}
	return names
}
