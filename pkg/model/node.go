package model

import "time"

// NodeReport is an agent observation. The controller owns identity and receipt time.
type NodeReport struct {
	AssignmentRevision string            `json:"assignment_revision,omitempty"`
	AppliedPolicy      string            `json:"applied_policy,omitempty"`
	Version            string            `json:"version"`
	LastCheck          time.Time         `json:"last_health_check"`
	LastSync           time.Time         `json:"last_sync"`
	SyncStale          bool              `json:"is_stale"`
	OfflineRestored    bool              `json:"offline_restored"`
	DNSHealthy         bool              `json:"dns_healthy"`
	DataValid          *bool             `json:"data_valid"`
	DataDeadline       time.Time         `json:"data_deadline"`
	ZoneCount          int               `json:"zone_count"`
	FailedZones        int               `json:"failed_zones"`
	Serials            map[string]uint32 `json:"soa_serials,omitempty"`
	BGPControl         string            `json:"bgp_control_status"`
	Announced          *bool             `json:"bgp_announced"`
	Prefixes           map[string]bool   `json:"bgp_prefixes,omitempty"`
}

// MaxReportEntries bounds each optional detail map. Larger inventories send totals only.
const MaxReportEntries = 128
