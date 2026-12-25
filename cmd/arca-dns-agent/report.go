package main

import (
	"github.com/akam1o/arca-dns/internal/agent/health"
	"github.com/akam1o/arca-dns/internal/agent/routing"
	zonesync "github.com/akam1o/arca-dns/internal/agent/sync"
	"github.com/akam1o/arca-dns/pkg/model"
)

func nodeReport(s *zonesync.Syncer, status *health.HealthStatus, routes routeStatus, control string) model.NodeReport {
	r := model.NodeReport{
		AssignmentRevision: s.AssignmentRevision(),
		Version:            version, LastCheck: status.LastCheck, DNSHealthy: status.DNSHealthy,
		LastSync: s.GetLastSuccessTime(), SyncStale: s.IsStale(), OfflineRestored: s.Restored(),
		FailedZones: s.FailedZoneCount(), BGPControl: control,
	}
	r.ZoneCount, r.Serials = s.ReportSerials()
	if check, ok := status.Checks[health.CheckTypeData]; ok {
		r.DataValid = &check.Success
		r.DataDeadline = s.DataDeadline()
	}
	if routes != nil {
		announced := routes.IsAnnounced()
		r.Announced = &announced
	}
	if prefixes, ok := routes.(*routing.PrefixLoop); ok {
		if p := prefixes.Announcements(); len(p) <= model.MaxReportEntries {
			r.Prefixes = p
		}
	}
	return r
}
