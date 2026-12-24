package metrics

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/stretchr/testify/require"
)

func TestHistogramCloneIndependence(t *testing.T) {
	h := NewHistogram([]float64{0.1, 1})
	h.Observe(0.05)

	clone := h.Clone()
	h.Observe(0.5)

	if clone.count != 1 {
		t.Fatalf("clone count changed after original observe: got %d, want 1", clone.count)
	}
	if clone.counts[0] != 1 || clone.counts[1] != 0 {
		t.Fatalf("clone bucket counts changed after original observe: got %v", clone.counts)
	}
}

func TestControllerMetricsRenderConcurrentSigningObserve(t *testing.T) {
	metrics := NewControllerMetrics()
	metrics.ObserveSigningDuration("success", 0.01)

	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				metrics.ObserveSigningDuration("success", 0.01)
			}
		}
	}()

	for i := 0; i < 1000; i++ {
		_ = metrics.Render(0)
	}

	close(done)
	wg.Wait()
}

func TestControllerMetricsRenderEscapesPrometheusLabels(t *testing.T) {
	metrics := NewControllerMetrics()
	metrics.apiRequests[apiKey{Method: `GET"`, Path: "/bad\npath\\tail", Status: 418}] = 2

	h := NewHistogram([]float64{1})
	h.Observe(0.5)
	metrics.apiLatency[apiDurKey{Method: `GET"`, Path: "/bad\npath\\tail"}] = h
	metrics.IncBackendOperation(`sync"op`, "bad\nstatus\\tail")
	metrics.ObserveSigningDuration("signed\nok", 0.2)
	metrics.IncResign(`resign"bad\tail`)

	rendered := metrics.Render(1)

	require.Contains(t, rendered, `api_requests_total{method="GET\"",path="/bad\npath\\tail",status="418"} 2`)
	require.Contains(t, rendered, `api_request_duration_seconds_bucket{method="GET\"",path="/bad\npath\\tail",le="1"} 1`)
	require.Contains(t, rendered, `backend_operations_total{operation="sync\"op",status="bad\nstatus\\tail"} 1`)
	require.Contains(t, rendered, `dnssec_signing_duration_seconds_bucket{status="signed\nok",le="+Inf"} 1`)
	require.Contains(t, rendered, `dnssec_scheduler_resign_total{result="resign\"bad\\tail"} 1`)
}

func TestControllerMetricsRenderZoneSerials(t *testing.T) {
	metrics := NewControllerMetrics()
	rendered := metrics.RenderWithZoneSerials(2, map[string]uint32{
		"b.example.": 2026122502,
		"a.example.": 2026122501,
	})
	require.Contains(t, rendered, "zones_total 2\n")
	require.Contains(t, rendered, "arca_dns_zone_soa_serial{zone=\"a.example.\"} 2026122501\n")
	require.Contains(t, rendered, "arca_dns_zone_soa_serial{zone=\"b.example.\"} 2026122502\n")
	require.Less(t, strings.Index(rendered, "a.example."), strings.Index(rendered, "b.example."))
}

func TestControllerMetricsRenderBackendErrorClassesAndLatency(t *testing.T) {
	metrics := NewControllerMetrics()
	metrics.ObserveBackendOperation("get_zone", nil, 0.004)
	metrics.ObserveBackendOperation("get_zone", model.ErrZoneNotFound, 0.02)
	metrics.ObserveBackendOperation("update_zone", model.ErrConflict, 0.2)
	metrics.ObserveBackendOperation("health_check", context.DeadlineExceeded, 0.5)

	rendered := metrics.Render(0)

	require.Contains(t, rendered, `backend_operations_total{operation="get_zone",status="success"} 1`)
	require.Contains(t, rendered, `backend_operations_total{operation="get_zone",status="error"} 1`)
	require.Contains(t, rendered, `backend_operation_errors_total{operation="get_zone",error_class="not_found"} 1`)
	require.Contains(t, rendered, `backend_operation_errors_total{operation="update_zone",error_class="conflict"} 1`)
	require.Contains(t, rendered, `backend_operation_errors_total{operation="health_check",error_class="timeout"} 1`)
	require.Contains(t, rendered, `backend_operation_duration_seconds_count{operation="get_zone",status="success",error_class="none"} 1`)
	require.Contains(t, rendered, `backend_operation_duration_seconds_count{operation="get_zone",status="error",error_class="not_found"} 1`)
	require.Contains(t, rendered, `backend_operation_duration_seconds_count{operation="update_zone",status="error",error_class="conflict"} 1`)
}

type summaryOnlyStore struct {
	total          int
	summaryCalls   int
	listZonesCalls int
}

func (s *summaryOnlyStore) GetZone(ctx context.Context, name string) (*model.Zone, error) {
	return nil, model.ErrZoneNotFound
}

func (s *summaryOnlyStore) ListZones(ctx context.Context, opts backend.ListOptions) ([]*model.Zone, error) {
	s.listZonesCalls++
	return nil, fmt.Errorf("ListZones should not be used for CountZones")
}

func (s *summaryOnlyStore) ListZoneSummaries(ctx context.Context, opts backend.ListOptions) ([]*backend.ZoneSummary, error) {
	s.summaryCalls++
	if opts.Offset >= s.total {
		return []*backend.ZoneSummary{}, nil
	}
	end := opts.Offset + opts.Limit
	if opts.Limit <= 0 || end > s.total {
		end = s.total
	}
	summaries := make([]*backend.ZoneSummary, 0, end-opts.Offset)
	for i := opts.Offset; i < end; i++ {
		summaries = append(summaries, &backend.ZoneSummary{
			Name:    fmt.Sprintf("zone-%d.example.", i),
			Version: fmt.Sprintf("v%d", i),
		})
	}
	return summaries, nil
}

func (s *summaryOnlyStore) CreateZone(ctx context.Context, zone *model.Zone) error {
	return nil
}

func (s *summaryOnlyStore) UpdateZone(ctx context.Context, zone *model.Zone, expectedVersion string) error {
	return nil
}

func (s *summaryOnlyStore) DeleteZone(ctx context.Context, name string) error {
	return nil
}

func (s *summaryOnlyStore) Close() error {
	return nil
}

type countOnlyStore struct {
	summaryOnlyStore
	count      int
	countCalls int
}

func (s *countOnlyStore) CountZones(ctx context.Context) (int, error) {
	s.countCalls++
	return s.count, nil
}

func (s *countOnlyStore) ListZoneSummaries(ctx context.Context, opts backend.ListOptions) ([]*backend.ZoneSummary, error) {
	s.summaryCalls++
	return nil, fmt.Errorf("ListZoneSummaries should not be used for CountZones")
}

func TestCountZonesUsesSummaries(t *testing.T) {
	store := &summaryOnlyStore{total: 2501}

	count, err := CountZones(context.Background(), store)
	require.NoError(t, err)
	require.Equal(t, 2501, count)
	require.Zero(t, store.listZonesCalls)
	require.Equal(t, 3, store.summaryCalls)
}

func TestCountZonesUsesBackendCount(t *testing.T) {
	store := &countOnlyStore{count: 2501}

	count, err := CountZones(context.Background(), store)
	require.NoError(t, err)
	require.Equal(t, 2501, count)
	require.Equal(t, 1, store.countCalls)
	require.Zero(t, store.summaryCalls)
	require.Zero(t, store.listZonesCalls)
}
