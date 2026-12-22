package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/akam1o/arca-dns/internal/agent/health"
	zonesync "github.com/akam1o/arca-dns/internal/agent/sync"
	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
)

func TestVerifiedRollbackRouting(t *testing.T) {
	var published, served atomic.Uint32
	published.Store(1)
	served.Store(1)
	controller := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/zones" {
			_, _ = w.Write([]byte(`{"zones":[{"name":"example.com"}]}`))
			return
		}
		serial := published.Load()
		body := fmt.Sprintf("$TTL 300\n@ SOA ns1 admin %d 3600 1800 604800 300\n", serial)
		hash := fmt.Sprintf("%x", sha256.Sum256([]byte(body)))
		w.Header().Set("ETag", `"`+hash+`"`)
		w.Header().Set("X-Zone-Serial", fmt.Sprint(serial))
		w.Header().Set("X-Zone-Hash", hash)
		w.Header().Set("X-Zone-Hash8", hash[:8])
		_, _ = w.Write([]byte(body))
	}))
	defer controller.Close()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	nsd := &dns.Server{PacketConn: pc, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
		msg := new(dns.Msg).SetReply(req)
		msg.Authoritative = true
		q := req.Question[0]
		header := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET}
		if q.Qtype == dns.TypeSOA {
			msg.Answer = []dns.RR{&dns.SOA{Hdr: header, Ns: "ns.example.com.", Mbox: "admin.example.com.", Serial: served.Load()}}
		} else {
			msg.Answer = []dns.RR{&dns.A{Hdr: header, A: net.ParseIP("192.0.2.1")}}
		}
		_ = w.WriteMsg(msg)
	})}
	go func() { _ = nsd.ActivateAndServe() }()
	defer func() { _ = nsd.Shutdown() }()

	logger := zap.NewNop()
	client, err := zonesync.NewClient(config.ControllerClientConfig{URL: controller.URL, Timeout: time.Second})
	require.NoError(t, err)
	files := zonesync.NewFileManager(t.TempDir(), 1, logger)
	syncer := zonesync.NewSyncer(client, files, config.SyncConfig{
		MaxStaleness: time.Minute, MaxOfflineDuration: time.Hour, VerifyChecksums: true,
	}, logger)
	checker := health.NewCheckerWithOptions(config.HealthConfig{
		NSDServer: pc.LocalAddr().String(), QueryTimeout: time.Second, TestRecord: "example.com",
	}, health.CheckerOptions{CheckAuthoritative: true}, logger)
	addSyncChecks(checker, syncer, true)
	ctx := t.Context()
	require.NoError(t, syncer.SyncAll(ctx))
	deadline := syncer.DataDeadline()
	published.Store(2)
	syncer.SetOnZoneApplied(func(context.Context, string) error { return errors.New("reload failed") })
	syncer.SetOnZoneApplyRollback(func(context.Context, string, bool) error { return nil })

	require.Error(t, syncer.SyncAll(ctx))
	status := checker.CheckAll(ctx)
	require.True(t, status.Healthy)
	require.False(t, status.Checks[health.CheckTypeSync].Success)
	require.True(t, status.Checks[health.CheckTypeSync].Advisory)
	require.Equal(t, deadline, syncer.DataDeadline())
	require.Equal(t, 1, syncer.FailedZoneCount())

	// One verified zone cannot make an unrelated failure advisory.
	require.Error(t, syncer.SyncZone(ctx, "missing.example.com"))
	require.False(t, checker.CheckAll(ctx).Healthy)
	require.Error(t, syncer.SyncAll(ctx))
	require.True(t, checker.CheckAll(ctx).Healthy)

	published.Store(1)
	require.Error(t, syncer.SyncAll(ctx))
	require.False(t, checker.CheckAll(ctx).Healthy)
	published.Store(2)

	// The probe A record still works, but the server did not restore the old serial.
	served.Store(2)
	require.Error(t, syncer.SyncAll(ctx))
	status = checker.CheckAll(ctx)
	require.True(t, status.DNSHealthy)
	require.False(t, status.Healthy)
	require.False(t, status.Checks[health.CheckTypeSync].Advisory)

	// Even a matching SOA cannot authorize different file contents.
	served.Store(1)
	syncer.SetOnZoneApplyRollback(func(_ context.Context, zone string, _ bool) error {
		return files.WriteZoneFile(zone, "$TTL 300\n@ SOA ns1 admin 1 3600 1800 604800 300\n@ A 192.0.2.99\n")
	})
	require.Error(t, syncer.SyncAll(ctx))
	require.False(t, checker.CheckAll(ctx).Healthy)
	require.Equal(t, deadline, syncer.DataDeadline())

	served.Store(2)
	syncer.SetOnZoneApplied(nil)
	require.NoError(t, syncer.SyncZone(ctx, "example.com"))
	require.Equal(t, deadline, syncer.DataDeadline())
	require.NoError(t, syncer.SyncAll(ctx))
	require.True(t, checker.CheckAll(ctx).Healthy)
	require.Zero(t, syncer.FailedZoneCount())
}
