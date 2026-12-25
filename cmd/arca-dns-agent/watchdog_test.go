package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/akam1o/arca-dns/internal/agent/routing"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func TestRouteWatchdogConfiguration(t *testing.T) {
	t.Setenv("WATCHDOG_PID", "")
	t.Setenv("WATCHDOG_USEC", "")
	t.Setenv("NOTIFY_SOCKET", "")
	start := func() error {
		return startRouteWatchdog(t.Context(), &routing.PrefixLoop{}, 10*time.Second, zap.NewNop())
	}
	if err := start(); err != nil {
		t.Fatalf("disabled watchdog: %v", err)
	}
	t.Setenv("WATCHDOG_USEC", "60000000")
	if err := start(); err == nil {
		t.Fatal("missing notification socket accepted")
	}
	t.Setenv("NOTIFY_SOCKET", "/unused")
	t.Setenv("WATCHDOG_USEC", "20000000")
	if err := start(); err == nil {
		t.Fatal("watchdog too short for health interval")
	}
}

func TestRouteLivenessRequiresRecentProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var last time.Time
		check := func(interval time.Duration, want int) {
			t.Helper()
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			routeLiveness(func() time.Time { return last }, interval)(c)
			if got := c.Writer.Status(); got != want {
				t.Fatalf("got HTTP %d, want %d", got, want)
			}
		}
		check(time.Second, http.StatusServiceUnavailable)
		last = time.Now()
		time.Sleep(30 * time.Second)
		check(time.Second, http.StatusOK)
		time.Sleep(time.Second)
		check(time.Second, http.StatusServiceUnavailable)
		check(15*time.Second, http.StatusOK)
		time.Sleep(15 * time.Second)
		check(15*time.Second, http.StatusServiceUnavailable)
	})
}

func TestWatchdogDoesNotReplayProgress(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		var last atomic.Value
		last.Store(time.Time{})
		var calls atomic.Int32
		go runRouteWatchdog(ctx, 60*time.Second, func() time.Time { return last.Load().(time.Time) }, func() bool {
			calls.Add(1)
			return true
		})
		synctest.Wait()
		tick := func(want int32) {
			t.Helper()
			time.Sleep(20 * time.Second)
			synctest.Wait()
			if got := calls.Load(); got != want {
				t.Fatalf("got %d notifications, want %d", got, want)
			}
		}
		tick(0)
		last.Store(time.Now())
		tick(1)
		tick(1)
		last.Store(time.Now().Add(-15 * time.Second))
		tick(1)
		last.Store(time.Now())
		tick(2)
	})
}
