package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/akam1o/arca-dns/internal/agent/routing"
	"github.com/coreos/go-systemd/v22/daemon"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func routeLiveness(lastCycle func() time.Time, checkInterval time.Duration) gin.HandlerFunc {
	return func(c *gin.Context) {
		last := lastCycle()
		if last.IsZero() || time.Since(last) > max(30*time.Second, 3*checkInterval) {
			c.Status(http.StatusServiceUnavailable)
			return
		}
		c.Status(http.StatusOK)
	}
}

func startRouteWatchdog(ctx context.Context, loop *routing.PrefixLoop, checkInterval time.Duration, logger *zap.Logger) error {
	timeout, err := daemon.SdWatchdogEnabled(false)
	if err != nil {
		return fmt.Errorf("systemd watchdog: %w", err)
	}
	if timeout == 0 {
		return nil
	}
	if timeout < 3*time.Second || timeout/3 < checkInterval || os.Getenv("NOTIFY_SOCKET") == "" {
		return fmt.Errorf("route watchdog requires NOTIFY_SOCKET and a timeout of at least three health intervals (minimum 3s)")
	}
	// Keep notification I/O out of the route loop. A timer alone must never
	// extend the watchdog when the loop stops consuming health signals.
	go runRouteWatchdog(ctx, timeout, loop.LastCycle, func() bool {
		if ok, err := daemon.SdNotify(false, daemon.SdNotifyWatchdog); err != nil || !ok {
			logger.Error("Failed to notify route watchdog", zap.Error(err))
			return false
		}
		return true
	})
	return nil
}

func runRouteWatchdog(ctx context.Context, timeout time.Duration, lastCycle func() time.Time, notify func() bool) {
	ticker := time.NewTicker(timeout / 3)
	defer ticker.Stop()
	var sent time.Time
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			last := lastCycle()
			if !last.After(sent) || time.Since(last) > timeout/2 {
				continue
			}
			if notify() {
				sent = last
			}
		}
	}
}
