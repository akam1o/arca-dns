package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"sync"
	"time"

	"github.com/akam1o/arca-dns/internal/statefile"
	"github.com/akam1o/arca-dns/pkg/backend"
	"github.com/akam1o/arca-dns/pkg/middleware"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

const (
	candidateKey = "arca.rollout"
	rolloutFile  = ".rollout"
	rolloutLimit = 32 << 20
)

// One immutable candidate per controller. The published backend remains the
// rollback source; the scheduler never sees the candidate as the current zone.
type rollout struct {
	Name     string         `json:"zone"`
	Site     string         `json:"site"`
	Base     string         `json:"base_version"`
	Version  string         `json:"version"`
	Serial   uint32         `json:"serial"`
	Started  time.Time      `json:"started"`
	Expires  time.Time      `json:"expires"`
	Records  []model.Record `json:"records"`
	Artifact string         `json:"artifact"`
}

type rolloutControl struct {
	mu      sync.RWMutex
	dir     string
	active  *rollout
	invalid bool
	inv     *inventory
}

func (a *assignments) registerRollout(protected, management *gin.RouterGroup, inv *inventory, validate gin.HandlerFunc) {
	a.rollout.inv = inv
	a.rollout.dir = a.dir
	if err := a.restoreRollout(); err != nil {
		a.handler.logger.Error("Cannot read rollout state", zap.Error(err))
		a.rollout.invalid = true
	}
	management.Use(a.guardMutation)
	admin := protected.Group("/zones/:name/rollout", middleware.RequireRole(middleware.AuthRoleAdmin), validate)
	admin.GET("", a.rolloutStatus)
	admin.POST("", a.startRollout)
	admin.POST("/promote", a.finishRollout(true))
	admin.POST("/rollback", a.finishRollout(false))
}

func (a *assignments) restoreRollout() error {
	a.rollout.mu.Lock()
	defer a.rollout.mu.Unlock()
	return a.rollout.reloadLocked()
}

// reloadLocked refreshes the staged rollout from the shared assignment
// directory. Callers must hold a.rollout.mu.
func (rc *rolloutControl) reloadLocked() error {
	data, err := statefile.Read(rc.dir, rolloutFile, rolloutLimit)
	if err != nil {
		rc.active = nil
		rc.invalid = true
		return err
	}
	rc.invalid = false
	if data == nil || bytes.Equal(data, []byte("null")) {
		rc.active = nil
		return nil
	}
	if len(data) <= sha256.Size {
		rc.active = nil
		rc.invalid = true
		return errors.New("truncated staged zone")
	}
	body := data[sha256.Size:]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], data[:sha256.Size]) {
		rc.active = nil
		rc.invalid = true
		return errors.New("staged zone checksum mismatch")
	}
	var r rollout
	if json.Unmarshal(body, &r) != nil || model.ValidateZoneName(r.Name) != nil || r.Name != model.NormalizeZoneName(r.Name) ||
		r.Site == "" || r.Base == "" || r.Version == "" || r.Serial == 0 || len(r.Records) == 0 || r.Artifact == "" || r.Started.IsZero() || r.Expires.IsZero() {
		rc.active = nil
		rc.invalid = true
		return errors.New("invalid staged zone")
	}
	rc.active = &r
	return nil
}

func rolloutConflict(c *gin.Context, msg string) {
	c.AbortWithStatusJSON(409, model.NewAPIError(model.ErrorCodeConflict, msg))
}

func (a *assignments) guardMutation(c *gin.Context) {
	if c.Request.Method == http.MethodGet || c.Request.Method == http.MethodHead || c.Param("name") == "" {
		return
	}
	if a.dir != "" {
		lock, err := statefile.AcquireLock(c.Request.Context(), a.dir, ".rollout.lock")
		if err != nil {
			assignmentError(c)
			return
		}
		defer func() { _ = lock.Unlock() }()
	}
	a.rollout.mu.Lock()
	defer a.rollout.mu.Unlock()
	if err := a.rollout.reloadLocked(); err != nil {
		assignmentError(c)
		return
	}
	if r := a.rollout.active; r != nil && r.Name == model.NormalizeZoneName(c.Param("name")) {
		rolloutConflict(c, "Finish the staged rollout before modifying this zone")
		return
	}
	c.Next()
}

func (a *assignments) selectCandidate(c *gin.Context, site string) {
	a.rollout.mu.Lock()
	defer a.rollout.mu.Unlock()
	if err := a.rollout.reloadLocked(); err != nil {
		assignmentError(c)
		return
	}
	r := a.rollout.active
	if r != nil && r.Site == site && r.Name == model.NormalizeZoneName(c.Param("name")) {
		if !time.Now().Before(r.Expires) {
			assignmentError(c)
			return
		}
		c.Set(candidateKey, r)
	}
}

func (a *assignments) startRollout(c *gin.Context) {
	var req struct {
		Site    string            `json:"site"`
		Changes bulkRecordRequest `json:"changes"`
	}
	dec := json.NewDecoder(c.Request.Body)
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF || !a.sites[req.Site] {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Expected a configured site and record changes"))
		return
	}
	count := len(req.Changes.Create) + len(req.Changes.Update) + len(req.Changes.Delete)
	if count == 0 || count > maxBulkRecordOperations {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Invalid number of record changes"))
		return
	}
	rolloutLock, err := statefile.AcquireLock(c.Request.Context(), a.dir, ".rollout.lock")
	if err != nil {
		assignmentError(c)
		return
	}
	defer func() { _ = rolloutLock.Unlock() }()
	assignmentLock, err := statefile.AcquireLock(c.Request.Context(), a.dir, ".assignment-"+req.Site+".lock")
	if err != nil {
		assignmentError(c)
		return
	}
	defer func() { _ = assignmentLock.Unlock() }()
	a.rollout.mu.Lock()
	defer a.rollout.mu.Unlock()
	if err := a.rollout.reloadLocked(); err != nil {
		assignmentError(c)
		return
	}
	h := a.handler
	if a.rollout.invalid || h.signingService == nil {
		assignmentError(c)
		return
	}
	if r := a.rollout.active; r != nil {
		rolloutConflict(c, "Rollout already active for "+r.Name)
		return
	}
	name := model.NormalizeZoneName(c.Param("name"))
	s, err := a.load(req.Site)
	if err != nil {
		assignmentError(c)
		return
	}
	if !s.allowed[name] || len(s.Zones) > model.MaxReportEntries {
		rolloutConflict(c, "Canary must be assigned the zone and report individual serials")
		return
	}
	zone, base, _, ok := h.loadZoneForRecordMutation(c, name)
	if !ok {
		return
	}
	records, ok := h.applyBulkRecordOperations(c, name, zone.Records, req.Changes)
	if !ok {
		return
	}
	zone.Records = records
	_, _, duplicate := firstDuplicateRecordID(records)
	if model.ValidateZone(zone) != nil || duplicate {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Invalid candidate zone"))
		return
	}
	zone.SOA.Serial = backend.NextSOASerial(zone.SOA.Serial)
	if zone.SOA.Serial == math.MaxUint32 {
		rolloutConflict(c, "No serial available for rollback")
		return
	}
	zone.Version, err = model.NewZoneVersion()
	if err != nil {
		assignmentError(c)
		return
	}
	artifact, err := h.signingService.SignZone(c.Request.Context(), zone)
	if err != nil {
		h.logger.Error("Failed to sign canary", zap.Error(err))
		assignmentError(c)
		return
	}
	r := &rollout{Name: name, Site: req.Site, Base: base, Version: zone.Version, Serial: zone.SOA.Serial,
		Started: time.Now().UTC(), Expires: time.Unix(int64(artifact.Metadata.Expiration), 0).UTC(),
		Records: records, Artifact: artifact.SignedZone}
	data, err := json.Marshal(r)
	if err != nil || len(data)+sha256.Size > rolloutLimit || !r.Expires.After(r.Started) {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Candidate exceeds size limit or is expired"))
		return
	}
	sum := sha256.Sum256(data)
	if err := statefile.Write(a.dir, rolloutFile, append(sum[:], data...)); err != nil {
		// A directory sync failure can follow a successful rename.
		a.rollout.invalid = true
		assignmentError(c)
		return
	}
	a.rollout.active = r
	a.writeRollout(c, r)
}

func (a *assignments) rolloutStatus(c *gin.Context) {
	a.rollout.mu.Lock()
	defer a.rollout.mu.Unlock()
	if err := a.rollout.reloadLocked(); err != nil {
		assignmentError(c)
		return
	}
	if r := a.currentRollout(c); r != nil {
		a.writeRollout(c, r)
	}
}

func (a *assignments) currentRollout(c *gin.Context) *rollout {
	if a.rollout.invalid {
		assignmentError(c)
		return nil
	}
	r := a.rollout.active
	if r == nil || r.Name != model.NormalizeZoneName(c.Param("name")) {
		c.JSON(404, model.NewAPIError(model.ErrorCodeNotFound, "No active rollout for this zone"))
		return nil
	}
	return r
}

func (a *assignments) writeRollout(c *gin.Context, r *rollout) {
	c.Header("Cache-Control", "no-store")
	c.Header("ETag", formatETag(r.Version))
	c.JSON(200, gin.H{"zone": r.Name, "site": r.Site, "version": r.Version, "base_version": r.Base,
		"serial": r.Serial, "started": r.Started, "expires": r.Expires, "ready": a.canPromote(r)})
}

func (a *assignments) canPromote(r *rollout) bool {
	s, err := a.load(r.Site)
	if err != nil || !s.allowed[r.Name] {
		return false
	}
	inv := a.rollout.inv
	inv.mu.Lock()
	defer inv.mu.Unlock()
	now := inv.now()
	if !now.Before(r.Expires) {
		return false
	}
	found := false
	for i := range inv.nodes {
		n := &inv.nodes[i]
		if n.Site != r.Site {
			continue
		}
		if err := inv.refreshNodeLocked(n); err != nil {
			return false
		}
		found = true
		// Health and reconciliation run independently. Require a fresh check
		// after the controller first observed this serial, even after restart.
		if !r.healthy(n.previous, n.previousAt, s.Revision, now) || !r.healthy(n.Report, n.Received, s.Revision, now) ||
			!n.Report.LastCheck.After(*n.previousAt) {
			return false
		}
	}
	return found
}

func (r *rollout) healthy(p *model.NodeReport, received *time.Time, revision string, now time.Time) bool {
	if p == nil || received == nil || received.Before(r.Started) || received.After(now) || now.Sub(*received) >= 30*time.Second {
		return false
	}
	return p.AssignmentRevision == revision && p.Serials[r.Name] == r.Serial && !p.SyncStale && !p.OfflineRestored &&
		p.FailedZones == 0 && p.DNSHealthy && p.DataValid != nil && *p.DataValid && now.Before(p.DataDeadline) &&
		!p.LastSync.Before(r.Started) && !p.LastSync.After(now) &&
		!p.LastCheck.Before(r.Started) && !p.LastCheck.After(now) && now.Sub(p.LastCheck) < 30*time.Second
}

func (a *assignments) finishRollout(promote bool) gin.HandlerFunc {
	return func(c *gin.Context) {
		rolloutLock, err := statefile.AcquireLock(c.Request.Context(), a.dir, ".rollout.lock")
		if err != nil {
			assignmentError(c)
			return
		}
		defer func() { _ = rolloutLock.Unlock() }()
		a.rollout.mu.Lock()
		defer a.rollout.mu.Unlock()
		if err := a.rollout.reloadLocked(); err != nil {
			assignmentError(c)
			return
		}
		r := a.currentRollout(c)
		if r == nil {
			return
		}
		if c.GetHeader("If-Match") != formatETag(r.Version) {
			c.JSON(412, model.NewAPIError(model.ErrorCodeConflict, "Expected current candidate ETag"))
			return
		}
		h := a.handler
		zone, err := h.store.GetZone(c.Request.Context(), r.Name)
		if err != nil || h.signingService == nil {
			assignmentError(c)
			return
		}
		if zone.Version != r.Base {
			// A crash after publication but before clearing the staging file.
			// Never apply a second mutation over a newer backend revision.
			if zone.SOA.Serial <= r.Serial {
				rolloutConflict(c, "Published version changed")
				return
			}
			if a.clearRollout(c) {
				rolloutConflict(c, "Already published; inspect the current zone")
			}
			return
		}
		if promote {
			if !a.canPromote(r) {
				rolloutConflict(c, "Canary reports are not ready")
				return
			}
			zone.Records = append([]model.Record(nil), r.Records...)
		}
		// Both decisions publish a fresh serial above the canary. Rollback
		// re-signs the unchanged backend records even if the canary is offline.
		zone.SOA.Serial = r.Serial
		updated, ok := h.commitRecordMutation(c, zone, r.Base, formatETag(r.Base))
		if !ok || !a.clearRollout(c) {
			return
		}
		c.JSON(200, zoneWithRecordIDs(updated))
	}
}

func (a *assignments) clearRollout(c *gin.Context) bool {
	if err := statefile.Write(a.dir, rolloutFile, []byte("null")); err != nil {
		assignmentError(c)
		return false
	}
	a.rollout.active = nil
	return true
}
