package api

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/akam1o/arca-dns/internal/statefile"
	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/middleware"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
)

const assignmentLimit = 1 << 20

type assignments struct {
	mu      sync.Mutex
	dir     string
	nodes   map[string]config.NodeConfig
	sites   map[string]bool
	current map[string]*snapshot
	handler *Handler
	rollout rolloutControl
}

// Immutable for readers. Replaced only after a durable write by this controller.
type snapshot struct {
	model.SiteAssignment
	allowed map[string]bool
}

func buildSnapshot(s model.SiteAssignment) *snapshot {
	v := &snapshot{SiteAssignment: s, allowed: make(map[string]bool, len(s.Zones))}
	for _, name := range s.Zones {
		v.allowed[name] = true
	}
	return v
}

func registerAssignments(protected, artifacts *gin.RouterGroup, cfg *config.APIConfig, h *Handler) *assignments {
	a := &assignments{dir: cfg.AssignmentDir, nodes: map[string]config.NodeConfig{}, sites: map[string]bool{}, current: map[string]*snapshot{}, handler: h}
	for _, n := range cfg.Nodes {
		a.nodes[n.Principal] = n
		a.sites[n.Site] = true
	}
	admin := protected.Group("/sites", middleware.RequireRole(middleware.AuthRoleAdmin))
	admin.GET("/:site/assignment", a.get)
	admin.PUT("/:site/assignment", a.put)
	protected.GET("/nodes/:id/assignment", a.forNode)
	artifacts.Use(a.guard)
	return a
}

func (a *assignments) load(site string) (*snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.loadLocked(site)
}

func (a *assignments) loadLocked(site string) (*snapshot, error) {
	if a.dir == "" {
		if current := a.current[site]; current != nil {
			return current, nil
		}
		return &snapshot{}, nil
	}
	// Read from the shared directory on every call so a second controller
	// observes assignments written by its peer.
	var s model.SiteAssignment
	data, err := statefile.Read(a.dir, site+".json", assignmentLimit)
	if err != nil || data == nil {
		delete(a.current, site)
		return &snapshot{}, err
	}
	if json.Unmarshal(data, &s) != nil || s.Site != site || s.Revision == "" || s.Validate() != nil {
		delete(a.current, site)
		return nil, errors.New("invalid stored assignment")
	}
	a.current[site] = buildSnapshot(s)
	return a.current[site], nil
}

func assignmentError(c *gin.Context) {
	c.AbortWithStatusJSON(503, model.NewAPIError(model.ErrorCodeUnavailable, "Site assignment unavailable"))
}

func assignmentDenied(c *gin.Context) {
	c.AbortWithStatusJSON(403, model.NewAPIError(model.ErrorCodeForbidden, "Not assigned to this agent"))
}

// Reject the old global summary for agents rather than implying a filtered list
// is an authoritative instruction to delete everything else.
func (a *assignments) guard(c *gin.Context) {
	if c.GetString("auth_role") == middleware.AuthRoleAdmin {
		return
	}
	n, ok := a.nodes[c.GetString("auth_principal")]
	if !ok || c.Param("name") == "" {
		assignmentDenied(c)
		return
	}
	s, err := a.load(n.Site)
	if err != nil || s.Revision == "" {
		assignmentError(c)
		return
	}
	if !s.allowed[model.NormalizeZoneName(c.Param("name"))] {
		assignmentDenied(c)
		return
	}
	c.Header("Cache-Control", "private, no-store")
	a.selectCandidate(c, n.Site)
}

func (a *assignments) forNode(c *gin.Context) {
	n, ok := a.nodes[c.GetString("auth_principal")]
	if !ok || c.GetString("auth_role") != middleware.AuthRoleAgent || n.ID != c.Param("id") {
		assignmentDenied(c)
		return
	}
	nonce := c.Query("nonce")
	if nonce == "" || len(nonce) > 128 {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Missing or invalid nonce"))
		return
	}
	s, err := a.load(n.Site)
	if err != nil || s.Revision == "" || a.handler.artifactSignatureKey == "" {
		assignmentError(c)
		return
	}
	body, err := json.Marshal(model.NodeAssignment{SiteAssignment: s.SiteAssignment, NodeID: n.ID, Nonce: nonce})
	if err != nil {
		assignmentError(c)
		return
	}
	c.Header("Cache-Control", "no-store")
	a.handler.setArtifactSignatureHeaders(c, model.AssignmentDomain+string(body))
	c.Data(http.StatusOK, "application/json", body)
}

func (a *assignments) get(c *gin.Context) {
	site := c.Param("site")
	if !a.sites[site] {
		c.JSON(404, model.NewAPIError(model.ErrorCodeNotFound, "Unknown site"))
		return
	}
	s, err := a.load(site)
	if err != nil {
		assignmentError(c)
		return
	}
	if s.Revision == "" {
		c.JSON(404, model.NewAPIError(model.ErrorCodeNotFound, "No assignment"))
		return
	}
	c.Header("ETag", formatETag(s.Revision))
	c.JSON(200, s.SiteAssignment)
}

func (a *assignments) put(c *gin.Context) {
	site := c.Param("site")
	if !a.sites[site] {
		c.JSON(404, model.NewAPIError(model.ErrorCodeNotFound, "Unknown site"))
		return
	}
	var selection model.ZoneSelection
	dec := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, assignmentLimit))
	dec.DisallowUnknownFields()
	if dec.Decode(&selection) != nil || dec.Decode(new(any)) != io.EOF || selection.Validate() != nil {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Provide disjoint zones and remove arrays of canonical FQDNs"))
		return
	}
	// Serialize with rollout mutations and assignment writers on peer
	// controllers. Lock order is rollout file lock, assignment file lock,
	// rollout mutex, assignment mutex.
	rolloutLock, err := statefile.AcquireLock(c.Request.Context(), a.dir, ".rollout.lock")
	if err != nil {
		assignmentError(c)
		return
	}
	defer func() { _ = rolloutLock.Unlock() }()
	a.rollout.mu.Lock()
	if err := a.rollout.reloadLocked(); err != nil {
		a.rollout.mu.Unlock()
		assignmentError(c)
		return
	}
	blocked := a.rollout.active != nil && a.rollout.active.Site == site
	a.rollout.mu.Unlock()
	if blocked {
		rolloutConflict(c, "Finish the canary before changing its assignment")
		return
	}
	assignmentLock, err := statefile.AcquireLock(c.Request.Context(), a.dir, ".assignment-"+site+".lock")
	if err != nil {
		assignmentError(c)
		return
	}
	defer func() { _ = assignmentLock.Unlock() }()
	a.mu.Lock()
	defer a.mu.Unlock()
	old, err := a.loadLocked(site)
	if err != nil {
		assignmentError(c)
		return
	}
	create := old.Revision == ""
	match, none := c.GetHeader("If-Match"), c.GetHeader("If-None-Match")
	if (create && (none != "*" || match != "")) || (!create && (match != formatETag(old.Revision) || none != "")) {
		c.JSON(412, model.NewAPIError(model.ErrorCodeConflict, "Assignment precondition failed"))
		return
	}
	covered := selection.Covered()
	for _, name := range old.Zones {
		if !covered[name] {
			c.JSON(409, model.NewAPIError(model.ErrorCodeConflict, "Missing explicit removal for "+name))
			return
		}
	}
	// Retain removals for disconnected nodes until the zone is reassigned.
	for _, name := range old.Remove {
		if !covered[name] {
			selection.Remove = append(selection.Remove, name)
		}
	}
	s := model.SiteAssignment{Site: site, Revision: rand.Text(), ZoneSelection: selection}
	data, err := json.Marshal(s)
	if err != nil || len(data) > assignmentLimit {
		c.JSON(400, model.NewAPIError(model.ErrorCodeInvalidInput, "Assignment too large"))
		return
	}
	if err := statefile.Write(a.dir, site+".json", data); err != nil {
		delete(a.current, site)
		assignmentError(c)
		return
	}
	a.current[site] = buildSnapshot(s)
	c.Header("ETag", formatETag(s.Revision))
	c.JSON(200, s)
}
