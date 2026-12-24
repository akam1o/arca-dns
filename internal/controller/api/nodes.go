package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/akam1o/arca-dns/internal/maintenance"
	"github.com/akam1o/arca-dns/internal/statefile"
	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/middleware"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
)

const (
	nodeStateDirName = ".nodes"
	nodeStateLimit   = 512 << 10
)

type nodeView struct {
	previous   *model.NodeReport
	previousAt *time.Time
	config.NodeConfig
	Policy    string            `json:"requested_policy,omitempty"`
	Confirmed bool              `json:"maintenance_confirmed"`
	State     string            `json:"state"`
	Received  *time.Time        `json:"received_at"`
	Report    *model.NodeReport `json:"report"`
}

type inventory struct {
	dir      string
	stateDir string
	policyMu sync.Mutex
	mu       sync.Mutex
	nodes    []nodeView
	now      func() time.Time
}

type storedNodeState struct {
	Previous   *model.NodeReport `json:"previous,omitempty"`
	PreviousAt *time.Time        `json:"previous_at,omitempty"`
	Received   *time.Time        `json:"received_at,omitempty"`
	Report     *model.NodeReport `json:"report,omitempty"`
}

func (inv *inventory) nodeStateDir() string {
	return filepath.Join(inv.stateDir, nodeStateDirName)
}

func (inv *inventory) ensureNodeStateDir() error {
	if inv.stateDir == "" {
		return nil
	}
	if err := os.MkdirAll(inv.nodeStateDir(), 0700); err != nil {
		return err
	}
	return os.Chmod(inv.nodeStateDir(), 0700)
}

func (inv *inventory) loadStoredNodeLocked(id string) (storedNodeState, error) {
	var state storedNodeState
	if inv.stateDir == "" {
		return state, nil
	}
	if err := inv.ensureNodeStateDir(); err != nil {
		return state, err
	}
	data, err := statefile.Read(inv.nodeStateDir(), id+".json", nodeStateLimit)
	if err != nil || data == nil {
		return state, err
	}
	if err := json.Unmarshal(data, &state); err != nil {
		return storedNodeState{}, errors.New("invalid node state file")
	}
	return state, nil
}

func (inv *inventory) storeNodeLocked(id string, state storedNodeState) error {
	if inv.stateDir == "" {
		return nil
	}
	if err := inv.ensureNodeStateDir(); err != nil {
		return err
	}
	data, err := json.Marshal(state)
	if err != nil || len(data) > nodeStateLimit {
		return errors.New("node state too large")
	}
	return statefile.Write(inv.nodeStateDir(), id+".json", data)
}

// refreshNodeLocked overlays the shared persisted report on a node view.
func (inv *inventory) refreshNodeLocked(n *nodeView) error {
	if inv.stateDir == "" {
		return nil
	}
	state, err := inv.loadStoredNodeLocked(n.ID)
	if err != nil {
		return err
	}
	n.previous = state.Previous
	n.previousAt = state.PreviousAt
	n.Received = state.Received
	n.Report = state.Report
	return nil
}

func inventoryUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, model.NewAPIError(model.ErrorCodeUnavailable, "Node inventory unavailable"))
}

func (inv *inventory) list(c *gin.Context) {
	inv.mu.Lock()
	nodes := append([]nodeView{}, inv.nodes...)
	for i := range nodes {
		if err := inv.refreshNodeLocked(&nodes[i]); err != nil {
			inv.mu.Unlock()
			inventoryUnavailable(c)
			return
		}
	}
	now := inv.now()
	inv.mu.Unlock()
	for i, n := range nodes {
		switch {
		case n.Received == nil:
			nodes[i].State = "unknown"
		case now.Sub(*n.Received) >= 30*time.Second:
			nodes[i].State = "stale"
		default:
			nodes[i].State = "recent"
		}
		if inv.dir != "" {
			policy, err := maintenance.Read(inv.dir, n.ID)
			if err != nil {
				policyUnavailable(c)
				return
			}
			nodes[i].Policy = policy
			nodes[i].Confirmed = nodes[i].drainConfirmed()
		}
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"nodes": nodes})
}

func (n nodeView) drainConfirmed() bool {
	r := n.Report
	if n.State != "recent" || !maintenance.Held(n.Policy) || r == nil ||
		r.AppliedPolicy != n.Policy || r.BGPControl != "active" || r.Announced == nil || *r.Announced {
		return false
	}
	for _, active := range r.Prefixes {
		if active {
			return false
		}
	}
	return true
}

func policyUnavailable(c *gin.Context) {
	c.JSON(http.StatusServiceUnavailable, model.NewAPIError(model.ErrorCodeUnavailable, "Maintenance store unavailable"))
}

func (inv *inventory) setMaintenance(c *gin.Context) {
	id := c.Param("id")
	found := false
	for i := range inv.nodes {
		if inv.nodes[i].ID == id {
			found = true
			break
		}
	}
	if !found {
		c.JSON(http.StatusNotFound, model.NewAPIError(model.ErrorCodeNotFound, "Unknown node"))
		return
	}
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	dec := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 1024))
	dec.DisallowUnknownFields()
	if dec.Decode(&body) != nil || body.Enabled == nil || dec.Decode(new(any)) != io.EOF {
		c.JSON(http.StatusBadRequest, model.NewAPIError(model.ErrorCodeInvalidInput, "Expected enabled boolean"))
		return
	}
	inv.policyMu.Lock()
	defer inv.policyMu.Unlock()
	lock, err := statefile.AcquireLock(c.Request.Context(), inv.dir, ".maintenance.lock")
	if err != nil {
		policyUnavailable(c)
		return
	}
	defer func() { _ = lock.Unlock() }()
	policy, err := maintenance.Read(inv.dir, id)
	if err != nil {
		policyUnavailable(c)
		return
	}
	if policy == "" || maintenance.Held(policy) != *body.Enabled {
		policy = maintenance.New(id, *body.Enabled)
		if err := maintenance.Write(inv.dir, id, policy); err != nil {
			policyUnavailable(c)
			return
		}
	}
	c.JSON(http.StatusAccepted, gin.H{"requested_policy": policy})
}

func (inv *inventory) update(c *gin.Context) {
	principal := c.GetString("auth_principal")
	index := -1
	for i := range inv.nodes {
		n := &inv.nodes[i]
		if n.ID == c.Param("id") && n.Principal == principal && c.GetString("auth_role") == middleware.AuthRoleAgent {
			index = i
			break
		}
	}
	if index < 0 {
		c.JSON(http.StatusForbidden, model.NewAPIError(model.ErrorCodeForbidden, "Not authorized to report for this node"))
		return
	}
	var r model.NodeReport
	dec := json.NewDecoder(http.MaxBytesReader(c.Writer, c.Request.Body, 128<<10))
	dec.DisallowUnknownFields()
	if dec.Decode(&r) != nil || dec.Decode(new(any)) != io.EOF ||
		(r.AppliedPolicy != "" && !maintenance.Valid(c.Param("id"), r.AppliedPolicy)) ||
		r.Version == "" || len(r.Version) > 128 || r.LastCheck.IsZero() ||
		r.ZoneCount < 0 || r.FailedZones < 0 || len(r.Serials) > model.MaxReportEntries || len(r.Prefixes) > model.MaxReportEntries ||
		(r.BGPControl != "active" && r.BGPControl != "disabled" && r.BGPControl != "unknown") {
		c.JSON(http.StatusBadRequest, model.NewAPIError(model.ErrorCodeInvalidInput, "Invalid node report"))
		return
	}
	inv.mu.Lock()
	now := inv.now().UTC()
	inv.nodes[index].previous = inv.nodes[index].Report
	inv.nodes[index].previousAt = inv.nodes[index].Received
	inv.nodes[index].Received = &now
	inv.nodes[index].Report = &r
	if inv.stateDir != "" {
		if err := inv.ensureNodeStateDir(); err != nil {
			inv.mu.Unlock()
			inventoryUnavailable(c)
			return
		}
		lock, lockErr := statefile.AcquireLock(context.Background(), inv.nodeStateDir(), ".lock")
		if lockErr != nil {
			inv.mu.Unlock()
			inventoryUnavailable(c)
			return
		}
		state, loadErr := inv.loadStoredNodeLocked(c.Param("id"))
		if loadErr != nil {
			_ = lock.Unlock()
			inv.mu.Unlock()
			inventoryUnavailable(c)
			return
		}
		state.Previous = state.Report
		state.PreviousAt = state.Received
		received := now
		report := r
		state.Received = &received
		state.Report = &report
		storeErr := inv.storeNodeLocked(c.Param("id"), state)
		_ = lock.Unlock()
		if storeErr != nil {
			inv.mu.Unlock()
			inventoryUnavailable(c)
			return
		}
		inv.nodes[index].previous = state.Previous
		inv.nodes[index].previousAt = state.PreviousAt
		inv.nodes[index].Received = state.Received
		inv.nodes[index].Report = state.Report
	}
	inv.mu.Unlock()
	if inv.dir != "" {
		policy, err := maintenance.Read(inv.dir, c.Param("id"))
		if err != nil {
			policyUnavailable(c)
			return
		}
		if policy != "" {
			c.Header(maintenance.Header, policy)
		}
	}
	c.Status(http.StatusNoContent)
}
