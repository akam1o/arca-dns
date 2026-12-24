package api

import (
	"encoding/json"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/akam1o/arca-dns/pkg/config"
	"github.com/akam1o/arca-dns/pkg/middleware"
	"github.com/akam1o/arca-dns/pkg/model"
	"github.com/gin-gonic/gin"
)

type nodeView struct {
	config.NodeConfig
	State    string            `json:"state"`
	Received *time.Time        `json:"received_at"`
	Report   *model.NodeReport `json:"report"`
}

type inventory struct {
	mu    sync.Mutex
	nodes []nodeView
	now   func() time.Time
}

func (inv *inventory) list(c *gin.Context) {
	inv.mu.Lock()
	nodes := append([]nodeView{}, inv.nodes...)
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
	}
	c.Header("Cache-Control", "no-store")
	c.JSON(http.StatusOK, gin.H{"nodes": nodes})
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
		r.Version == "" || len(r.Version) > 128 || r.LastCheck.IsZero() ||
		r.ZoneCount < 0 || r.FailedZones < 0 || len(r.Serials) > model.MaxReportEntries || len(r.Prefixes) > model.MaxReportEntries ||
		(r.BGPControl != "active" && r.BGPControl != "disabled" && r.BGPControl != "unknown") {
		c.JSON(http.StatusBadRequest, model.NewAPIError(model.ErrorCodeInvalidInput, "Invalid node report"))
		return
	}
	inv.mu.Lock()
	now := inv.now().UTC()
	inv.nodes[index].Received = &now
	inv.nodes[index].Report = &r
	inv.mu.Unlock()
	c.Status(http.StatusNoContent)
}
