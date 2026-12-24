package frr

import (
	"context"
	"encoding/json"
	"net"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// RuntimeStatus is the FRR daemon and peer state observed through local VTY sockets.
type RuntimeStatus struct {
	Daemons  map[string]bool
	BGPPeers map[string]BGPInfo
	BFDPeers map[string]bool
}

// BGPInfo describes one BGP neighbor.
type BGPInfo struct {
	RemoteAS    uint32
	Established bool
}

// StatusCollector queries dedicated FRR daemons without changing configuration.
type StatusCollector struct {
	dir     string
	timeout time.Duration

	mu        sync.Mutex
	bgpPeers  map[string]BGPInfo
	bfdPeers  map[string]bool
	lastBGPUp bool
	lastBFDUp bool
}

func NewStatusCollector(socketDir string, timeout time.Duration) *StatusCollector {
	if timeout <= 0 || timeout > 2*time.Second {
		timeout = 2 * time.Second
	}
	return &StatusCollector{dir: socketDir, timeout: timeout}
}

func (c *StatusCollector) query(ctx context.Context, daemon, cmd string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	d := &net.Dialer{}
	conn, err := d.DialContext(ctx, "unix", filepath.Join(c.dir, daemon+".vty"))
	if err != nil {
		return "", err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return "", err
	}
	if _, err := command(conn, "enable"); err != nil {
		return "", err
	}
	return command(conn, cmd)
}

func (c *StatusCollector) Collect(ctx context.Context) RuntimeStatus {
	c.mu.Lock()
	defer c.mu.Unlock()
	s := RuntimeStatus{
		Daemons:  map[string]bool{"bgpd": false, "bfdd": false, "zebra": false},
		BGPPeers: map[string]BGPInfo{},
		BFDPeers: map[string]bool{},
	}

	// bgpd: query both address families and merge the per-neighbor state.
	for _, cmd := range []string{
		"show bgp ipv4 unicast summary json",
		"show bgp ipv6 unicast summary json",
	} {
		text, err := c.query(ctx, "bgpd", cmd)
		if err != nil {
			continue
		}
		var summary struct {
			Peers map[string]struct {
				State    string `json:"state"`
				RemoteAS uint32 `json:"remoteAs"`
			} `json:"peers"`
		}
		if json.Unmarshal([]byte(text), &summary) != nil {
			continue
		}
		s.Daemons["bgpd"] = true
		for peer, info := range summary.Peers {
			merged := s.BGPPeers[peer]
			if merged.RemoteAS == 0 {
				merged.RemoteAS = info.RemoteAS
			}
			merged.Established = merged.Established || strings.EqualFold(info.State, "Established")
			s.BGPPeers[peer] = merged
		}
	}

	if text, err := c.query(ctx, "bfdd", "show bfd peers json"); err == nil {
		if peers, ok := parseBFDPeers(text); ok {
			s.Daemons["bfdd"] = true
			for _, peer := range peers {
				if peer.Peer == "" || (peer.VRF != "" && peer.VRF != "default") {
					continue
				}
				up := strings.EqualFold(peer.Status, "up")
				s.BFDPeers[peer.Peer] = s.BFDPeers[peer.Peer] || up
			}
		}
	}

	if text, err := c.query(ctx, "zebra", "show interface json"); err == nil && json.Valid([]byte(text)) {
		s.Daemons["zebra"] = true
	}
	// Keep previously observed peers visible as down while their daemon is
	// unreachable so alerts and dashboards do not silently lose the series.
	if s.Daemons["bgpd"] {
		c.bgpPeers = make(map[string]BGPInfo, len(s.BGPPeers))
		for peer, info := range s.BGPPeers {
			c.bgpPeers[peer] = info
		}
		c.lastBGPUp = true
	} else if c.lastBGPUp {
		for peer, info := range c.bgpPeers {
			info.Established = false
			s.BGPPeers[peer] = info
		}
	}
	if s.Daemons["bfdd"] {
		c.bfdPeers = make(map[string]bool, len(s.BFDPeers))
		for peer, up := range s.BFDPeers {
			c.bfdPeers[peer] = up
		}
		c.lastBFDUp = true
	} else if c.lastBFDUp {
		for peer := range c.bfdPeers {
			s.BFDPeers[peer] = false
		}
	}
	return s
}

type bfdPeer struct {
	Peer   string `json:"peer"`
	Status string `json:"status"`
	VRF    string `json:"vrf"`
}

func parseBFDPeers(text string) ([]bfdPeer, bool) {
	var peers []bfdPeer
	if json.Unmarshal([]byte(text), &peers) == nil {
		return peers, true
	}
	var wrapped struct {
		Peers []bfdPeer `json:"peers"`
	}
	if json.Unmarshal([]byte(text), &wrapped) == nil && wrapped.Peers != nil {
		return wrapped.Peers, true
	}
	return nil, false
}
