// Package frr manages dedicated network statements through bgpd's local VTY.
package frr

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Route struct {
	socket, router, family, network string
	timeout                         time.Duration
	mu                              sync.RWMutex
	announced                       bool
	unconfirmed                     atomic.Bool
	last                            time.Time
}

func NewRoute(socket string, asn uint32, prefix string, timeout time.Duration) (*Route, error) {
	p, err := netip.ParsePrefix(prefix)
	if err != nil || p != p.Masked() || p.Addr().Is4In6() || prefix != p.String() || asn == 0 || timeout <= 0 {
		return nil, errors.New("invalid FRR prefix, local AS or timeout")
	}
	family := "ipv4"
	if p.Addr().Is6() {
		family = "ipv6"
	}
	return &Route{socket: socket, router: fmt.Sprintf("router bgp %d", asn), family: "address-family " + family + " unicast", network: "network " + prefix, timeout: timeout}, nil
}

// VTY commands end with NUL. Responses end with three NULs and a status byte.
// Never expose the response in errors: running config may contain credentials.
func command(c net.Conn, cmd string) (string, error) {
	if _, err := io.WriteString(c, cmd+"\x00"); err != nil {
		return "", err
	}
	reader := bufio.NewReader(io.LimitReader(c, 4<<20))
	text, err := reader.ReadString(0)
	if err != nil {
		return "", err
	}
	var trailer [3]byte
	if _, err = io.ReadFull(reader, trailer[:]); err != nil {
		return "", err
	}
	if trailer != [3]byte{} {
		return "", fmt.Errorf("bgpd rejected %q (status %d)", cmd, trailer[2])
	}
	return strings.TrimSuffix(text, "\x00"), nil
}

// Inspect the exact default-VRF stanza before entering configuration mode.
// Never create a missing AS or replace a network with operator-owned options.
func (r *Route) present(config string) (bool, error) {
	var found, inRouter, inFamily bool
	for _, line := range strings.Split(config, "\n") {
		text := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(text, "router bgp "):
			inRouter = text == r.router
			found = found || inRouter
			inFamily = false
		case text == "exit":
			inRouter = false
		case strings.HasPrefix(text, "address-family "):
			inFamily = text == r.family
		case text == "exit-address-family":
			inFamily = false
		case inRouter && inFamily && text == r.network:
			return true, nil
		case inRouter && inFamily && strings.HasPrefix(text, r.network+" "):
			return false, errors.New("refusing to change a network with additional options")
		}
	}
	if !found {
		return false, errors.New("FRR default BGP instance missing or AS mismatch")
	}
	return false, nil
}

func (r *Route) reconcile(ctx context.Context, want bool) (changed bool, result error) {
	defer func() { r.unconfirmed.Store(result != nil) }()
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", r.socket)
	if err != nil {
		return false, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	deadline, _ := ctx.Deadline()
	if err := c.SetDeadline(deadline); err != nil {
		return false, err
	}
	if _, err = command(c, "enable"); err != nil {
		return false, err
	}
	read := func() (bool, error) {
		cfg, err := command(c, "show running-config")
		if err != nil {
			return false, err
		}
		return r.present(cfg)
	}
	before, err := read()
	if err != nil {
		return false, err
	}
	if before != want {
		change := r.network
		if !want {
			change = "no " + change
		}
		for _, cmd := range []string{"configure terminal", r.router, r.family, change, "end"} {
			if _, err = command(c, cmd); err != nil {
				return false, err
			}
		}
		after, err := read()
		if err != nil {
			return false, err
		}
		if after != want {
			return false, errors.New("FRR network change not confirmed")
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if before != want || r.announced != want {
		r.last = time.Now()
	}
	r.announced = want
	return before != want, nil
}

func (r *Route) AnnounceRoutesChanged(ctx context.Context) (bool, error) {
	return r.reconcile(ctx, true)
}
func (r *Route) WithdrawRoutesChanged(ctx context.Context) (bool, error) {
	return r.reconcile(ctx, false)
}
func (r *Route) ForceWithdrawRoutes(ctx context.Context) error {
	_, err := r.reconcile(ctx, false)
	return err
}
func (r *Route) Unconfirmed() bool         { return r.unconfirmed.Load() }
func (r *Route) IsAnnounced() bool         { r.mu.RLock(); defer r.mu.RUnlock(); return r.announced }
func (r *Route) LastChangeTime() time.Time { r.mu.RLock(); defer r.mu.RUnlock(); return r.last }
