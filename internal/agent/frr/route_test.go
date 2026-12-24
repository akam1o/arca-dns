package frr

import (
	"bufio"
	"context"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestRouteOwnership(t *testing.T) {
	for _, p := range []string{"192.0.2.1/24", "::ffff:192.0.2.1/128", "::/0\nend", "bad"} {
		_, err := NewRoute("s", 64511, p, time.Second)
		require.Error(t, err)
	}
	r, err := NewRoute("s", 64511, "2001:db8::/48", time.Second)
	require.NoError(t, err)
	require.Equal(t, "address-family ipv6 unicast", r.family)
	_, err = r.present("router bgp 64511 vrf other\n")
	require.Error(t, err)
	cfg := "router bgp 64511\n address-family ipv6 unicast\n  network 2001:db8::/48"
	_, err = r.present(cfg + " route-map private")
	require.Error(t, err)
	has, err := r.present(cfg)
	require.NoError(t, err)
	require.True(t, has)
}

func TestVTYLifecycle(t *testing.T) {
	t.Chdir(t.TempDir())
	l, err := net.Listen("unix", "bgpd.vty")
	require.NoError(t, err)
	defer l.Close()
	r, err := NewRoute("bgpd.vty", 64511, "192.0.2.53/32", time.Second)
	require.NoError(t, err)
	const base = "router bgp 64511\n address-family ipv4 unicast\n"
	const network = "network 192.0.2.53/32"
	for _, step := range []struct {
		before, change, after string
		want, fail            bool
	}{
		{"", "", "", false, false},
		{"", network, network, true, false},
		{network, "", network, true, false},
		{"", network, network, true, false}, // bgpd restarted
		{network, "no " + network, network, false, true},
		{network, "no " + network, "", false, false},
	} {
		done := make(chan error, 1)
		go func() {
			_, err := r.reconcile(context.Background(), step.want)
			done <- err
		}()
		c, err := l.Accept()
		require.NoError(t, err)
		require.NoError(t, c.SetDeadline(time.Now().Add(time.Second)))
		reader := bufio.NewReader(c)
		expect := func(cmd, reply string) {
			got, err := reader.ReadString(0)
			require.NoError(t, err)
			require.Equal(t, cmd+"\x00", got)
			_, err = c.Write([]byte(reply + "\x00\x00\x00\x00"))
			require.NoError(t, err)
		}
		expect("enable", "")
		expect("show running-config", base+step.before)
		if step.change != "" {
			for _, cmd := range []string{"configure terminal", "router bgp 64511", "address-family ipv4 unicast", step.change, "end"} {
				expect(cmd, "")
			}
			expect("show running-config", base+step.after)
		}
		require.NoError(t, c.Close())
		require.Equal(t, step.fail, <-done != nil)
		require.Equal(t, step.fail, r.Unconfirmed())
		require.Equal(t, step.after != "", r.IsAnnounced())
	}
}
