package frr

import (
	"bufio"
	"context"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func serveVTY(t *testing.T, dir, name string, replies map[string]string) net.Listener {
	t.Helper()
	l, err := net.Listen("unix", filepath.Join(dir, name+".vty"))
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				reader := bufio.NewReader(c)
				for {
					cmd, err := reader.ReadString(0)
					if err != nil {
						return
					}
					cmd = cmd[:len(cmd)-1]
					reply, ok := replies[cmd]
					if !ok {
						reply = ""
					}
					if _, err := c.Write([]byte(reply + "\x00\x00\x00\x00")); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return l
}

func TestStatusCollector(t *testing.T) {
	t.Chdir(t.TempDir())
	dir := "."
	serveVTY(t, dir, "bgpd", map[string]string{
		"show bgp ipv4 unicast summary json": `{"peers":{"192.0.2.1":{"state":"Established","remoteAs":64512},"192.0.2.2":{"state":"Active","remoteAs":64513}}}`,
		"show bgp ipv6 unicast summary json": `{"peers":{"192.0.2.1":{"state":"Established","remoteAs":64512}}}`,
	})
	serveVTY(t, dir, "bfdd", map[string]string{
		"show bfd peers json": `[{"peer":"192.0.2.1","status":"up","vrf":"default"},{"peer":"192.0.2.2","status":"down","vrf":"default"}]`,
	})
	serveVTY(t, dir, "zebra", map[string]string{
		"show interface json": `{"eth0":{}}`,
	})
	c := NewStatusCollector(dir, time.Second)
	got := c.Collect(context.Background())
	require.True(t, got.Daemons["bgpd"])
	require.True(t, got.Daemons["bfdd"])
	require.True(t, got.Daemons["zebra"])
	require.Equal(t, BGPInfo{RemoteAS: 64512, Established: true}, got.BGPPeers["192.0.2.1"])
	require.Equal(t, BGPInfo{RemoteAS: 64513, Established: false}, got.BGPPeers["192.0.2.2"])
	require.True(t, got.BFDPeers["192.0.2.1"])
	require.False(t, got.BFDPeers["192.0.2.2"])
}

func TestStatusCollectorRetainsPeersWhileDaemonDown(t *testing.T) {
	t.Chdir(t.TempDir())
	dir := "."
	bgpd := serveVTY(t, dir, "bgpd", map[string]string{
		"show bgp ipv4 unicast summary json": `{"peers":{"192.0.2.1":{"state":"Established","remoteAs":64512}}}`,
	})
	bfdd := serveVTY(t, dir, "bfdd", map[string]string{
		"show bfd peers json": `[{"peer":"192.0.2.1","status":"up","vrf":"default"}]`,
	})
	c := NewStatusCollector(dir, time.Second)
	first := c.Collect(context.Background())
	require.True(t, first.BGPPeers["192.0.2.1"].Established)
	require.True(t, first.BFDPeers["192.0.2.1"])

	_ = bgpd.Close()
	_ = bfdd.Close()
	second := c.Collect(context.Background())
	require.False(t, second.Daemons["bgpd"])
	require.False(t, second.Daemons["bfdd"])
	require.Equal(t, BGPInfo{RemoteAS: 64512, Established: false}, second.BGPPeers["192.0.2.1"])
	require.False(t, second.BFDPeers["192.0.2.1"])
}

func TestStatusCollectorReportsMissingDaemons(t *testing.T) {
	got := NewStatusCollector(".", time.Second).Collect(context.Background())
	require.False(t, got.Daemons["bgpd"])
	require.False(t, got.Daemons["bfdd"])
	require.False(t, got.Daemons["zebra"])
	require.Empty(t, got.BGPPeers)
	require.Empty(t, got.BFDPeers)
}
