package server

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/osrg/gobgp/v5/api"
	"github.com/osrg/gobgp/v5/pkg/apiutil"
	"github.com/osrg/gobgp/v5/pkg/packet/bgp"
)

func listASPathTestPaths(s *BgpServer, typ api.TableType, prefix string) ([]*apiutil.Path, error) {
	var result []*apiutil.Path
	name := ""
	if typ != api.TableType_TABLE_TYPE_GLOBAL {
		name = "127.0.0.1"
	}
	err := s.ListPath(apiutil.ListPathRequest{
		TableType: typ, Family: bgp.RF_IPv4_UC, Name: name, EnableFiltered: true,
		Prefixes: []*apiutil.LookupPrefix{{Prefix: prefix, LookupOption: apiutil.LOOKUP_EXACT}},
	}, func(_ bgp.NLRI, paths []*apiutil.Path) { result = append(result, paths...) })
	return result, err
}

func TestASPathOptionsResetSession(t *testing.T) {
	ctx := context.Background()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	receiver, sender := NewBgpServer(), NewBgpServer()
	for i, s := range []*BgpServer{receiver, sender} {
		go s.Serve()
		listenPort := int32(-1)
		routerID := "192.0.2.1"
		if i == 0 {
			listenPort = int32(port)
			routerID = "192.0.2.254"
		}
		require.NoError(t, s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
			Asn: new(uint32(65000 + i)), RouterId: new(routerID), ListenPort: new(listenPort), ListenAddresses: []string{"127.0.0.1"},
		}}))
		t.Cleanup(s.Stop)
	}
	neighbor := &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: new("127.0.0.1"), PeerAsn: new(uint32(65001))},
		Transport: &api.Transport{PassiveMode: new(true), LocalAddress: new("127.0.0.1")},
	}
	require.NoError(t, receiver.AddPeer(ctx, &api.AddPeerRequest{Peer: neighbor}))
	require.NoError(t, sender.AddPeer(ctx, &api.AddPeerRequest{Peer: &api.Peer{
		Conf:      &api.PeerConf{NeighborAddress: new("127.0.0.1"), PeerAsn: new(uint32(65000)), AllowAspathLoopLocal: new(true), AllowOwnAsn: new(uint32(10))},
		Transport: &api.Transport{RemotePort: new(uint32(port)), LocalAddress: new("127.0.0.1")},
		Timers:    &api.Timers{Config: &api.TimersConfig{ConnectRetry: new(uint64(1)), IdleHoldTimeAfterReset: new(uint64(1))}},
	}}))
	for _, s := range []*BgpServer{receiver, sender} {
		waitPeerState(t, s, api.PeerState_SESSION_STATE_ESTABLISHED, 10*time.Second)
	}

	getPeer := func(s *BgpServer) *api.Peer {
		t.Helper()
		var p *api.Peer
		require.NoError(t, s.ListPeer(ctx, &api.ListPeerRequest{Address: "127.0.0.1"}, func(got *api.Peer) { p = got }))
		require.NotNil(t, p)
		return p
	}
	addPath := func(s *BgpServer, prefix string, asns ...uint32) {
		t.Helper()
		nlri, err := bgp.NewIPAddrPrefix(netip.MustParsePrefix(prefix))
		require.NoError(t, err)
		nh, err := bgp.NewPathAttributeNextHop(netip.MustParseAddr("127.0.0.1"))
		require.NoError(t, err)
		results, err := s.AddPath(apiutil.AddPathRequest{Paths: []*apiutil.Path{{
			Family: bgp.RF_IPv4_UC, Nlri: nlri,
			Attrs: []bgp.PathAttributeInterface{bgp.NewPathAttributeOrigin(0), nh, bgp.NewPathAttributeAsPath([]*bgp.AsPathParam{bgp.NewAsPathParam(bgp.BGP_ASPATH_ATTR_TYPE_SEQ, asns)})},
		}}})
		require.NoError(t, err)
		require.Len(t, results, 1)
		for _, result := range results {
			require.NoError(t, result.Error)
		}
	}
	waitPaths := func(s *BgpServer, typ api.TableType, prefix string, count int) {
		t.Helper()
		require.EventuallyWithT(t, func(c *assert.CollectT) {
			paths, err := listASPathTestPaths(s, typ, prefix)
			assert.NoError(c, err)
			assert.Len(c, paths, count)
		}, 10*time.Second, 10*time.Millisecond)
	}

	const inbound = "10.0.0.0/24"
	addPath(sender, inbound, 65000)
	waitPaths(receiver, api.TableType_TABLE_TYPE_ADJ_IN, inbound, 1)
	waitPaths(receiver, api.TableType_TABLE_TYPE_GLOBAL, inbound, 0)
	const outbound = "10.0.1.0/24"
	addPath(receiver, outbound, 65001)

	// The new session uses the new options for all the routes. No soft reset
	// is necessary.
	for _, tt := range []struct {
		replacePeerAS, allowLoopLocal bool
		asPath                        []uint32
	}{
		{true, false, []uint32{65000, 65000}},
		{false, true, []uint32{65000, 65001}},
	} {
		flops := getPeer(sender).State.Flops
		neighbor.Conf.AllowOwnAsn = new(uint32(1))
		neighbor.Conf.ReplacePeerAsn, neighbor.Conf.AllowAspathLoopLocal = new(tt.replacePeerAS), new(tt.allowLoopLocal)
		require.NoError(t, receiver.UpdatePeer(ctx, &api.UpdatePeerRequest{Peer: neighbor}))
		require.Eventually(t, func() bool { return getPeer(sender).State.Flops == flops+1 }, 10*time.Second, 10*time.Millisecond)
		waitPaths(receiver, api.TableType_TABLE_TYPE_GLOBAL, inbound, 1)
		waitPaths(sender, api.TableType_TABLE_TYPE_GLOBAL, outbound, 1)

		paths, err := listASPathTestPaths(sender, api.TableType_TABLE_TYPE_GLOBAL, outbound)
		require.NoError(t, err)
		require.Len(t, paths, 1)
		found := false
		for _, attr := range paths[0].Attrs {
			if aspath, ok := attr.(*bgp.PathAttributeAsPath); ok {
				found = true
				require.Len(t, aspath.Value, 1)
				assert.Equal(t, tt.asPath, aspath.Value[0].GetAS())
			}
		}
		assert.True(t, found, "the received route must contain AS_PATH")
	}
}
