package outbound

import (
	"github.com/metacubex/quic-go"
)

// Fork-local hack: expose QUIC Path MTU Discovery controls for Hysteria2.
//
// Upstream mihomo does not expose these for hysteria2 (hysteria v1 has
// disable-mtu-discovery, sing-box has disable_path_mtu_discovery).
// Needed when the path cannot carry large QUIC packets, e.g. hy2 over
// udp2raw, where oversized inner packets fragment or fail to send.
//
// Kept in a separate file with only two one-line hooks in hysteria2.go
// (the embedded option struct and the apply call in NewHysteria2) so
// that merging upstream changes stays conflict-free.
//
// The apply call must run AFTER hysteria2.NewClient: sing-quic's
// NewClient unconditionally overwrites DisablePathMTUDiscovery based
// on GOOS (enabled on linux/windows/android/darwin), stomping any
// value set beforehand. The client keeps the same *quic.Config
// pointer and reads it at dial time, so re-applying after
// construction sticks.
type Hysteria2PMTUDOption struct {
	DisableMTUDiscovery bool `proxy:"disable-mtu-discovery,omitempty"`
	InitialPacketSize   int  `proxy:"initial-packet-size,omitempty"`
}

func (o Hysteria2PMTUDOption) applyToQUICConfig(cfg *quic.Config) {
	cfg.DisablePathMTUDiscovery = o.DisableMTUDiscovery
	if o.InitialPacketSize > 0 {
		cfg.InitialPacketSize = uint16(o.InitialPacketSize)
	}
}
