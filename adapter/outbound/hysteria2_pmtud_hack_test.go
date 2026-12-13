package outbound

import (
	"reflect"
	"testing"
	"unsafe"

	"github.com/metacubex/mihomo/common/structure"
	"github.com/metacubex/quic-go"
)

func TestHysteria2PMTUDOptionDecode(t *testing.T) {
	decoder := structure.NewDecoder(structure.Option{TagName: "proxy", WeaklyTypedInput: true, KeyReplacer: structure.DefaultKeyReplacer})
	option := &Hysteria2Option{}
	err := decoder.Decode(map[string]any{
		"name":                  "hy2",
		"type":                  "hysteria2",
		"server":                "127.0.0.1",
		"port":                  443,
		"password":              "secret",
		"disable-mtu-discovery": true,
		"initial-packet-size":   1300,
	}, option)
	if err != nil {
		t.Fatal(err)
	}
	if !option.DisableMTUDiscovery {
		t.Fatal("DisableMTUDiscovery not decoded")
	}
	if option.InitialPacketSize != 1300 {
		t.Fatalf("InitialPacketSize = %d, want 1300", option.InitialPacketSize)
	}

	cfg := &quic.Config{}
	option.Hysteria2PMTUDOption.applyToQUICConfig(cfg)
	if !cfg.DisablePathMTUDiscovery {
		t.Fatal("DisablePathMTUDiscovery not applied to quic.Config")
	}
	if cfg.InitialPacketSize != 1300 {
		t.Fatalf("cfg.InitialPacketSize = %d, want 1300", cfg.InitialPacketSize)
	}
}

// Regression test: sing-quic's NewClient overwrites
// DisablePathMTUDiscovery based on GOOS, so the hack must re-apply
// after construction. Verify the config the client actually holds
// (read at dial time) carries our values.
func TestHysteria2PMTUDSurvivesNewClient(t *testing.T) {
	option := Hysteria2Option{
		Name:     "hy2",
		Server:   "127.0.0.1",
		Port:     443,
		Password: "secret",
		Hysteria2PMTUDOption: Hysteria2PMTUDOption{
			DisableMTUDiscovery: true,
			InitialPacketSize:   1300,
		},
	}
	outbound, err := NewHysteria2(option)
	if err != nil {
		t.Fatal(err)
	}
	cfg := clientQUICConfig(t, outbound)
	if !cfg.DisablePathMTUDiscovery {
		t.Fatal("DisablePathMTUDiscovery stomped by sing-quic NewClient")
	}
	if cfg.InitialPacketSize != 1300 {
		t.Fatalf("cfg.InitialPacketSize = %d, want 1300", cfg.InitialPacketSize)
	}
}

func clientQUICConfig(t *testing.T, outbound *Hysteria2) *quic.Config {
	t.Helper()
	v := reflect.ValueOf(outbound.client).Elem().FieldByName("quicConfig")
	if !v.IsValid() {
		t.Skip("sing-quic Client has no quicConfig field; update hack")
	}
	return reflect.NewAt(v.Type(), unsafe.Pointer(v.UnsafeAddr())).Elem().Interface().(*quic.Config)
}
