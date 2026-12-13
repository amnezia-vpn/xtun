package xray

import (
	"sync"
	_ "unsafe"

	"net/http"
	"reflect"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/splithttp"

	small "github.com/amnezia-vpn/http2"
	"golang.org/x/net/http2"

	"context"

	"github.com/xtls/xray-core/common/session"
	vless "github.com/xtls/xray-core/proxy/vless/outbound"
	"google.golang.org/protobuf/proto"
)

// Mirrors splithttp.dialerConf.
type xhttpKey struct {
	xnet.Destination
	*internet.MemoryStreamConfig
}

//go:linkname xhttpMu github.com/xtls/xray-core/transport/internet/splithttp.globalDialerAccess
var xhttpMu sync.Mutex

//go:linkname xhttpPools github.com/xtls/xray-core/transport/internet/splithttp.globalDialerMap
var xhttpPools map[xhttpKey]*splithttp.XmuxManager

//go:linkname createHTTPClient github.com/xtls/xray-core/transport/internet/splithttp.createHTTPClient
func createHTTPClient(xnet.Destination, *internet.MemoryStreamConfig) splithttp.DialerClient

func useSmallHTTP2(c splithttp.DialerClient) {
	d, ok := c.(*splithttp.DefaultDialerClient)
	if !ok {
		return
	}

	f := reflect.ValueOf(d).Elem().FieldByName("client") // I hate it
	if !f.IsValid() || f.Type() != reflect.TypeFor[*http.Client]() || f.IsNil() {
		return
	}

	client := (*http.Client)(f.UnsafePointer()) // I hate it too

	h2, ok := client.Transport.(*http2.Transport)
	if !ok {
		return
	}

	client.Transport = &small.Transport{ // But any other options I hate more
		DialTLSContext:  h2.DialTLSContext,
		IdleConnTimeout: h2.IdleConnTimeout,
		ReadIdleTimeout: h2.ReadIdleTimeout,
	}
}

// mirrors getHTTPClient
func setupXHTTP(ctx context.Context, config any) func() {
	v, ok := config.(*vless.Config)
	s, _ := session.StreamSettingsFromContext(ctx).(*internet.MemoryStreamConfig)
	if !ok || v.Vnext == nil || s == nil || s.ProtocolName != "splithttp" {
		return nil
	}

	cfg, ok := s.ProtocolSettings.(*splithttp.Config)
	if !ok {
		return nil
	}

	dest := xnet.TCPDestination(v.Vnext.Address.AsAddress(), xnet.Port(v.Vnext.Port))
	key := xhttpKey{dest, s}

	xhttpMu.Lock()
	defer xhttpMu.Unlock()

	if xhttpPools == nil {
		xhttpPools = make(map[xhttpKey]*splithttp.XmuxManager)
	}

	if xhttpPools[key] != nil {
		return nil
	}

	xmux := cfg.Xmux
	if xmux == nil {
		xmux = &splithttp.XmuxConfig{}
	}

	pool := splithttp.NewXmuxManager(*proto.CloneOf(xmux), func() splithttp.XmuxConn {
		c := createHTTPClient(dest, s)
		useSmallHTTP2(c)
		return c
	})

	xhttpPools[key] = pool

	return func() {
		xhttpMu.Lock()
		if xhttpPools[key] == pool {
			delete(xhttpPools, key)
		}
		xhttpMu.Unlock()
	}
}
