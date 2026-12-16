package xray

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/amnezia-vpn/libxtun/goxtun/xray/internal/diagnostics"
	"github.com/xtls/xray-core/common/buf"
	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/protocol"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/common/signal"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/policy"
	"github.com/xtls/xray-core/proxy/vless"
	"github.com/xtls/xray-core/proxy/vless/encoding"
	"github.com/xtls/xray-core/proxy/vless/multiplex"
	"github.com/xtls/xray-core/transport"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/stat"

	vlessoutbound "github.com/xtls/xray-core/proxy/vless/outbound"
)

const maxDedicatedDNSPools = 8

// legacyDNSMux multiplexes UDP/53 traffic on iOS and macOS for VLESS Vision over TCP with REALITY.
//
// On older Xray servers, concurrent mux sessions can race when writing to a
// shared VisionWriter. We leave the VLESS flow empty so the server uses its
// regular writer. Vision accounts accept an empty-flow mux only if the first
// frame looks like XUDP (UDP, session ID 0). We open and immediately close
// session 0 without sending any payload, then let Xray manage sessions 1 and up.
//
// XUDP check: https://github.com/XTLS/Xray-core/blob/v26.7.11/proxy/vless/inbound/inbound.go#L180
// Upstream fix: https://github.com/XTLS/Xray-core/commit/5745dea2b44f9c69317099e73ed8c899bbf4393f
type legacyDNSMux struct {
	owner  *Instance
	ctx    context.Context
	stop   context.CancelFunc
	server *protocol.ServerSpec
	dialer internet.Dialer
	idle   time.Duration

	mu    sync.Mutex
	pools map[xnet.Destination]*multiplex.Pool
}

func (m *legacyDNSMux) Close() error {
	m.stop()
	return nil
}

// legacyBootstrap lets old Vision servers accept an empty-flow UDP mux.
func legacyBootstrap(target xnet.Destination) (*buf.Buffer, error) {
	b := buf.New()

	start := multiplex.FrameMetadata{
		SessionID:     0,
		SessionStatus: multiplex.SessionStatusNew,
		Target:        target,
	}

	end := multiplex.FrameMetadata{
		SessionID:     0,
		SessionStatus: multiplex.SessionStatusEnd,
	}

	if err := start.WriteTo(b); err != nil {
		b.Release()
		return nil, err
	}

	if err := end.WriteTo(b); err != nil {
		b.Release()
		return nil, err
	}

	return b, nil
}

func newLegacyDNSMux(
	ctx context.Context,
	owner *Instance,
	cfg *vlessoutbound.Config,
) (*legacyDNSMux, error) {
	server, err := protocol.NewServerSpecFromPB(cfg.Vnext)
	if err != nil {
		return nil, err
	}

	account := server.User.Account.(*vless.MemoryAccount)
	if account.Encryption != "" && account.Encryption != "none" {
		return nil, errors.New("legacy DNS mux requires encryption=none")
	}

	dialer, ok := session.FullHandlerFromContext(ctx).(internet.Dialer)
	if !ok {
		return nil, errors.New("legacy DNS mux requires an outbound dialer")
	}

	pm := core.MustFromContext(ctx).GetFeature(policy.ManagerType()).(policy.Manager)

	ctx, cancel := context.WithCancel(ctx)

	return &legacyDNSMux{
		owner:  owner,
		ctx:    ctx,
		stop:   cancel,
		server: server,
		dialer: dialer,
		idle:   pm.ForLevel(server.User.Level).Timeouts.ConnectionIdle,
		pools:  make(map[xnet.Destination]*multiplex.Pool),
	}, nil
}

// Match VLESS dial retries while allowing tunnel shutdown to interrupt backoff.
func (m *legacyDNSMux) dial(ctx context.Context) (stat.Connection, error) {
	const attempts = 5

	for attempt := 0; ; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}

		conn, err := m.dialer.Dial(ctx, m.server.Destination)
		if err == nil || attempt == attempts-1 {
			return conn, err
		}

		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
		}
	}
}

func (m *legacyDNSMux) open(
	parent context.Context,
	target xnet.Destination,
) (context.Context, *transport.Link, error) {
	parent = session.ContextWithOutbounds(parent, []*session.Outbound{{
		Target:        m.server.Destination,
		Name:          "vless",
		CanSpliceCopy: 3,
	}})

	ctx, task, err := m.owner.beginOutbound(parent)
	if err != nil {
		return nil, nil, err
	}
	ctx = context.WithValue(ctx, socketOwnerKey{}, m.owner)

	conn, err := m.dial(ctx)
	if err != nil {
		m.owner.endOutbound(task)
		return nil, nil, err
	}

	activity := signal.CancelAfterInactivity(ctx, task.cancel, m.idle)
	context.AfterFunc(ctx, func() {
		conn.Close()
		activity.SetTimeout(0)
		m.owner.endOutbound(task)
	})

	fail := func(err error) (context.Context, *transport.Link, error) {
		task.cancel()
		return nil, nil, err
	}

	request := &protocol.RequestHeader{
		Version: encoding.Version,
		User:    m.server.User,
		Command: protocol.RequestCommandMux,
	}
	writer := buf.NewBufferedWriter(buf.NewWriter(conn))
	if err := encoding.EncodeRequestHeader(writer, request, &encoding.Addons{}); err != nil {
		return fail(err)
	}

	bootstrap, err := legacyBootstrap(target)
	if err != nil {
		return fail(err)
	}

	if err := writer.WriteMultiBuffer(buf.MultiBuffer{bootstrap}); err != nil {
		return fail(err)
	}

	// Flush the VLESS header and complete UDP0 bootstrap before real sessions.
	if err := writer.SetBuffered(false); err != nil {
		return fail(err)
	}

	link, err := multiplex.OpenLink(
		ctx, task.cancel, writer, activity,
		func() (buf.Reader, error) {
			addons, err := encoding.DecodeResponseHeader(conn, request)
			if err != nil {
				return nil, err
			}
			return encoding.DecodeBodyAddons(conn, request, addons), nil
		},
	)
	if err != nil {
		return fail(err)
	}

	return ctx, link, nil
}

func (m *legacyDNSMux) Process(
	ctx context.Context,
	link *transport.Link,
	_ internet.Dialer,
) error {
	outs := session.OutboundsFromContext(ctx)
	if len(outs) == 0 {
		return errors.New("legacy DNS mux: missing target")
	}

	target := outs[len(outs)-1].Target

	m.mu.Lock()
	key := target
	if len(m.pools) >= maxDedicatedDNSPools && m.pools[key] == nil {
		key = xnet.Destination{} // extra resolvers => one pool
	}

	pool := m.pools[key]
	if pool == nil {
		pool = multiplex.NewPool(
			m.ctx,
			multiplex.ClientStrategy{
				MaxConcurrency: 128,
				MaxConnection:  1024,
			},
			func(ctx context.Context) (context.Context, *transport.Link, error) {
				p := m.owner.profile
				if p == nil {
					return m.open(ctx, target)
				}
				resolver := "shared"
				if key.IsValid() {
					resolver = key.NetAddr()
				}
				ctx = p.WithOpenID(ctx)
				start := time.Now()
				parent, link, err := m.open(ctx, target)
				p.RecordTiming(ctx, "dns_open", resolver, start, err)
				return parent, link, err
			},
		)
		m.pools[key] = pool
	}
	m.mu.Unlock()

	admit := pool.Admit
	if a, ok := ctx.Value(udpActivityKey{}).(*diagnostics.UDPActivity); ok {
		admit = func(ctx context.Context, s *multiplex.Session) error {
			start := time.Now()
			err := pool.Admit(ctx, s)
			a.RecordAdmit(time.Since(start), err)
			return err
		}
	}
	return multiplex.Dispatch(ctx, link, admit)
}
