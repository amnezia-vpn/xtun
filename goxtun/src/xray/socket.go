package xray

import (
	"context"
	"errors"
	"net"
	"sync"
	"syscall"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/transport/internet"
)

type socketDialer struct{}

func (*socketDialer) DestIpAddress() net.IP {
	return nil
}

func (d *socketDialer) Dial(
	ctx context.Context,
	src xnet.Address,
	dest xnet.Destination,
	sockopt *internet.SocketConfig,
) (net.Conn, error) {
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}

	owner, err := socketOwnerFromContext(ctx)
	if err != nil {
		return nil, err
	}

	var conn net.Conn
	switch dest.Network {
	case xnet.Network_TCP:
		conn, err = dialTCP(ctx, owner, src, dest, sockopt)
	case xnet.Network_UDP:
		conn, err = dialUDP(ctx, owner, src, dest, sockopt)
	default:
		return nil, errors.New("xray: unsupported network")
	}
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		conn.Close()
		return nil, ctx.Err()
	}

	if !owner.trackSocket(conn) {
		conn.Close()
		return nil, net.ErrClosed
	}

	return conn, nil
}

type socketOwnerKey struct{}

var registerSocketHook = sync.OnceFunc(func() {
	internet.UseAlternativeSystemDialer(&socketDialer{})
})

func (i *Instance) controlSocket(
	network string,
	address string,
	raw syscall.RawConn,
) error {
	i.socketMu.Lock()

	if i.socketCallbacksClosed {
		i.socketMu.Unlock()
		return net.ErrClosed
	}

	i.socketCalls.Add(1)
	i.socketMu.Unlock()

	defer i.socketCalls.Done()

	return raw.Control(func(fd uintptr) {
		i.callbacks.Socket(int(fd))
	})
}

func socketOwnerFromContext(ctx context.Context) (*Instance, error) {
	i, ok := ctx.Value(socketOwnerKey{}).(*Instance)
	if !ok || i == nil {
		return nil, errors.New("xray: missing socket owner")
	}

	return i, nil
}
