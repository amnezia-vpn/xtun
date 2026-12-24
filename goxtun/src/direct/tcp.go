package direct

import (
	"context"
	"io"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	maxTCPInFlight = 2048
	tcpWaitTimeout = 60 * time.Second
)

type tcpConn interface {
	net.Conn
	CloseRead() error
	CloseWrite() error
}

func (i *Instance) initTCP(ctx context.Context) {
	forwarder := tcp.NewForwarder(
		i.stack,
		0,
		maxTCPInFlight,
		func(request *tcp.ForwarderRequest) {
			i.handleTCP(ctx, request)
		},
	)

	i.stack.SetTransportProtocolHandler(
		tcp.ProtocolNumber,
		forwarder.HandlePacket,
	)
}

func (i *Instance) handleTCP(ctx context.Context, request *tcp.ForwarderRequest) {
	if !i.beginFlow(ctx) {
		request.Complete(false)
		return
	}
	defer i.endFlow()

	id := request.ID()

	var queue waiter.Queue

	endpoint, tcpErr := request.CreateEndpoint(&queue)
	if tcpErr != nil {
		stopping := ctx.Err() != nil
		request.Complete(!stopping)

		if !stopping {
			i.callbacks.Error("direct: TCP handshake: " + tcpErr.String())
		}
		return
	}

	request.Complete(false)

	conn := gonet.NewTCPConn(&queue, endpoint)
	defer conn.Close()

	remote, err := i.dial(ctx, "tcp", id)
	if err != nil {
		if ctx.Err() == nil {
			i.callbacks.Verbose("direct: TCP dial: " + err.Error())
		}
		return
	}
	defer remote.Close()

	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		remote.Close()
	})
	defer stop()

	relayTCP(conn, remote.(*net.TCPConn))
}

func relayTCP(conn, remote tcpConn) {
	var wg sync.WaitGroup
	wg.Go(func() {
		copyTCP(remote, conn)
	})
	wg.Go(func() {
		copyTCP(conn, remote)
	})
	wg.Wait()
}

func copyTCP(dst, src tcpConn) {
	io.Copy(dst, src)
	src.CloseRead()
	dst.CloseWrite()
	dst.SetReadDeadline(time.Now().Add(tcpWaitTimeout))
}
