package direct

import (
	"context"
	"net"
	"sync"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	udpIdleTimeout   = 300 * time.Second
	maxUDPPacketSize = 65535
)

func (i *Instance) initUDP(ctx context.Context) {
	i.stack.SetTransportProtocolHandler(
		udp.ProtocolNumber,
		func(id stack.TransportEndpointID, pkt *stack.PacketBuffer) bool {
			request := udp.NewForwarderRequest(i.stack, id, pkt)
			return i.acceptUDP(ctx, request)
		},
	)
}

func (i *Instance) acceptUDP(ctx context.Context, request *udp.ForwarderRequest) bool {
	if !i.beginFlow(ctx) {
		return true
	}

	id := request.ID()

	var queue waiter.Queue
	endpoint, udpErr := request.CreateEndpoint(&queue)
	if udpErr != nil {
		stopping := ctx.Err() != nil
		if !stopping {
			i.callbacks.Error("direct: UDP endpoint: " + udpErr.String())
		}

		i.endFlow()
		return stopping
	}

	conn := gonet.NewUDPConn(&queue, endpoint)

	i.workers.Go(func() {
		defer i.endFlow()
		defer conn.Close()

		if ctx.Err() != nil {
			return
		}

		i.handleUDP(ctx, conn, id)
	})

	return true
}

func (i *Instance) handleUDP(ctx context.Context, conn *gonet.UDPConn, id stack.TransportEndpointID) {
	remote, err := i.dial(ctx, "udp", id)
	if err != nil {
		if ctx.Err() == nil {
			i.callbacks.Verbose("direct: UDP dial: " + err.Error())
		}
		return
	}
	defer remote.Close()

	stop := context.AfterFunc(ctx, func() {
		conn.Close()
		remote.Close()
	})
	defer stop()

	var wg sync.WaitGroup
	wg.Go(func() {
		copyUDP(remote, conn)
	})
	wg.Go(func() {
		copyUDP(conn, remote)
	})
	wg.Wait()
}

func copyUDP(dst, src net.Conn) {
	buf := make([]byte, maxUDPPacketSize)

	for {
		src.SetReadDeadline(time.Now().Add(udpIdleTimeout))

		n, err := src.Read(buf)
		if err != nil {
			return
		}

		if _, err := dst.Write(buf[:n]); err != nil {
			return
		}

		dst.SetReadDeadline(time.Now().Add(udpIdleTimeout))
	}
}
