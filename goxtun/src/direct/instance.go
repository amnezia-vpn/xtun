package direct

import (
	"context"
	"fmt"
	"math"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
)

type Event int

const (
	EventUp        Event = 1
	EventDown      Event = 2
	EventMTUUpdate Event = 4
)

const (
	outboundQueueSize             = 1024
	initialMTU        uint32      = 1500
	nicID             tcpip.NICID = 1
	dialTimeout                   = 16 * time.Second
)

type Callbacks struct {
	Read    func([]byte) (int, error)
	Write   func([]byte) (int, error)
	MTU     func() (int, error)
	Verbose func(string)
	Error   func(string)
	Socket  func(int)
}

type Instance struct {
	stack     *stack.Stack
	endpoint  *channel.Endpoint
	callbacks Callbacks
	dialer    net.Dialer

	cancel                context.CancelFunc
	closeOnce             sync.Once
	workers               sync.WaitGroup
	socketMu              sync.Mutex
	socketCallbacksClosed bool
	socketCalls           sync.WaitGroup

	up       atomic.Bool
	upNotify chan struct{}
	events   chan Event
	done     <-chan struct{}

	flowMu      sync.Mutex
	stopping    bool
	activeFlows int
	flowsDone   chan struct{}
}

func NewInstance(callbacks Callbacks) (*Instance, error) {
	endpoint := channel.New(outboundQueueSize, initialMTU, "")

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{
			ipv4.NewProtocol,
			ipv6.NewProtocol,
		},
		TransportProtocols: []stack.TransportProtocolFactory{
			tcp.NewProtocol,
			udp.NewProtocol,
		},
	})

	if err := setupNIC(s, endpoint); err != nil {
		endpoint.Close()
		s.Destroy()
		return nil, err
	}

	ctx, cancel := context.WithCancel(context.Background())

	i := &Instance{
		stack:     s,
		endpoint:  endpoint,
		callbacks: callbacks,
		cancel:    cancel,
		events:    make(chan Event),
		upNotify:  make(chan struct{}, 1),
		done:      ctx.Done(),
		flowsDone: make(chan struct{}),
	}
	i.dialer = net.Dialer{
		Timeout: dialTimeout,
		Control: i.controlSocket,
	}

	i.initTCP(ctx)
	i.initUDP(ctx)

	i.workers.Go(func() {
		i.runEvents(ctx)
	})

	i.workers.Go(func() {
		i.runRead(ctx)
	})

	i.workers.Go(func() {
		i.runWrite(ctx)
	})

	return i, nil
}

func setupNIC(s *stack.Stack, endpoint *channel.Endpoint) error {
	if err := s.CreateNIC(nicID, endpoint); err != nil {
		return fmt.Errorf("create nic: %s", err.String())
	}

	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: nicID},
		{Destination: header.IPv6EmptySubnet, NIC: nicID},
	})

	if err := s.SetPromiscuousMode(nicID, true); err != nil {
		return fmt.Errorf("enable promiscuous mode: %s", err.String())
	}

	if err := s.SetSpoofing(nicID, true); err != nil {
		return fmt.Errorf("enable spoofing: %s", err.String())
	}

	return nil
}

func (i *Instance) Stop() {
	i.flowMu.Lock()

	if i.stopping {
		i.flowMu.Unlock()
		return
	}

	i.stopping = true

	if i.activeFlows == 0 {
		close(i.flowsDone)
	} else {
		i.workers.Go(i.abortFlows)
	}

	i.flowMu.Unlock()

	i.cancel()
}

func (i *Instance) TriggerEvent(event Event) {
	select {
	case <-i.done:
		return
	case i.events <- event:
	}
}

func (i *Instance) Close() {
	i.closeOnce.Do(func() {
		i.Stop()
		i.workers.Wait()
		i.waitSocketCallbacks()
		i.endpoint.Close()
		i.stack.Destroy()
	})
}

func (i *Instance) updateMTU(ctx context.Context) error {
	mtu, err := i.callbacks.MTU()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if mtu <= 0 || uint64(mtu) > math.MaxUint32 {
		return fmt.Errorf("invalid mtu: %d", mtu)
	}

	if err := i.stack.SetNICMTU(nicID, uint32(mtu)); err != nil {
		return fmt.Errorf("set NIC MTU: %s", err.String())
	}

	return nil
}

func (i *Instance) runEvents(ctx context.Context) {
	defer i.up.Store(false)

	for {
		select {
		case <-ctx.Done():
			return

		case event := <-i.events:
			if ctx.Err() != nil {
				return
			}
			switch event {
			case EventDown:
				i.up.Store(false)
			case EventUp, EventMTUUpdate:
				err := i.updateMTU(ctx)
				if ctx.Err() != nil {
					return
				}
				if err != nil {
					i.callbacks.Error("direct: update MTU: " + err.Error())
					continue
				}

				if event == EventUp {
					i.up.Store(true)

					select {
					case i.upNotify <- struct{}{}:
					default:
					}
				}
			}
		}
	}
}

func (i *Instance) beginFlow(ctx context.Context) bool {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()

	if i.stopping || ctx.Err() != nil {
		return false
	}

	i.activeFlows++
	return true
}

func (i *Instance) endFlow() {
	i.flowMu.Lock()
	defer i.flowMu.Unlock()

	i.activeFlows--

	if i.stopping && i.activeFlows == 0 {
		close(i.flowsDone)
	}
}

func (i *Instance) abortFlows() {
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()

	for {
		select {
		case <-i.flowsDone:
			return
		default:
		}

		for _, endpoint := range i.stack.RegisteredEndpoints() {
			endpoint.Abort()
		}

		select {
		case <-i.flowsDone:
			return
		case <-ticker.C:
		}
	}
}

func (i *Instance) dial(ctx context.Context, network string, id stack.TransportEndpointID) (net.Conn, error) {
	address := net.JoinHostPort(id.LocalAddress.String(), strconv.Itoa(int(id.LocalPort)))
	return i.dialer.DialContext(ctx, network, address)
}

func (i *Instance) controlSocket(network string, address string, raw syscall.RawConn) error {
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

func (i *Instance) waitSocketCallbacks() {
	i.socketMu.Lock()
	i.socketCallbacksClosed = true
	i.socketMu.Unlock()
	i.socketCalls.Wait()
}
