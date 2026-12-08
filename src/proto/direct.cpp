#include "direct.h"
#include "net/ip.h"
#include "proxy.h"
#include "tunnel_io.h"
#include "util/result.h"
#include "xtun.h"
#include <libgoxtun.h>
#include <memory>
#include <string>
#include <utility>

namespace
{
    enum TunEvent {
        TunEventUp = 1,
        TunEventDown = 2,
        TunEventMtuUpdate = 4,
    };
}

namespace libxtun::proto
{
    Direct::Direct(ClientCallbacks callbacks) : Proxy(callbacks)
    {
    }

    Direct::~Direct()
    {
        m_io.halt();
        goxtun_direct_free(m_handle);
        m_handle = nullptr;
    }

    ResultXtun<std::unique_ptr<Direct>> Direct::create(const std::string &conf, ClientCallbacks callbacks)
    {
        if (!conf.empty()) {
            return fail(LIBXTUN_ERR_INVALID_ARGS);
        }

        auto direct = std::unique_ptr<Direct>(new Direct(std::move(callbacks)));
        Proxy *proxy = direct.get();

        direct->m_handle = goxtun_direct_new(Proxy::cTunRead, Proxy::cTunWrite, Proxy::cTunMtu, proxy, Proxy::cEmitLog,
                                             Proxy::cEmitLog, proxy, Proxy::cSockCb, proxy);
        if (!direct->m_handle) {
            return fail(LIBXTUN_ERR_SYSTEM);
        }
        return direct;
    }

    ProxyProfile Direct::buildProfile() const
    {
        ProxyProfile profile;
        profile.routes = {
            net::IpPrefix(net::IpAddress::fromV4(in_addr {}), 0),
            net::IpPrefix(net::IpAddress::fromV6(in6_addr {}), 0),
        };
        return profile;
    }

    void Direct::event(ProxyEvent ev)
    {
        switch (ev) {
        case ProxyEvent::Up:
            goxtun_direct_event(m_handle, TunEventUp);
            transitionStatus(LIBXTUN_STATUS_CONNECTED);
            break;
        case ProxyEvent::Down:
            goxtun_direct_event(m_handle, TunEventDown);
            transitionStatus(LIBXTUN_STATUS_DISCONNECTED);
            break;
        case ProxyEvent::MtuUpdate: goxtun_direct_event(m_handle, TunEventMtuUpdate); break;
        }
    }

    void Direct::attachIo(TunnelIo *io)
    {
        Proxy::attachIo(io);
        if (io == nullptr) {
            transitionStatus(LIBXTUN_STATUS_DISCONNECTED);
        }
    }

    void Direct::transitionStatus(libxtun_status status)
    {
        if (m_status.exchange(status) != status) {
            publishStatus(status);
        }
    }
}
