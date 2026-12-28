#include "tunnel.h"
#include "app_split_tunnel.h"
#include "dns.h"
#include "killswitch.h"
#include "log.h"
#include "net/ip.h"
#include "proxy.h"
#include "router.h"
#include "tun_device.h"
#include "tunnel_io.h"
#include "util/cinterop.h"
#include "util/result.h"
#include "xtun.h"
#include <algorithm>
#include <cstddef>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace libxtun
{
    namespace
    {
        constexpr int MIN_IPV6_MTU = 1280;

        const char *killswitchModeName(libxtun_killswitch_mode mode)
        {
            switch (mode) {
            case LIBXTUN_KILLSWITCH_MODE_DISABLED: return "disabled";
            case LIBXTUN_KILLSWITCH_MODE_SOFT: return "soft";
            case LIBXTUN_KILLSWITCH_MODE_HARD: return "hard";
            }
            return "unknown";
        }
    }

    Tunnel::Tunnel(Log log) : m_log(log), m_dispatcher(*this)
    {
    }

    Tunnel::~Tunnel()
    {
        {
            std::shared_lock lock(m_deviceMutex);
            if (m_device) {
                m_device->stopMonitor();
                m_device->cancelRead();
            }
        }
        std::unique_lock lock(m_mutex);
        m_dispatcher.clear();
        if (m_killswitch) {
            m_killswitch->protect({}, {}, {});
        }
        if (m_router) {
            m_router->revert();
        }
        if (m_dns) {
            m_dns->revert();
        }
    }

    ResultXtun<std::unique_ptr<Tunnel>> Tunnel::fromOpts(Opts opts, Log log)
    {
        auto tun = std::unique_ptr<Tunnel>(new Tunnel(std::move(log)));
        auto appSplitTunnel = AppSplitTunnel::create(opts.excludedApps, opts.serviceName, tun->m_log);
        if (!appSplitTunnel) {
            return fail(appSplitTunnel.error());
        }

        tun->m_dnsDefaults = std::move(opts.dns);
        tun->m_addrs = std::move(opts.ifAddrs);
        tun->m_device = createTunDevice(tun->m_log);
        tun->m_router = Router::create(*tun, tun->m_log);
        tun->m_splitTunnel = std::move(appSplitTunnel).value();
        tun->m_killswitch = Killswitch::create(opts.killswitchMode, tun->m_log, opts.macosGroup,
                                               std::move(opts.dnsExceptions), tun->m_splitTunnel != nullptr);

        auto &dev = tun->m_device;
        auto &router = tun->m_router;
        auto &killswitch = tun->m_killswitch;

        if (auto rc = dev->open(); rc != LIBXTUN_OK) {
            return fail(rc);
        }
        if (opts.mtu > 0) {
            tun->m_defaultMtu = opts.mtu;
        } else if (const int interfaceMtu = dev->mtu(); interfaceMtu > 0) {
            tun->m_defaultMtu = interfaceMtu;
        }

        dev->startMonitor(*tun);
        tun->emit(dev->up() ? ProxyEvent::Up : ProxyEvent::Down);

        if (auto rc = router->configureInterface(dev->name(), dev->ifIndex(), tun->m_addrs); rc != LIBXTUN_OK) {
            return fail(rc);
        }

        if (auto rc = killswitch->update(dev->ifIndex(), dev->name())) {
            return fail(rc);
        }

        tun->m_dns = Dns::create(dev->ifIndex(), dev->name(), tun->m_log);
        return tun;
    }

    ResultXtun<std::unique_ptr<Tunnel>> Tunnel::fromTunfactory(Tunnel::TunfactoryFunc tunfactory,
                                                               std::vector<net::IpPrefix> ifaddrs,
                                                               std::vector<net::IpAddress> defaultDns, Log log)
    {
#ifdef WIN32
        log.error("TUN factory is not supported on Windows");
        return fail(LIBXTUN_ERR_UNSUPPORTED);
#endif

        if (!tunfactory || ifaddrs.empty()) {
            log.error("TUN factory needs factory_func and if_addrs");
            return fail(LIBXTUN_ERR_INVALID_ARGS);
        }

        auto tun = std::unique_ptr<Tunnel>(new Tunnel(std::move(log)));
        tun->m_tunfactory = tunfactory;
        tun->m_addrs = std::move(ifaddrs);
        tun->m_dnsDefaults = std::move(defaultDns);
        tun->m_log.info("tunnel created with TUN factory");
        return tun;
    }

    int Tunnel::attachProxy(Proxy *proxy)
    {
        std::unique_lock lock(m_mutex);

        if (proxy == nullptr) {
            return LIBXTUN_ERR_INVALID_ARGS;
        }

        if (!m_dispatcher.attach(proxy)) {
            return LIBXTUN_OK;
        }

        auto rc = applyLocked(m_dispatcher.profile());
        if (rc == LIBXTUN_OK) {
            m_log.info("attached proxy ", proxy->name());
            return LIBXTUN_OK;
        }

        m_log.error("failed to attach ", proxy->name(), ":", libxtun_strerror(rc));
        m_dispatcher.detach(proxy);
        if (m_dispatcher.empty()) {
            teardownLocked();
        } else if (auto rc = applyLocked(m_dispatcher.profile()); rc != LIBXTUN_OK) {
            m_log.error("failed to restore the previous proxies: ", libxtun_strerror(rc),
                        "; tunnel stays down until the next attach or detach");
            teardownLocked();
        }

        return rc;
    }

    void Tunnel::detachProxy(Proxy *proxy)
    {
        std::unique_lock lock(m_mutex);

        if (!m_dispatcher.detach(proxy)) {
            return;
        }

        m_log.info("detached proxy: ", proxy->name());
        if (m_dispatcher.empty()) {
            teardownLocked();
        } else if (auto rc = applyLocked(m_dispatcher.profile()); rc != LIBXTUN_OK) {
            m_log.error("failed to apply remaining proxies: ", libxtun_strerror(rc),
                        "; tunnel stays down until the next attach or detach");
            teardownLocked();
        }
    }

    int Tunnel::applyLocked(const ProxyProfile &profile)
    {
        auto apply = [&]() -> int {
            const std::vector<net::IpAddress> &resolvers =
                    profile.dnsServers.empty() ? m_dnsDefaults : profile.dnsServers;
            int mtu = profile.mtu > 0 ? profile.mtu : m_defaultMtu;
            if (mtu < MIN_IPV6_MTU
                && std::ranges::any_of(
                        m_addrs, [](const net::IpPrefix &addr) { return addr.address().family() == AF_INET6; })) {
                mtu = MIN_IPV6_MTU;
            }

            if (m_killswitch) {
                if (auto err = m_killswitch->protect(profile.includeRoutes, profile.excludeRoutes, resolvers)) {
                    return err;
                }
            }

            if (m_tunfactory) {
                m_dispatcher.event(ProxyEvent::Down);
                int fd = m_tunfactory(resolvers, profile.includeRoutes, profile.excludeRoutes, mtu);
                if (fd < 0) {
                    m_log.error("tunfactory failed to create tunnel: ", fd);
                    return LIBXTUN_ERR_DEVICE_CREATE;
                }
                if (!m_device || m_device->fd() != fd) {
                    auto dev = createTunDevice(m_log);
                    if (auto err = dev->adoptFd(fd)) {
                        return err;
                    }
                    m_device = std::move(dev);
                }
                // Devices created by tunfactory cannot handle any system events
                // so we notify dispatcher manually
                if (m_device->up()) {
                    m_dispatcher.event(ProxyEvent::Up);
                }
            }

            if (m_router) {
                if (auto err = m_router->setProxyRoutes(profile.includeRoutes, profile.excludeRoutes)) {
                    return err;
                }
                if (auto err = m_router->setMtu(mtu)) {
                    return err;
                }
            }
            if (m_dns) {
                if (auto err = m_dns->apply(resolvers)) {
                    return err;
                }
            }
            if (m_splitTunnel) {
                if (const auto err = m_splitTunnel->activate(m_device->ifIndex())) {
                    return err;
                }
            }

            m_tornDown = false;
            // Bring up dispatcher if it was torn down by a failure
            if (m_device->up() && !m_dispatcher.up()) {
                m_dispatcher.event(ProxyEvent::Up);
            }

            return LIBXTUN_OK;
        };

        if (m_splitTunnel) {
            if (const auto err = m_splitTunnel->deactivate()) {
                return err;
            }
            if (const auto err = m_splitTunnel->setTrafficBlocked(true)) {
                return err;
            }
        }

        const auto applyErr = apply();
        const auto unblockErr = m_splitTunnel ? m_splitTunnel->setTrafficBlocked(false) : LIBXTUN_OK;
        const auto err = applyErr ? applyErr : unblockErr;
        if (!err) {
            m_log.info("new profile applied");
            m_log.info("    MTU: ", profile.mtu);
            m_log.info("    DNS: ", profile.dnsServers);
            m_log.info("    Include routes: ", profile.includeRoutes);
            m_log.info("    Exclude routes: ", profile.excludeRoutes);
        }
        return err;
    }

    void Tunnel::teardownLocked()
    {
        m_dispatcher.event(ProxyEvent::Down);
        m_tornDown = true;

        if (m_splitTunnel) {
            m_splitTunnel->deactivate();
        }
        if (m_router) {
            m_router->clearProxyRoutes();
        }
        if (m_dns) {
            m_dns->revert();
        }
        if (m_killswitch) {
            m_killswitch->protect({}, {}, {});
        }
        if (m_splitTunnel) {
            // Unlock apps only after routes cleanup so no app leak happen in between
            m_splitTunnel->setTrafficBlocked(false);
        }
    }

    void Tunnel::emit(ProxyEvent ev)
    {
        std::unique_lock lock(m_mutex);
        // Do not bring up dispatcher and proxies if it was torn down by a failure
        // New attach will do that explicitly after applying system stuff which may be
        // in inconsistent state at this point
        if (ev == ProxyEvent::Up && m_tornDown) {
            return;
        }
        m_dispatcher.event(ev);
    }

    int Tunnel::read(std::span<std::byte> buf)
    {
        std::shared_lock lock(m_deviceMutex);
        return m_device ? m_device->read(buf) : IO_FATAL;
    }

    int Tunnel::write(std::span<const std::byte> packet)
    {
        std::shared_lock lock(m_deviceMutex);
        return m_device ? m_device->write(packet) : IO_FATAL;
    }

    void Tunnel::protectSocket(int fd)
    {
        if (m_router != nullptr) {
            m_router->protectSocket(fd);
        }
    }

    void Tunnel::wake()
    {
        std::shared_lock lock(m_deviceMutex);
        if (m_device) {
            m_device->wakeRead();
        }
    }

    void Tunnel::halt()
    {
        std::shared_lock lock(m_deviceMutex);
        if (m_device) {
            m_device->cancelRead();
        }
    }

    int Tunnel::mtu() const
    {
        std::shared_lock lock(m_deviceMutex);
        return m_device ? m_device->mtu() : 0;
    }

    std::vector<net::IpPrefix> Tunnel::addresses()
    {
        return m_addrs;
    }

    void Tunnel::onLinkStateChanged(bool up)
    {
        m_log.info(up ? "link up" : "link down");
        emit(up ? ProxyEvent::Up : ProxyEvent::Down);
    }

    void Tunnel::onMtuChanged(int mtu)
    {
        m_log.info("MTU changed to ", mtu);
        emit(ProxyEvent::MtuUpdate);
    }

    void Tunnel::onRouteChanged()
    {
        if (m_router != nullptr) {
            m_router->onRouteChanged();
        }
    }

    void Tunnel::onUplinkChanged()
    {
        m_log.info("uplink changed");
        // The driver needs the TUN addresses and the addresses of the physical Internet interface.
        // The second ones change, for example, after switching from Wi-Fi to Ethernet.
        // Update them before the proxy reconnects: while they change, all other apps are blocked for a moment,
        // and the Windows DNS service too. A proxy that connects by a server name would fail at that time.
        // On error all other apps stay blocked; the next network event tries again.
        if (m_splitTunnel) {
            m_splitTunnel->updateAddresses();
        }
        std::unique_lock lock(m_mutex);
        m_dispatcher.reconnect();
    }

    void Tunnel::networkChanged()
    {
        onUplinkChanged();
    }
}

int libxtun_tunnel_new(struct libxtun_tunnel *tun, const struct libxtun_tunnel_opts *opts)
{
    using namespace libxtun;

    if (tun == nullptr || opts == nullptr) {
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    tun->handle = nullptr;

    auto copied = cinterop::readSized(*opts);
    if (!copied) {
        return copied.error();
    }
    const libxtun_tunnel_opts &tunOpts = copied.value();
    const Log log(tun->loghandler, tun->loghandler_priv);

    if (tunOpts.killswitch_mode < LIBXTUN_KILLSWITCH_MODE_DISABLED
        || tunOpts.killswitch_mode > LIBXTUN_KILLSWITCH_MODE_LAST) {
        log.error("\"opts.killswitch_mode\" is invalid");
        return LIBXTUN_ERR_INVALID_ARGS;
    }
    auto dns = cinterop::parseListT<net::IpAddress>(tunOpts.dns);
    if (!dns) {
        log.error("failed to parse \"opts.dns\"");
        return dns.error();
    }
    auto dnsExceptions = cinterop::parseListT<net::IpAddress>(tunOpts.dns_exceptions);
    if (!dnsExceptions) {
        log.error("failed to parse \"opts.dns_exceptions\"");
        return dnsExceptions.error();
    }
    auto ifAddrs = cinterop::parseListT<net::IpPrefix>(tunOpts.if_addrs);
    if (!ifAddrs) {
        log.error("failed to parse \"opts.if_addrs\"");
        return ifAddrs.error();
    }
    auto excludedApps = cinterop::parseListT<std::string>(tunOpts.excluded_apps);
    if (!excludedApps) {
        log.error("failed to parse \"opts.excluded_apps\"");
        return excludedApps.error();
    }

    auto res = Tunnel::fromOpts(
            Tunnel::Opts {
                    .dns = std::move(dns).value(),
                    .dnsExceptions = std::move(dnsExceptions).value(),
                    .ifAddrs = std::move(ifAddrs).value(),
                    .excludedApps = std::move(excludedApps).value(),
                    .serviceName = tunOpts.split_service_name ? std::string(tunOpts.split_service_name) : std::string(),
                    .killswitchMode = tunOpts.killswitch_mode,
                    .mtu = tunOpts.mtu,
                    .macosGroup = tunOpts.macos_group,
            },
            log);
    if (!res) {
        return res.error();
    }

    tun->handle = res.value().release();
    return LIBXTUN_OK;
}

int libxtun_tunnel_new_from_tunfactory(struct libxtun_tunnel *tun, libxtun_tunfactory *tunfactory)
{
    using namespace libxtun;

    if (!tun || !tunfactory) {
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    auto copied = cinterop::readSized(*tunfactory);
    if (!copied) {
        return copied.error();
    }
    const libxtun_tunfactory &factory = copied.value();
    const Log log(tun->loghandler, tun->loghandler_priv);
    if (!factory.factory_func) {
        log.error("\"tunfactory.factory_func\" is NULL");
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    tun->handle = nullptr;

    auto ifaddrs = cinterop::parseListT<net::IpPrefix>(factory.if_addrs);
    if (!ifaddrs) {
        log.error("failed to parse \"tunfactory.if_addrs\"");
        return ifaddrs.error();
    }
    auto dns = cinterop::parseListT<net::IpAddress>(factory.dns);
    if (!dns) {
        log.error("failed to parse \"tunfactory.dns\"");
        return dns.error();
    }

    auto res = Tunnel::fromTunfactory(
            [createTun = factory.factory_func, priv = factory.factory_priv](
                    const std::vector<net::IpAddress> &dns, const std::vector<net::IpPrefix> &includeRoutes,
                    const std::vector<net::IpPrefix> &excludeRoutes, int mtu) {
                const auto cDns = cinterop::toStrList(dns);
                const auto cIncludeRoutes = cinterop::toStrList(includeRoutes);
                const auto cExcludeRoutes = cinterop::toStrList(excludeRoutes);
                return createTun(cDns.data(), cIncludeRoutes.data(), cExcludeRoutes.data(), mtu, priv);
            },
            ifaddrs.value(), dns.value(), log);
    if (!res) {
        return res.error();
    }

    tun->handle = res.value().release();
    return LIBXTUN_OK;
}

void libxtun_tunnel_free(struct libxtun_tunnel *tun)
{
    if (tun == nullptr) {
        return;
    }
    delete reinterpret_cast<libxtun::Tunnel *>(tun->handle);
    tun->handle = nullptr;
}

int libxtun_tunnel_attach_proxy(struct libxtun_tunnel *tun, struct libxtun_proxy *proxy)
{
    if (tun == nullptr || tun->handle == nullptr || proxy == nullptr || proxy->handle == nullptr) {
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    auto *obj = reinterpret_cast<libxtun::Tunnel *>(tun->handle);
    return obj->attachProxy(reinterpret_cast<libxtun::Proxy *>(proxy->handle));
}

void libxtun_tunnel_detach_proxy(struct libxtun_tunnel *tun, struct libxtun_proxy *proxy)
{
    if (tun == nullptr || tun->handle == nullptr || proxy == nullptr || proxy->handle == nullptr) {
        return;
    }

    auto *obj = reinterpret_cast<libxtun::Tunnel *>(tun->handle);
    obj->detachProxy(reinterpret_cast<libxtun::Proxy *>(proxy->handle));
}

void libxtun_tunnel_network_changed(struct libxtun_tunnel *tun)
{
    if (!tun || !tun->handle) {
        return;
    }

    auto *obj = reinterpret_cast<libxtun::Tunnel *>(tun->handle);
    obj->networkChanged();
}
