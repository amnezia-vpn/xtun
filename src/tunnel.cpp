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

        // Same as cinterop::parseListT, but logs the item that cannot be parsed
        template<typename T>
        ResultXtun<std::vector<T>> parseList(const Log &log, const char *field, const char *const *list)
        {
            std::vector<T> out;
            for (std::size_t i = 0; list != nullptr && list[i] != nullptr; ++i) {
                auto item = T::parse(list[i]);
                if (!item) {
                    log.error(field, "[", i, "] \"", list[i], "\" is invalid");
                    return fail(LIBXTUN_ERR_INVALID_ARGS);
                }
                out.push_back(std::move(*item));
            }
            return out;
        }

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

    ResultXtun<std::unique_ptr<Tunnel>> Tunnel::fromOpts(const libxtun_tunnel_opts &opts, Log log)
    {
        auto dnsDefaults = parseList<net::IpAddress>(log, "dns", opts.dns);
        if (!dnsDefaults) {
            return fail(dnsDefaults.error());
        }
        auto dnsExceptions = parseList<net::IpAddress>(log, "dns_exceptions", opts.dns_exceptions);
        if (!dnsExceptions) {
            return fail(dnsExceptions.error());
        }
        auto ifAddrs = parseList<net::IpPrefix>(log, "if_addrs", opts.if_addrs);
        if (!ifAddrs) {
            return fail(ifAddrs.error());
        }
        auto tun = std::unique_ptr<Tunnel>(new Tunnel(std::move(log)));
        auto appSplitTunnel = AppSplitTunnel::create(opts.excluded_apps, opts.split_service_name, tun->m_log);
        if (!appSplitTunnel) {
            tun->m_log.error("create: app split failed: ", libxtun_strerror(appSplitTunnel.error()));
            return fail(appSplitTunnel.error());
        }

        tun->m_dnsDefaults = std::move(dnsDefaults).value();
        tun->m_addrs = std::move(ifAddrs).value();
        tun->m_device = createTunDevice(tun->m_log);
        tun->m_router = Router::create(*tun, tun->m_log);
        tun->m_splitTunnel = std::move(appSplitTunnel).value();
        // With exclusions, KillSwitch puts its filters into the driver's WFP sublayer.
        tun->m_killswitch = Killswitch::create(opts.killswitch_mode, tun->m_log, opts.macos_group,
                                               std::move(dnsExceptions).value(), tun->m_splitTunnel != nullptr);

        auto &dev = tun->m_device;
        auto &router = tun->m_router;
        auto &killswitch = tun->m_killswitch;

        if (auto rc = dev->open(); rc != LIBXTUN_OK) {
            tun->m_log.error("create: open TUN failed: ", libxtun_strerror(rc));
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
            tun->m_log.error("create: configure interface failed: ", libxtun_strerror(rc));
            return fail(rc);
        }

        if (auto rc = killswitch->update(dev->ifIndex(), dev->name())) {
            tun->m_log.error("create: killswitch failed: ", libxtun_strerror(rc));
            return fail(rc);
        }

        tun->m_dns = Dns::create(dev->ifIndex(), dev->name(), tun->m_log);

        tun->m_log.info("tunnel created: ", dev->name(), ", ifindex ", dev->ifIndex(), ", MTU ", tun->m_defaultMtu,
                        ", killswitch ", killswitchModeName(opts.killswitch_mode));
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

        const std::string step = std::string("attach ") + proxy->name();
        auto rc = applyLocked(m_dispatcher.profile(), step);
        if (rc == LIBXTUN_OK) {
            return LIBXTUN_OK;
        }

        m_dispatcher.detach(proxy);
        if (m_dispatcher.empty()
            || applyLocked(m_dispatcher.profile(), step + ": restore the previous proxies") != LIBXTUN_OK) {
            teardownLocked(step);
        }

        return rc;
    }

    void Tunnel::detachProxy(Proxy *proxy)
    {
        std::unique_lock lock(m_mutex);

        if (!m_dispatcher.detach(proxy)) {
            return;
        }
        const std::string step = std::string("detach ") + proxy->name();
        if (m_dispatcher.empty() || applyLocked(m_dispatcher.profile(), step) != LIBXTUN_OK) {
            teardownLocked(step);
        }
    }

    int Tunnel::applyLocked(const ProxyProfile &profile, const std::string &step)
    {
        // Every failure below restores the old routes and KillSwitch rules,
        // then removes the temporary block of all apps.
        const auto failed = [this, &step](int error) -> int {
            if (m_splitTunnel) {
                if (const auto unblockError = m_splitTunnel->setTrafficBlocked(false); unblockError != LIBXTUN_OK) {
                    m_log.error(step, ": unblock all apps failed: ", libxtun_strerror(unblockError));
                    return unblockError;
                }
            }
            return error;
        };

        if (m_splitTunnel) {
            // Remove the old exclusions and block all apps until the new ones are set.
            // Otherwise excluded apps could briefly go through the new VPN routes.
            // If this fails, everything stays blocked: the driver state is unknown.
            if (const auto error = m_splitTunnel->deactivate(); error != LIBXTUN_OK) {
                m_log.error(step, ": remove old app exclusions failed: ", libxtun_strerror(error));
                return error;
            }
            if (const auto error = m_splitTunnel->setTrafficBlocked(true); error != LIBXTUN_OK) {
                m_log.error(step, ": block all apps failed: ", libxtun_strerror(error));
                return error;
            }
        }

        const std::vector<net::IpAddress> &resolvers = profile.dnsServers.empty() ? m_dnsDefaults : profile.dnsServers;
        int mtu = profile.mtu > 0 ? profile.mtu : m_defaultMtu;
        if (mtu < MIN_IPV6_MTU && std::ranges::any_of(m_addrs, [](const net::IpPrefix &addr) {
                return addr.address().family() == AF_INET6;
            })) {
            mtu = MIN_IPV6_MTU;
        }

        if (m_killswitch != nullptr) {
            if (auto rc = m_killswitch->protect(profile.includeRoutes, profile.excludeRoutes, resolvers);
                rc != LIBXTUN_OK) {
                m_log.error(step, ": killswitch failed: ", libxtun_strerror(rc));
                return failed(rc);
            }
        }

        if (m_tunfactory) {
            m_dispatcher.event(ProxyEvent::Down);
            if (int fd = m_tunfactory(resolvers, profile.includeRoutes, profile.excludeRoutes, mtu); fd >= 0) {
                if (m_device && m_device->fd() == fd) {
                    m_device->resetReadCancellation();
                } else {
                    auto dev = createTunDevice(m_log);
                    if (auto err = dev->adoptFd(fd)) {
                        m_log.error(step, ": open TUN from the TUN factory failed: ", libxtun_strerror(err));
                        return failed(err);
                    }
                    std::unique_lock lock(m_deviceMutex);
                    m_device = std::move(dev);
                }
            } else {
                m_log.error(step, ": TUN factory failed: ", libxtun_strerror(LIBXTUN_ERR_DEVICE_CREATE));
                return failed(LIBXTUN_ERR_DEVICE_CREATE);
            }
            if (m_device->up()) {
                m_dispatcher.event(ProxyEvent::Up);
            }
        }

        if (m_router != nullptr) {
            if (auto rc = m_router->setProxyRoutes(profile.includeRoutes, profile.excludeRoutes); rc != LIBXTUN_OK) {
                m_log.error(step, ": routes failed: ", libxtun_strerror(LIBXTUN_ERR_SYSTEM));
                return failed(LIBXTUN_ERR_SYSTEM);
            }
        }

        if (m_dns != nullptr) {
            if (m_dns->apply(resolvers) != LIBXTUN_OK) {
                m_log.error(step, ": DNS failed: ", libxtun_strerror(LIBXTUN_ERR_DNS));
                return failed(LIBXTUN_ERR_DNS);
            }
        }

        if (m_splitTunnel) {
            // On success the driver is engaged and the temporary block is removed.
            if (const auto error = m_splitTunnel->activate(m_device->ifIndex()); error != LIBXTUN_OK) {
                m_log.error(step, ": app exclusions failed: ", libxtun_strerror(error));
                return failed(error);
            }
        }

        if (m_router != nullptr && m_router->setMtu(mtu) != LIBXTUN_OK) {
            m_log.error(step, ": set MTU ", mtu, " failed: ", libxtun_strerror(LIBXTUN_ERR_SYSTEM));
            return failed(LIBXTUN_ERR_SYSTEM);
        }

        m_tornDown = false;
        // Bring up dispatcher if it was torn down by a failure
        if (m_device->up() && !m_dispatcher.up()) {
            m_dispatcher.event(ProxyEvent::Up);
        }

        m_log.info(step, ": VPN now uses ", profile.includeRoutes.size(), " include, ", profile.excludeRoutes.size(),
                   " exclude routes, ", resolvers.size(), " DNS, MTU ", mtu);
        return LIBXTUN_OK;
    }

    void Tunnel::teardownLocked(const std::string &step)
    {
        if (m_dispatcher.empty()) {
            m_log.info(step, ": no proxies left");
        } else {
            m_log.error(step,
                        ": cannot apply the remaining proxies; "
                        "all proxies stay down until the next attach or detach");
        }
        m_dispatcher.event(ProxyEvent::Down);
        m_tornDown = true;
        // Remove the exclusions first. deactivate() blocks all apps until the VPN settings are removed,
        // so excluded apps cannot go through the VPN routes in between.
        libxtun_error splitError = LIBXTUN_OK;
        if (m_splitTunnel) {
            splitError = m_splitTunnel->deactivate();
            if (splitError != LIBXTUN_OK) {
                m_log.warning(step, ": remove VPN settings: app exclusions failed: ", libxtun_strerror(splitError),
                              "; all apps stay blocked");
            }
        }
        if (m_router != nullptr) {
            m_router->clearProxyRoutes();
        }
        if (m_dns != nullptr) {
            m_dns->revert();
        }
        if (m_killswitch != nullptr) {
            if (const auto error = m_killswitch->protect({}, {}, {}); error != LIBXTUN_OK) {
                m_log.warning(step, ": remove VPN settings: killswitch failed: ", libxtun_strerror(error),
                              "; the killswitch may keep blocking traffic");
            }
        }
        // The VPN settings are removed: allow traffic again.
        // If the driver was not reset, its state is unknown: keep everything blocked.
        // This method returns no error, so the block stays until the next attach or free.
        if (m_splitTunnel && splitError == LIBXTUN_OK) {
            if (const auto error = m_splitTunnel->setTrafficBlocked(false); error != LIBXTUN_OK) {
                m_log.warning(step, ": remove VPN settings: unblock all apps failed: ", libxtun_strerror(error),
                              "; all apps stay blocked");
            }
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
        // Update them before the proxy reconnects: while they change, all traffic is blocked for a moment,
        // and a handshake sent at that time would be lost.
        // On error all apps stay blocked; the next network event tries again.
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
    if (tun == nullptr || opts == nullptr) {
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    tun->handle = nullptr;

    auto copied = libxtun::cinterop::readSized(*opts);
    if (!copied) {
        return copied.error();
    }
    const libxtun_tunnel_opts &tunOpts = copied.value();
    const libxtun::Log log(tun->loghandler, tun->loghandler_priv);

    if (tunOpts.killswitch_mode < LIBXTUN_KILLSWITCH_MODE_DISABLED || tunOpts.killswitch_mode > LIBXTUN_KILLSWITCH_MODE_LAST) {
        log.error("killswitch_mode ", static_cast<int>(tunOpts.killswitch_mode), " is invalid");
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    auto res = libxtun::Tunnel::fromOpts(tunOpts, log);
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
        log.error("factory_func is NULL");
        return LIBXTUN_ERR_INVALID_ARGS;
    }

    tun->handle = nullptr;

    auto ifaddrs = parseList<net::IpPrefix>(log, "if_addrs", factory.if_addrs);
    if (!ifaddrs) {
        return ifaddrs.error();
    }
    auto dns = parseList<net::IpAddress>(log, "dns", factory.dns);
    if (!dns) {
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
