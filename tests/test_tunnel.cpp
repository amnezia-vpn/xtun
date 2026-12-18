#include "dns.h"
#include "mock/memproxy.h"
#include "net/ip.h"
#include "proxy.h"
#include "tunnel.h"
#include "util/config.h"
#include "util/guaranteed.h"
#include "util/ip.h"
#include "util/killswitch_env.h"
#include "util/log.h"
#include "util/os.h"
#include "util/path_probe.h"
#include "util/resolvers.h"
#include "xtun.h"

#include "gtest/gtest.h"
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <functional>
#include <gtest/gtest.h>
#include <map>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

using namespace libxtun;
using test::addresses;
using test::prefixes;

class TunnelTestBase : public testing::Test
{
public:
    void SetUp() override
    {
        if (!test::privileged()) {
            GTEST_SKIP() << "skipped: creating a tun device requires root/Administrator";
        }
    }
};

class TunnelTestOpts : public TunnelTestBase
{
};

TEST_F(TunnelTestOpts, AttachesProxy)
{
    test::Logger log;
    test::TunOpts opts;
    test::MemProxy proxy(log.defaultCallbacks());

    auto res = Tunnel::fromOpts(opts.get(), Log(test::Logger::tunnelLog, &log));
    EXPECT_TRUE(res) << "Tunnel::fromOpts failed with " << res.error() << " error code";
    auto &tunnel = res.value();

    EXPECT_EQ(tunnel->attachProxy(&proxy), 0);
}

TEST_F(TunnelTestOpts, LogSummarizesRoutes)
{
    test::Logger log;
    test::TunOpts opts;

    std::vector<std::string> routes;
    for (int i = 0; i < 100; ++i) {
        routes.push_back("198.18." + std::to_string(i) + ".0/24");
    }
    ProxyProfile profile;
    profile.routes = prefixes(routes);
    test::MemProxy proxy(ClientCallbacks {}, profile);

    auto res = Tunnel::fromOpts(opts.get(), Log(test::Logger::tunnelLog, &log));
    ASSERT_TRUE(res) << "Tunnel::fromOpts failed with " << res.error() << " error code";
    ASSERT_EQ(res.value()->attachProxy(&proxy), LIBXTUN_OK);

    EXPECT_TRUE(log.has(LIBXTUN_LOG_INFO, "100 include"));
}

TEST_F(TunnelTestOpts, OwnRouteUpdatesDoNotRestartProxy)
{
#ifdef __linux__
    GTEST_SKIP() << "skipped: Linux sends no route notifications";
#endif
    test::Logger log;
    test::TunOpts opts;

    ProxyProfile configured;
    configured.routes = { *net::IpPrefix::parse("0.0.0.0/0") };
    std::atomic<bool> restarted = false;
    test::MemProxy proxy(log.defaultCallbacks(), configured, { *net::IpPrefix::parse("192.0.2.0/24") },
                         { *net::IpPrefix::parse("192.0.2.128/25") });
    proxy.setEventListener([&](ProxyEvent ev) {
        if (ev == ProxyEvent::Down) {
            restarted = true;
        }
    });

    auto res = Tunnel::fromOpts(opts.get(), Log(test::Logger::tunnelLog, &log));
    ASSERT_TRUE(res) << "Tunnel::fromOpts failed with " << res.error() << " error code";
    auto &tunnel = res.value();

    ASSERT_EQ(tunnel->attachProxy(&proxy), 0);
    restarted = false;
    std::this_thread::sleep_for(std::chrono::seconds(1));
    EXPECT_FALSE(restarted) << "the proxy was restarted for the routes xtun added itself";
}

#ifndef WIN32
class TunnelTestTunfactory : public TunnelTestBase
{
};

TEST_F(TunnelTestTunfactory, RejectsInvalidFactory)
{
    test::Logger log;
    test::MemProxy proxy(log.defaultCallbacks());

    auto res = Tunnel::fromTunfactory(nullptr, {}, {}, Log(test::Logger::tunnelLog, &log));
    ASSERT_FALSE(res);
    ASSERT_EQ(res.error(), LIBXTUN_ERR_INVALID_ARGS);
}

TEST_F(TunnelTestTunfactory, AttachesProxy)
{
    test::Logger log;
    test::MemProxy proxy(log.defaultCallbacks());

    auto res = Tunnel::fromTunfactory(
            [&](const std::vector<net::IpAddress> &dns, const std::vector<net::IpPrefix> &includeRoutes,
                const std::vector<net::IpPrefix> &excludeRoutes, int mtu) {
                auto tun = libxtun::test::createTun();
                if (!tun || !libxtun::test::setLinkUp(tun->second)) {
                    return -1;
                }
                return tun->first.release();
            },
            { test::guaranteed(net::IpPrefix::parse("10.0.0.1/32")) },
            {
                    test::guaranteed(net::IpAddress::parse("8.8.8.8")),
                    test::guaranteed(net::IpAddress::parse("8.8.4.4")),
            },
            Log(test::Logger::tunnelLog, &log));
    EXPECT_TRUE(res) << "Tunnel::fromTunfactory failed with " << res.error() << " error code";
    auto &tunnel = res.value();

    EXPECT_EQ(tunnel->attachProxy(&proxy), 0);
}

TEST_F(TunnelTestTunfactory, PassesRoutesAndExcludes)
{
    test::Logger log;

    ProxyProfile profile;
    profile.routes = { *net::IpPrefix::parse("0.0.0.0/0") };
    const std::vector<net::IpPrefix> includes { *net::IpPrefix::parse("10.0.0.0/8") };
    const std::vector<net::IpPrefix> excludes { *net::IpPrefix::parse("10.1.0.0/16") };
    test::MemProxy proxy(log.defaultCallbacks(), profile, includes, excludes);

    std::vector<net::IpPrefix> receivedIncludeRoutes;
    std::vector<net::IpPrefix> receivedExcludeRoutes;
    auto res = Tunnel::fromTunfactory(
            [&](const std::vector<net::IpAddress> &dns, const std::vector<net::IpPrefix> &includeRoutes,
                const std::vector<net::IpPrefix> &excludeRoutes, int mtu) {
                receivedIncludeRoutes = includeRoutes;
                receivedExcludeRoutes = excludeRoutes;
                auto tun = libxtun::test::createTun();
                if (!tun || !libxtun::test::setLinkUp(tun->second)) {
                    return -1;
                }
                return tun->first.release();
            },
            { test::guaranteed(net::IpPrefix::parse("10.0.0.1/32")) },
            {
                    test::guaranteed(net::IpAddress::parse("8.8.8.8")),
                    test::guaranteed(net::IpAddress::parse("8.8.4.4")),
            },
            Log(test::Logger::tunnelLog, &log));
    ASSERT_TRUE(res) << "Tunnel::fromTunfactory failed with " << res.error() << " error code";
    auto &tunnel = res.value();

    ASSERT_EQ(tunnel->attachProxy(&proxy), 0);
    EXPECT_EQ(receivedIncludeRoutes, includes) << "the factory did not get the resolved routes";
    EXPECT_EQ(receivedExcludeRoutes, excludes) << "the factory did not get the excludes";
}

TEST_F(TunnelTestTunfactory, AttachFailsForDownInterface)
{
    test::Logger log;
    test::MemProxy proxy(log.defaultCallbacks());

    bool handedOver = false;
    auto res = Tunnel::fromTunfactory(
            [&](const std::vector<net::IpAddress> &, const std::vector<net::IpPrefix> &,
                const std::vector<net::IpPrefix> &, int) {
                auto tun = libxtun::test::createTun();
                if (!tun || !tun->first || !libxtun::test::setLinkUp(tun->second, false)) {
                    return -1;
                }
                handedOver = true;
                return tun->first.release();
            },
            { test::guaranteed(net::IpPrefix::parse("10.0.0.1/32")) }, {}, Log(test::Logger::tunnelLog, &log));
    ASSERT_TRUE(res) << "Tunnel::fromTunfactory failed with " << res.error() << " error code";
    auto &tunnel = res.value();

    EXPECT_EQ(tunnel->attachProxy(&proxy), LIBXTUN_ERR_DEVICE_CREATE);
    EXPECT_TRUE(handedOver) << "the factory did not create a tun, so the error is not from the down check";
}

class TunnelRollbackTunfactory : public TunnelTestBase
{
protected:
    struct Call
    {
        ProxyProfile profile;
        std::string name;
    };

    void SetUp() override
    {
        TunnelTestBase::SetUp();
        if (IsSkipped()) {
            return;
        }
        for (test::MemProxy *proxy : { &m_proxyA, &m_proxyB, &m_proxyC }) {
            proxy->setEventListener([this, proxy](ProxyEvent ev) { m_lastEvents[proxy] = ev; });
        }

        auto res = Tunnel::fromTunfactory(
                [this](const std::vector<net::IpAddress> &dns, const std::vector<net::IpPrefix> &includeRoutes,
                       const std::vector<net::IpPrefix> &excludeRoutes, int mtu) {
                    m_calls.push_back({ { .includeRoutes = includeRoutes,
                                          .excludeRoutes = excludeRoutes,
                                          .dnsServers = dns,
                                          .mtu = mtu },
                                        {} });
                    if (m_failCond && m_failCond(m_calls.back().profile)) {
                        return -1;
                    }
                    auto tun = test::createTun();
                    if (!tun || !tun->first || !test::setLinkUp(tun->second)) {
                        return -1;
                    }
                    m_calls.back().name = tun->second;
                    return tun->first.release();
                },
                { test::guaranteed(net::IpPrefix::parse("10.0.0.1/32")) }, {}, Log(test::Logger::tunnelLog, &m_log));
        ASSERT_TRUE(res) << "Tunnel::fromTunfactory failed with " << res.error() << " error code";
        m_tunnel = std::move(res).value();
    }

    std::optional<ProxyEvent> lastEvent(const test::MemProxy &proxy) const
    {
        const auto found = m_lastEvents.find(&proxy);
        if (found == m_lastEvents.end()) {
            return std::nullopt;
        }
        return found->second;
    }

    std::vector<Call> m_calls;
    std::function<bool(const ProxyProfile &)> m_failCond;
    std::map<const test::MemProxy *, ProxyEvent> m_lastEvents;
    test::MemProxy m_proxyA { ClientCallbacks {},
                         { .routes = prefixes({ "10.0.0.0/8" }), .dnsServers = addresses({ "10.0.0.53" }), .mtu = 1400 },
                         {},
                         prefixes({ "10.1.0.0/16" }) };
    test::MemProxy m_proxyB { ClientCallbacks {},
                         { .routes = prefixes({ "192.168.0.0/16" }), .dnsServers = addresses({ "192.168.0.53" }), .mtu = 1300 } };
    test::MemProxy m_proxyC { ClientCallbacks {}, { .routes = prefixes({ "172.16.0.0/12" }) } };
    test::Logger m_log;
    std::unique_ptr<Tunnel> m_tunnel;
};

TEST_F(TunnelRollbackTunfactory, FailedAttachRestoresThePreviousSet)
{
    ASSERT_EQ(m_tunnel->attachProxy(&m_proxyA), LIBXTUN_OK);
    const net::IpPrefix route = m_proxyB.profile().includeRoutes.front();
    // raise a failure only when B is attached and not on rollback
    // which is indicated by presense of B's rout in merged profile's includeRoutes
    m_failCond = [route](const ProxyProfile &profile) {
        return std::ranges::find(profile.includeRoutes, route) != profile.includeRoutes.end();
    };
    EXPECT_EQ(m_tunnel->attachProxy(&m_proxyB), LIBXTUN_ERR_DEVICE_CREATE);

    ASSERT_EQ(m_calls.size(), 3u) << "the previous settings were not applied again";
    EXPECT_TRUE(m_calls[2].profile == m_calls[0].profile) << "the restored settings differ from the previous ones";
    EXPECT_EQ(m_tunnel->name(), m_calls[2].name) << "the tunnel does not use the restored device";
    EXPECT_EQ(lastEvent(m_proxyA), ProxyEvent::Up) << "A is not up after the restore";
    EXPECT_EQ(lastEvent(m_proxyB), ProxyEvent::Down) << "B is not down after its failed attach";

    ASSERT_EQ(m_tunnel->attachProxy(&m_proxyC), LIBXTUN_OK);
    EXPECT_EQ(m_calls.back().profile.includeRoutes, prefixes({ "10.0.0.0/8", "172.16.0.0/12" }))
            << "the attached proxies are not A and C";
}

TEST_F(TunnelRollbackTunfactory, FailedRestoreBringsProxiesBackOnNextAttach)
{
    ASSERT_EQ(m_tunnel->attachProxy(&m_proxyA), LIBXTUN_OK);
    m_failCond = [](const ProxyProfile &) { return true; };
    EXPECT_EQ(m_tunnel->attachProxy(&m_proxyB), LIBXTUN_ERR_DEVICE_CREATE);
    EXPECT_EQ(lastEvent(m_proxyA), ProxyEvent::Down) << "A is not down after the failed restore";
    EXPECT_TRUE(m_log.has(LIBXTUN_LOG_ERROR, "cannot apply the remaining proxies"))
            << "the failed restore was not reported";

    m_failCond = nullptr;
    ASSERT_EQ(m_tunnel->attachProxy(&m_proxyC), LIBXTUN_OK);
    EXPECT_EQ(m_calls.back().profile.includeRoutes, prefixes({ "10.0.0.0/8", "172.16.0.0/12" }))
            << "the attached proxies are not A and C";
    EXPECT_EQ(lastEvent(m_proxyA), ProxyEvent::Up) << "A is not up after C was attached";
}

TEST_F(TunnelRollbackTunfactory, FailedRestoreKeepsProxiesDownOnLinkAndUplinkEvents)
{
    ASSERT_EQ(m_tunnel->attachProxy(&m_proxyA), LIBXTUN_OK);
    m_failCond = [](const ProxyProfile &) { return true; };
    EXPECT_EQ(m_tunnel->attachProxy(&m_proxyB), LIBXTUN_ERR_DEVICE_CREATE);

    m_tunnel->onLinkStateChanged(true);
    EXPECT_EQ(lastEvent(m_proxyA), ProxyEvent::Down) << "A is up after the link came up";
    m_tunnel->networkChanged();
    EXPECT_EQ(lastEvent(m_proxyA), ProxyEvent::Down) << "A is up after the uplink changed";
}
#endif // WIN32

class TunnelRollbackOpts : public test::ProbeTest
{
protected:
    void SetUp() override
    {
        test::ProbeTest::SetUp();
        if (IsSkipped() || HasFatalFailure()) {
            return;
        }
        if (!m_killswitchEnv.skipReason().empty()) {
            GTEST_SKIP() << "skipped: " << m_killswitchEnv.skipReason();
        }
        const Log log(test::Logger::tunnelLog, &m_log);
        if (Dns::create(1, "lo", log) == nullptr) {
            GTEST_SKIP() << "skipped: xtun can't configure DNS on this host";
        }
    }

    static constexpr int INVALID_MTU = 1;

    test::KillswitchEnv m_killswitchEnv;
    test::Logger m_log;
};

TEST_F(TunnelRollbackOpts, FailedAttachRestoresThePreviousSet)
{
    const test::Destination hostA { "A's host", test::probeAddress(0) };
    const test::Destination hostB { "B's host", test::probeAddress(1) };
    test::MemProxy a(ClientCallbacks {}, { .routes = prefixes({ hostA.host + "/32" }),
                                           .dnsServers = addresses({ "198.51.100.53" }) });
    test::MemProxy b(ClientCallbacks {}, { .routes = prefixes({ hostB.host + "/32" }),
                                           .dnsServers = addresses({ "203.0.113.53" }),
                                           .mtu = INVALID_MTU });
    test::TunOpts opts;
    opts.killswitchMode(LIBXTUN_KILLSWITCH_MODE_SOFT);
    const auto tunnel = Tunnel::fromOpts(opts.get(), Log(test::Logger::tunnelLog, &m_log));
    ASSERT_TRUE(tunnel) << "Tunnel::fromOpts failed with " << tunnel.error() << " error code";

    ASSERT_EQ(tunnel.value()->attachProxy(&a), LIBXTUN_OK);
    ASSERT_EQ(tunnel.value()->attachProxy(&b), LIBXTUN_ERR_SYSTEM) << "the platform accepted MTU " << INVALID_MTU;

    expectProbeResult(hostA, test::Sender::App, test::ProbeResult::Tunnel);
    std::array<std::byte, 1500> packet {};
    EXPECT_GT(a.waitForArrival(packet, test::PROBE_TIMEOUT), 0) << "A did not receive the probe to its host";
    expectProbeResult(hostB, test::Sender::App, test::ProbeResult::Uplink);
    test::expectResolvers(*tunnel.value(), test::appliedResolvers({ "198.51.100.53" }));

    EXPECT_EQ(tunnel.value()->attachProxy(&b), LIBXTUN_ERR_SYSTEM) << "B stayed attached after its failed attach";
}

TEST_F(TunnelRollbackOpts, FailedFirstAttachLeavesNothingApplied)
{
    const test::Destination host { "the proxy's host", test::probeAddress(0) };
    test::MemProxy proxy(ClientCallbacks {}, { .routes = prefixes({ host.host + "/32" }),
                                               .dnsServers = addresses({ "203.0.113.53" }),
                                               .mtu = INVALID_MTU });
    test::TunOpts opts;
    opts.killswitchMode(LIBXTUN_KILLSWITCH_MODE_SOFT);
    const auto tunnel = Tunnel::fromOpts(opts.get(), Log(test::Logger::tunnelLog, &m_log));
    ASSERT_TRUE(tunnel) << "Tunnel::fromOpts failed with " << tunnel.error() << " error code";

    ASSERT_EQ(tunnel.value()->attachProxy(&proxy), LIBXTUN_ERR_SYSTEM) << "the platform accepted MTU " << INVALID_MTU;
    EXPECT_TRUE(m_log.has(LIBXTUN_LOG_ERROR, "interface: cannot"))
            << "the router did not write to the tunnel's log handler";

    expectProbeResult(host, test::Sender::App, test::ProbeResult::Uplink);
    test::expectResolvers(*tunnel.value(), test::Resolvers {});
}
