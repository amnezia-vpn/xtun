#include "dns.h"
#include "net/ip.h"
#include "proxy.h"
#include "tunnel.h"
#include "util/config.h"
#include "util/log.h"
#include "util/os.h"
#include "util/resolvers.h"
#include "util/status.h"
#include "xtun.h"
#include <algorithm>
#include <memory>

#if defined(_WIN32)
    #include "dns_windows.h"
#endif

#include <chrono>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

namespace
{
    const std::string TUNNEL_DEFAULT_DNS = "198.51.100.53";
    const std::string EXCEPTION_DNS = "203.0.113.53";

    class CountingDns final : public libxtun::Dns
    {
    public:
        int applies = 0;
        int reverts = 0;
        libxtun_error applyResult = LIBXTUN_OK;

    protected:
        libxtun_error applyResolvers(const std::vector<libxtun::net::IpAddress> &) override
        {
            ++applies;
            return applyResult;
        }

        void revertResolvers() noexcept override
        {
            ++reverts;
        }
    };
}

class DnsTunnelSetup : public testing::TestWithParam<libxtun::test::Setup>
{
protected:
    DnsTunnelSetup() : m_logA("A"), m_logB("B")
    {
    }

    void SetUp() override
    {
        using namespace libxtun;
        const auto &setup = GetParam();

        if (!test::privileged()) {
            GTEST_SKIP() << "skipped: creating a tun device requires root/Administrator";
        }
        if (Dns::create(1, "lo", m_log) == nullptr) {
            GTEST_SKIP() << "skipped: xtun can't configure DNS on this host";
        }

        ClientCallbacks callbacksA;
        m_logA.wrapCallbacks(callbacksA);
        m_statusA.wrapCallbacks(callbacksA);
        auto resA = Proxy::create(setup.proto, setup.clientA.c_str(), callbacksA);
        ASSERT_TRUE(resA) << resA.error();
        m_proxyA = std::move(resA).value();

        if (setup.clientB) {
            ClientCallbacks callbacksB;
            m_logB.wrapCallbacks(callbacksB);
            m_statusB.wrapCallbacks(callbacksB);
            auto resB = Proxy::create(setup.proto, setup.clientB->c_str(), callbacksB);
            ASSERT_TRUE(resB) << resB.error();
            m_proxyB = std::move(resB).value();
        }
    }

    void createTunnel(const libxtun::Tunnel::Opts &opts)
    {
        using namespace libxtun;
        const auto &setup = GetParam();

        auto tun = Tunnel::fromOpts(opts, m_log);
        ASSERT_TRUE(tun) << tun.error();
        m_tun = std::move(tun).value();
    }

    template<typename... P> std::vector<std::string> dnsOf(const P &...proxies)
    {
        std::vector<std::string> strings;
        auto collect = [&](const auto &proxy) {
            const auto profile = proxy.profile();
            for (const auto &address : profile.dnsServers) {
                auto string = address.toString();
                if (std::ranges::find(strings, string) == strings.end()) {
                    strings.push_back(std::move(string));
                }
            }
        };
        (collect(proxies), ...);
        return strings;
    }

    std::unique_ptr<libxtun::Proxy> m_proxyA;
    std::unique_ptr<libxtun::Proxy> m_proxyB;
    libxtun::test::Logger m_logA;
    libxtun::test::Logger m_logB;
    libxtun::test::StatusChecker m_statusA;
    libxtun::test::StatusChecker m_statusB;
    libxtun::test::Logger m_logger;
    const libxtun::Log m_log { libxtun::test::Logger::tunnelLog, &m_logger };
    std::unique_ptr<libxtun::Tunnel> m_tun;
};

TEST_P(DnsTunnelSetup, ProxyResolversWinOverTunnelDefaults)
{
    using namespace libxtun;

    test::TunOpts opts;
    opts.dns({ TUNNEL_DEFAULT_DNS });
    ASSERT_NO_FATAL_FAILURE(createTunnel(opts.parsed()));
    ASSERT_EQ(m_tun->attachProxy(&*m_proxyA), LIBXTUN_OK);
    const auto dns = dnsOf(*m_proxyA);
    if (dns.empty()) {
        GTEST_SKIP() << "Proxy has no DNS servers configured";
    }
    expectResolvers(*m_tun, test::appliedResolvers(dns));
}

TEST_P(DnsTunnelSetup, TunnelDefaultsApplyWhenProxyHasNone)
{
    using namespace libxtun;

    test::TunOpts opts;
    opts.dns({ TUNNEL_DEFAULT_DNS });
    ASSERT_NO_FATAL_FAILURE(createTunnel(opts.parsed()));
    ASSERT_EQ(m_tun->attachProxy(&*m_proxyA), LIBXTUN_OK);
    const auto dns = dnsOf(*m_proxyA);
    if (!dns.empty()) {
        GTEST_SKIP() << "Proxy has DNS servers configured";
    }
    expectResolvers(*m_tun, test::appliedResolvers({ TUNNEL_DEFAULT_DNS }));
}

TEST_P(DnsTunnelSetup, NoResolversLeavesHostUntouched)
{
    libxtun::test::TunOpts opts;
    ASSERT_NO_FATAL_FAILURE(createTunnel(opts.parsed()));
    ASSERT_EQ(m_tun->attachProxy(&*m_proxyA), LIBXTUN_OK);
    const auto dns = dnsOf(*m_proxyA);
    if (!dns.empty()) {
        GTEST_SKIP() << "Proxy has DNS servers configured";
    }
    expectResolvers(*m_tun, libxtun::test::Resolvers {});
}

TEST_P(DnsTunnelSetup, DetachAppliesRemainingResolvers)
{
    libxtun::test::TunOpts opts;
    ASSERT_NO_FATAL_FAILURE(createTunnel(opts.parsed()));
    ASSERT_EQ(m_tun->attachProxy(&*m_proxyA), LIBXTUN_OK);
    ASSERT_EQ(m_tun->attachProxy(&*m_proxyB), LIBXTUN_OK);
    expectResolvers(*m_tun, libxtun::test::appliedResolvers(dnsOf(*m_proxyA, *m_proxyB)));

    m_tun->detachProxy(&*m_proxyA);
    expectResolvers(*m_tun, libxtun::test::appliedResolvers(dnsOf(*m_proxyB)));

    m_tun->detachProxy(&*m_proxyB);
    expectResolvers(*m_tun, libxtun::test::Resolvers {});
}

TEST_P(DnsTunnelSetup, ResolvesThroughTunnel)
{
    libxtun::test::TunOpts opts;
    ASSERT_NO_FATAL_FAILURE(createTunnel(opts.parsed()));
    ASSERT_EQ(m_tun->attachProxy(&*m_proxyA), LIBXTUN_OK);
    ASSERT_TRUE(m_statusA.await(LIBXTUN_STATUS_CONNECTED, std::chrono::seconds(5)))
            << "the tunnel did not connect after attach";
    EXPECT_FALSE(libxtun::test::resolve("example.com").empty());
}

INSTANTIATE_TEST_SUITE_P(DnsTunnel, DnsTunnelSetup, testing::ValuesIn(libxtun::test::loadSetups()),
                         [](const testing::TestParamInfo<libxtun::test::Setup> &info) { return info.param.name; });

TEST(DnsOpts, InvalidAddressIsRejected)
{
    if (!libxtun::test::privileged()) {
        GTEST_SKIP() << "skipped: creating a tun device requires root/Administrator";
    }
    libxtun::test::Logger logger;
    const libxtun::Log log(libxtun::test::Logger::tunnelLog, &logger);

    {
        libxtun::test::TunOpts opts;
        opts.dns({ TUNNEL_DEFAULT_DNS, "not-an-address" });
        libxtun_tunnel tun {};
        EXPECT_EQ(libxtun_tunnel_new(&tun, &opts.get()), LIBXTUN_ERR_INVALID_ARGS) << "an invalid entry in dns was accepted";
    }
    {
        libxtun::test::TunOpts opts;
        opts.dnsExceptions({ EXCEPTION_DNS, "not-an-address" });
        libxtun_tunnel tun {};
        EXPECT_EQ(libxtun_tunnel_new(&tun, &opts.get()), LIBXTUN_ERR_INVALID_ARGS) << "an invalid entry in dns_exceptions was accepted";
    }
    {
        libxtun::test::TunOpts opts;
        opts.dns({ TUNNEL_DEFAULT_DNS }).dnsExceptions({ EXCEPTION_DNS });
        libxtun_tunnel tun {};
        EXPECT_EQ(libxtun_tunnel_new(&tun, &opts.get()), LIBXTUN_OK) << "the same opts with valid entries were rejected";
    }
}

TEST(Dns, EqualSetChangesNothing)
{
    CountingDns dns;
    const std::vector<libxtun::net::IpAddress> x { *libxtun::net::IpAddress::parse("192.0.2.1") };
    const std::vector<libxtun::net::IpAddress> y { *libxtun::net::IpAddress::parse("192.0.2.2") };

    ASSERT_EQ(dns.apply(x), LIBXTUN_OK);
    ASSERT_EQ(dns.apply(x), LIBXTUN_OK);
    EXPECT_EQ(dns.applies, 1) << "an equal set was applied again";

    ASSERT_EQ(dns.apply(y), LIBXTUN_OK);
    EXPECT_EQ(dns.applies, 2);
    EXPECT_EQ(dns.reverts, 0) << "a different set was reverted before it was applied";

    dns.revert();
    ASSERT_EQ(dns.apply(y), LIBXTUN_OK);
    EXPECT_EQ(dns.applies, 3) << "a reverted set counted as applied";

    ASSERT_EQ(dns.apply({}), LIBXTUN_OK);
    EXPECT_EQ(dns.reverts, 2) << "an empty list did not revert";
    EXPECT_EQ(dns.applies, 3);

    dns.applyResult = LIBXTUN_ERR_DNS;
    EXPECT_EQ(dns.apply(x), LIBXTUN_ERR_DNS);
    dns.applyResult = LIBXTUN_OK;
    ASSERT_EQ(dns.apply(x), LIBXTUN_OK);
    EXPECT_EQ(dns.applies, 5) << "a failed set counted as applied";
}

#if defined(_WIN32)
TEST(DnsWindows, NetshFallbackWorks)
{
    if (!libxtun::test::privileged()) {
        GTEST_SKIP() << "skipped: creating an adapter requires Administrator";
    }
    libxtun::test::Logger logger;
    const libxtun::Log log(libxtun::test::Logger::tunnelLog, &logger);

    libxtun::test::TunOpts opts;
    const auto tun = Tunnel::fromOpts(opts.parsed(), log);
    ASSERT_TRUE(tun) << tun.error();
    const std::optional<Adapter> adapter = adapterOf(tun.value()->name());
    ASSERT_TRUE(adapter) << "could not find the adapter " << tun.value()->name();

    libxtun::WindowsDns dns(adapter->ifIndex, adapter->guid, nullptr, log);
    const std::vector<libxtun::net::IpAddress> resolvers { *libxtun::net::IpAddress::parse(ROUTED_DNS),
                                                           *libxtun::net::IpAddress::parse("2001:db8::53") };
    ASSERT_EQ(dns.apply(resolvers), LIBXTUN_OK);
    expectResolvers(*tun.value(), Resolvers { { ROUTED_DNS, "2001:db8::53" }, {} });

    dns.revert();
    expectResolvers(*tun.value(), Resolvers {});
}
#endif
