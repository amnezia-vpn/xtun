#include "dispatch/dispatcher.h"
#include "mock/memproxy.h"
#include "mock/memtun.h"
#include "net/ip.h"
#include "net/packet_builder.h"
#include "proxy.h"
#include "util/guaranteed.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <gtest/gtest.h>
#include <memory>
#include <string>
#include <vector>

using namespace libxtun;

namespace
{
    std::vector<net::IpPrefix> prefixes(const std::vector<std::string> &cidrs)
    {
        std::vector<net::IpPrefix> out;
        for (const std::string &cidr : cidrs) {
            out.push_back(*net::IpPrefix::parse(cidr));
        }
        return out;
    }

    std::vector<net::IpAddress> addresses(const std::vector<std::string> &strings)
    {
        std::vector<net::IpAddress> out;
        for (const std::string &text : strings) {
            out.push_back(*net::IpAddress::parse(text));
        }
        return out;
    }

    template<typename T> std::vector<std::string> strings(const std::vector<T> &values)
    {
        std::vector<std::string> out;
        for (const T &value : values) {
            out.push_back(value.toString());
        }
        return out;
    }

    std::vector<std::string> sorted(std::vector<std::string> values)
    {
        std::ranges::sort(values);
        return values;
    }

    std::unique_ptr<test::MemProxy> makeProxy(const ProxyProfile &profile)
    {
        return std::make_unique<test::MemProxy>(ClientCallbacks {}, profile, std::vector<net::IpPrefix> {},
                                                profile.excludeRoutes);
    }

    ProxyProfile merge(const std::vector<ProxyProfile> &proxies)
    {
        std::vector<std::unique_ptr<test::MemProxy>> attached;
        test::MemTun tun;
        dispatch::Dispatcher dispatcher(tun);
        for (const ProxyProfile &proxy : proxies) {
            attached.push_back(makeProxy(proxy));
            dispatcher.attach(attached.back().get());
        }

        ProxyProfile merged = dispatcher.profile();
        dispatcher.clear();
        return merged;
    }

    constexpr std::chrono::milliseconds ARRIVAL { 500 };
    constexpr std::chrono::milliseconds SILENCE { 50 };
}

class DispatcherTraffic : public testing::Test
{
protected:
    void SetUp() override
    {
        m_dispatcher.event(ProxyEvent::Up);
    }

    void TearDown() override
    {
        m_dispatcher.clear();
    }

    test::MemProxy &attach(const ProxyProfile &profile)
    {
        m_proxies.push_back(makeProxy(profile));
        m_dispatcher.attach(m_proxies.back().get());
        return *m_proxies.back();
    }

    std::vector<std::byte> send(const char *destination)
    {
        std::array<std::byte, 64> buf {};
        const auto packet = test::guaranteed(net::PacketBuilder(buf)
                                                     .ip(*net::IpAddress::parse("10.9.9.1"),
                                                         *net::IpAddress::parse(destination))
                                                     .udp(12345, 53)
                                                     .finish());
        m_tun.injectPacket(packet);
        return { packet.begin(), packet.end() };
    }

    static std::vector<std::byte> received(test::MemProxy &proxy, std::chrono::milliseconds timeout)
    {
        std::array<std::byte, 1500> buf {};
        const int n = proxy.waitForArrival(buf, timeout);
        return { buf.begin(), buf.begin() + n };
    }

    test::MemTun m_tun;
    dispatch::Dispatcher m_dispatcher { m_tun };
    std::vector<std::unique_ptr<test::MemProxy>> m_proxies;
};

TEST(DispatcherProfile, ExcludeRoutedByAnotherProxyIsDropped)
{
    const ProxyProfile merged =
            merge({ { .routes = prefixes({ "0.0.0.0/0" }), .excludeRoutes = prefixes({ "10.0.0.0/8" }) },
                    { .routes = prefixes({ "10.0.0.0/8" }) } });
    EXPECT_TRUE(merged.excludeRoutes.empty()) << "the second proxy's 10.0.0.0/8 would bypass the tunnel";
}

TEST(DispatcherProfile, LongerExcludeReplacesShorterOne)
{
    const ProxyProfile merged =
            merge({ { .routes = prefixes({ "0.0.0.0/0" }), .excludeRoutes = prefixes({ "10.0.0.0/8" }) },
                    { .routes = prefixes({ "0.0.0.0/0" }), .excludeRoutes = prefixes({ "10.1.0.0/16" }) } });
    EXPECT_EQ(strings(merged.excludeRoutes), std::vector<std::string>({ "10.1.0.0/16" }))
            << "only the range both proxies exclude may bypass the tunnel";
}

TEST(DispatcherProfile, ExcludeIsCutAroundNestedIncludes)
{
    const ProxyProfile merged =
            merge({ { .routes = prefixes({ "0.0.0.0/0" }), .excludeRoutes = prefixes({ "192.0.0.0/16" }) },
                    { .routes = prefixes({ "192.0.0.0/24" }) },
                    { .routes = prefixes({ "192.0.200.0/24" }) } });
    EXPECT_EQ(sorted(strings(merged.excludeRoutes)),
              sorted({ "192.0.1.0/24", "192.0.2.0/23", "192.0.4.0/22", "192.0.8.0/21", "192.0.16.0/20",
                       "192.0.32.0/19", "192.0.64.0/18", "192.0.128.0/18", "192.0.192.0/21", "192.0.201.0/24",
                       "192.0.202.0/23", "192.0.204.0/22", "192.0.208.0/20", "192.0.224.0/19" }))
            << "include inside an exclude would bypass the tunnel";
}

TEST(DispatcherProfile, SharedIncludeIsListedOnce)
{
    const ProxyProfile merged = merge({ { .routes = prefixes({ "0.0.0.0/0" }) },
                                        { .routes = prefixes({ "0.0.0.0/0", "10.0.0.0/8" }) } });
    EXPECT_EQ(sorted(strings(merged.includeRoutes)), sorted({ "0.0.0.0/0", "10.0.0.0/8" }))
            << "shared include is listed twice";
}

TEST(DispatcherProfile, DnsServersMergeOldestFirst)
{
    const ProxyProfile merged = merge({ { .dnsServers = addresses({ "1.1.1.1", "8.8.8.8" }) },
                                        { .dnsServers = addresses({ "8.8.8.8", "9.9.9.9" }) } });
    EXPECT_EQ(strings(merged.dnsServers), std::vector<std::string>({ "1.1.1.1", "8.8.8.8", "9.9.9.9" }))
            << "the oldest proxy's resolvers must come first, each once";
}

TEST_F(DispatcherTraffic, PacketGoesToTheProxyThatIncludesIt)
{
    test::MemProxy &a = attach({ .routes = prefixes({ "10.0.0.0/8" }) });
    test::MemProxy &b = attach({ .routes = prefixes({ "192.168.0.0/16" }) });

    const auto sentA = send("10.1.1.1");
    EXPECT_EQ(received(a, ARRIVAL), sentA) << "10.1.1.1 did not reach A";
    EXPECT_TRUE(received(b, SILENCE).empty()) << "10.1.1.1 reached B";
    const auto sentB = send("192.168.1.1");
    EXPECT_EQ(received(b, ARRIVAL), sentB) << "192.168.1.1 did not reach B";
    EXPECT_TRUE(received(a, SILENCE).empty()) << "192.168.1.1 reached A";
}

TEST_F(DispatcherTraffic, LongestIncludeWins)
{
    test::MemProxy &a = attach({ .routes = prefixes({ "0.0.0.0/0" }) });
    test::MemProxy &b = attach({ .routes = prefixes({ "10.0.0.0/8" }) });

    const auto sentB = send("10.1.1.1");
    EXPECT_EQ(received(b, ARRIVAL), sentB) << "10.1.1.1 did not reach B";
    EXPECT_TRUE(received(a, SILENCE).empty()) << "10.1.1.1 reached A";
    const auto sentA = send("8.8.8.8");
    EXPECT_EQ(received(a, ARRIVAL), sentA) << "8.8.8.8 did not reach A";
    EXPECT_TRUE(received(b, SILENCE).empty()) << "8.8.8.8 reached B";
}

TEST_F(DispatcherTraffic, OldestProxyWinsTheSamePrefix)
{
    test::MemProxy &a = attach({ .routes = prefixes({ "0.0.0.0/0" }) });
    test::MemProxy &b = attach({ .routes = prefixes({ "0.0.0.0/0" }) });

    const auto sent = send("8.8.8.8");
    EXPECT_EQ(received(a, ARRIVAL), sent) << "8.8.8.8 did not reach A";
    EXPECT_TRUE(received(b, SILENCE).empty()) << "8.8.8.8 reached B";
}

TEST_F(DispatcherTraffic, ExcludedPacketGoesToTheNextProxy)
{
    test::MemProxy &a = attach({ .routes = prefixes({ "0.0.0.0/0" }), .excludeRoutes = prefixes({ "10.0.0.0/8" }) });
    test::MemProxy &b = attach({ .routes = prefixes({ "0.0.0.0/0" }) });

    const auto sent = send("10.1.1.1");
    EXPECT_EQ(received(b, ARRIVAL), sent) << "10.1.1.1 did not reach B";
    EXPECT_TRUE(received(a, SILENCE).empty()) << "10.1.1.1 reached A";
}

TEST_F(DispatcherTraffic, PacketWithoutProxyIsDropped)
{
    test::MemProxy &a = attach({ .routes = prefixes({ "10.0.0.0/8" }) });

    send("8.8.8.8");
    EXPECT_TRUE(received(a, SILENCE).empty()) << "8.8.8.8 reached A";
    const auto sent = send("10.1.1.1");
    EXPECT_EQ(received(a, ARRIVAL), sent) << "10.1.1.1 did not reach A";
}

TEST_F(DispatcherTraffic, DetachedProxyGetsNothing)
{
    test::MemProxy &a = attach({ .routes = prefixes({ "0.0.0.0/0" }) });
    test::MemProxy &b = attach({ .routes = prefixes({ "10.0.0.0/8" }) });
    m_dispatcher.detach(&b);

    const auto sent = send("10.1.1.1");
    EXPECT_EQ(received(a, ARRIVAL), sent) << "10.1.1.1 did not reach A after 8.8.8.8 was dropped";
}
