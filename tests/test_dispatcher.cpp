#include "dispatch/dispatcher.h"
#include "mock/memproxy.h"
#include "mock/memtun.h"
#include "net/ip.h"
#include "proxy.h"

#include <algorithm>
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

    ProxyProfile merge(const std::vector<ProxyProfile> &proxies)
    {
        std::vector<std::unique_ptr<test::MemProxy>> attached;
        test::MemTun tun;
        dispatch::Dispatcher dispatcher(tun);
        for (const ProxyProfile &proxy : proxies) {
            attached.push_back(std::make_unique<test::MemProxy>(ClientCallbacks {}, proxy, std::vector<net::IpPrefix> {},
                                                                proxy.excludeRoutes));
            dispatcher.attach(attached.back().get());
        }

        ProxyProfile merged = dispatcher.profile();
        dispatcher.clear();
        return merged;
    }
}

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
