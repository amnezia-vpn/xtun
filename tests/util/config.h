#ifndef TEST_CONFIG_H
#define TEST_CONFIG_H

#include "net/ip.h"
#include "tunnel.h"
#include "util/noncopyable.h"
#include "wrapper.h"
#include "xtun.h"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iterator>
#include <memory>
#include <numeric>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace
{
    template<typename... A> std::string formatString(const char *fmt, A... args)
    {
        int len = std::snprintf(nullptr, 0, fmt, args...);
        if (len < 0) {
            return {};
        }

        std::string str(len, '\0');
        std::snprintf(&str[0], str.size() + 1, fmt, args...);
        return str;
    }

    std::string join(const std::vector<std::string> list, const std::string sep = ", ")
    {
        if (list.empty()) {
            return {};
        }

        return std::accumulate(std::next(list.begin()), list.end(), list[0],
                               [&sep](std::string acc, const std::string &next) { return std::move(acc) + sep + next; });
    }

    template<typename T> inline constexpr auto parseAs = [](const std::string &s) { return T::parse(s).value(); };
}

namespace libxtun::test
{
    constexpr const char *DEFAULT_IFADDR = "10.9.9.1";
    constexpr const char *DEFAULT_IFADDR_PREFIX = "10.9.9.1/32";
    constexpr const char *DEFAULT_ROUTE = "10.9.9.2";
    constexpr const char *DEFAULT_ROUTE_PREFIX = "10.9.9.2/32";
    constexpr uint16_t DEFAULT_PORT = 35777;

    struct Setup
    {
        std::string name;
        libxtun_proxy_proto proto;
        std::string clientA;
        std::optional<std::string> clientB;
    };

    namespace detail
    {
        inline std::optional<std::string> loadFromFile(const std::string& path)
        {
            std::ifstream f(path);
            if (!f) {
                return std::nullopt;
            }
            return std::string { std::istreambuf_iterator<char>(f), {} };
        }

        inline std::optional<Setup> awgSetup()
        {
            auto cfgA = loadFromFile(XTUN_TEST_SECRETS_DIR "/awg.conf");
            if (!cfgA) {
                return std::nullopt;
            }
            auto cfgB = loadFromFile(XTUN_TEST_SECRETS_DIR "/awgB.conf");

            return Setup {
                .name = "awg",
                .proto = LIBXTUN_PROXY_PROTO_AWG,
                .clientA = std::move(cfgA).value(),
                .clientB = std::move(cfgB),
            };
        }

        inline std::optional<Setup> xraySetup()
        {
            auto cfgA = loadFromFile(XTUN_TEST_SECRETS_DIR "/xray.json");
            if (!cfgA) {
                return std::nullopt;
            }
            auto cfgB = loadFromFile(XTUN_TEST_SECRETS_DIR "/xrayB.json");

            return Setup {
                .name = "xray",
                .proto = LIBXTUN_PROXY_PROTO_XRAY,
                .clientA = std::move(cfgA).value(),
                .clientB = std::move(cfgB),
            };
        }
    }

    inline std::vector<Setup> loadSetups()
    {
        std::vector<Setup> res;
        if (auto setup = detail::awgSetup()) {
            res.emplace_back(std::move(setup).value());
        }
        if (auto setup = detail::xraySetup()) {
            res.emplace_back(std::move(setup).value());
        }
        return res;
    }

    struct TunOpts : private NonCopyable
    {
    public:
        TunOpts()
        {
            m_opts.size = sizeof(libxtun_tunnel_opts);
            m_opts.macos_group = -1;
        }

        TunOpts &dns(std::vector<std::string> dns)
        {
            m_dns = dns;
            return *this;
        }
        TunOpts &dnsExceptions(std::vector<std::string> dnsExceptions)
        {
            m_dnsExceptions = dnsExceptions;
            return *this;
        }
        TunOpts &killswitchMode(libxtun_killswitch_mode killswitchMode)
        {
            m_opts.killswitch_mode = killswitchMode;
            return *this;
        }
        TunOpts &ifaddrs(std::vector<std::string> ifaddrs)
        {
            m_ifaddrs = ifaddrs;
            return *this;
        }
        TunOpts &mtu(int mtu)
        {
            m_opts.mtu = mtu;
            return *this;
        }
        TunOpts &excludedApps(std::vector<std::string> excludedApps, std::string serviceName)
        {
            m_excludedApps = excludedApps;
            m_splitServiceName = serviceName;
            return *this;
        }

        const libxtun_tunnel_opts &get()
        {
            m_opts.dns = toPtrs(m_dns, m_dnsPtrs);
            m_opts.dns_exceptions = toPtrs(m_dnsExceptions, m_dnsExceptionsPtrs);
            m_opts.if_addrs = toPtrs(m_ifaddrs, m_ifaddrsPtrs);
            m_opts.excluded_apps = toPtrs(m_excludedApps, m_excludedAppsPtrs);
            m_opts.split_service_name = m_splitServiceName.c_str();
            return m_opts;
        }

        Tunnel::Opts parsed() const
        {
            Tunnel::Opts result;
            std::ranges::transform(m_dns, std::back_inserter(result.dns), parseAs<net::IpAddress>);
            std::ranges::transform(m_dnsExceptions, std::back_inserter(result.dnsExceptions), parseAs<net::IpAddress>);
            std::ranges::transform(m_ifaddrs, std::back_inserter(result.ifAddrs), parseAs<net::IpPrefix>);
            result.excludedApps = m_excludedApps;
            result.serviceName = m_splitServiceName;
            result.killswitchMode = m_opts.killswitch_mode;
            result.mtu = m_opts.mtu;
            result.macosGroup = m_opts.macos_group;
            return result;
        }

    private:
        static const char *const *toPtrs(const std::vector<std::string> &list, std::vector<const char *> &ptrs)
        {
            ptrs.clear();
            ptrs.reserve(list.size() + 1);
            for (const auto &it : list) {
                ptrs.push_back(it.c_str());
            }
            ptrs.push_back(nullptr);
            return ptrs.data();
        }

        libxtun_tunnel_opts m_opts {};
        std::vector<std::string> m_dns;
        std::vector<std::string> m_dnsExceptions;
        std::vector<std::string> m_ifaddrs = { DEFAULT_IFADDR, "fd7a:3c91:5e02:1::1/64" };
        std::vector<std::string> m_excludedApps;
        std::string m_splitServiceName;
        std::vector<const char *> m_dnsPtrs, m_dnsExceptionsPtrs, m_ifaddrsPtrs, m_excludedAppsPtrs;
    };

    static std::vector<libxtun_proxy_proto> allProtos()
    {
        std::vector<libxtun_proxy_proto> res;
        for (int i = LIBXTUN_PROXY_PROTO_AWG; i < LIBXTUN_PROXY_PROTO_LAST; i++) {
            res.push_back(static_cast<libxtun_proxy_proto>(i));
        }
        return res;
    }

    static std::vector<libxtun_killswitch_mode> allKillswitchModes()
    {
        std::vector<libxtun_killswitch_mode> res;
        for (int i = LIBXTUN_KILLSWITCH_MODE_DISABLED; i <= LIBXTUN_KILLSWITCH_MODE_LAST; i++) {
            res.push_back(static_cast<libxtun_killswitch_mode>(i));
        }
        return res;
    }
}

#endif
