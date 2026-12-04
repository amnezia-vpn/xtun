#ifndef TEST_RESOLVERS_H
#define TEST_RESOLVERS_H

#include "tunnel.h"

#if defined(_WIN32)
    #include <netioapi.h>
#else
    #include "util/spawn.h"

    #include <sstream>
    #include <unistd.h>
#endif

#include <cstddef>
#include <optional>
#include <ostream>
#include <string>
#include <utility>
#include <vector>

#include <gtest/gtest.h>

namespace libxtun::test
{
#if defined(__linux__)
    const std::vector<std::string> ROUTING_DOMAINS { "~." };
#elif defined(__APPLE__)
    const std::vector<std::string> ROUTING_DOMAINS { "" };
#else
    const std::vector<std::string> ROUTING_DOMAINS;
#endif

    struct Resolvers
    {
        std::vector<std::string> servers;
        std::vector<std::string> domains;

        friend bool operator==(const Resolvers &, const Resolvers &) = default;
    };

    inline std::ostream &operator<<(std::ostream &out, const Resolvers &resolvers)
    {
        const auto list = [&out](const char *name, const std::vector<std::string> &items) {
            out << name << " [";
            for (const std::string &item : items) {
                out << " \"" << item << '"';
            }
            out << " ]";
        };
        list("servers", resolvers.servers);
        out << ", ";
        list("domains", resolvers.domains);
        return out;
    }

    inline Resolvers appliedResolvers(std::vector<std::string> servers)
    {
        std::vector<std::string> domains = servers.empty() ? std::vector<std::string> {} : ROUTING_DOMAINS;
        return { std::move(servers), std::move(domains) };
    }

    inline std::vector<std::string> split(const std::string &text, const char *separators)
    {
        std::vector<std::string> items;
        for (std::size_t start = text.find_first_not_of(separators); start != std::string::npos;) {
            const std::size_t end = text.find_first_of(separators, start);
            items.push_back(text.substr(start, end == std::string::npos ? end : end - start));
            start = text.find_first_not_of(separators, end);
        }
        return items;
    }

#if defined(_WIN32)
    struct Adapter
    {
        int ifIndex = 0;
        GUID guid {};
    };

    inline std::optional<Adapter> adapterOf(const std::string &name)
    {
        const std::wstring alias(name.begin(), name.end());
        NET_LUID luid {};
        NET_IFINDEX index = 0;
        Adapter adapter;
        if (::ConvertInterfaceAliasToLuid(alias.c_str(), &luid) != NO_ERROR
            || ::ConvertInterfaceLuidToIndex(&luid, &index) != NO_ERROR
            || ::ConvertInterfaceLuidToGuid(&luid, &adapter.guid) != NO_ERROR) {
            return std::nullopt;
        }
        adapter.ifIndex = static_cast<int>(index);
        return adapter;
    }

    inline std::optional<Resolvers> getTunResolvers(const std::string &tun)
    {
        const std::optional<Adapter> adapter = adapterOf(tun);
        if (!adapter) {
            return std::nullopt;
        }

        Resolvers resolvers;
        for (const bool ipv6 : { false, true }) {
            DNS_INTERFACE_SETTINGS settings {};
            settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            settings.Flags = DNS_SETTING_NAMESERVER | (ipv6 ? DNS_SETTING_IPV6 : 0);
            if (::GetInterfaceDnsSettings(adapter->guid, &settings) != NO_ERROR) {
                return std::nullopt;
            }

            const std::wstring servers = settings.NameServer != nullptr ? settings.NameServer : L"";
            ::FreeInterfaceDnsSettings(&settings);
            std::string narrow;
            for (const wchar_t c : servers) {
                narrow.push_back(static_cast<char>(c));
            }
            for (const std::string &server : split(narrow, ", ")) {
                resolvers.servers.push_back(server);
            }
        }
        return resolvers;
    }
#elif defined(__APPLE__)
    inline std::optional<Resolvers> getTunResolvers(const std::string &tun)
    {
        const auto output = libxtun::spawn::run("/usr/sbin/scutil", {},
                                                "show State:/Network/Service/xtun-" + tun + "/DNS\nquit\n");
        if (!output) {
            return std::nullopt;
        }

        Resolvers resolvers;
        std::vector<std::string> *section = nullptr;
        std::istringstream lines(output.value());
        for (std::string line; std::getline(lines, line);) {
            const std::size_t first = line.find_first_not_of(" \t");
            if (first == std::string::npos) {
                continue;
            }
            line.erase(0, first);

            if (line.starts_with("ServerAddresses : <array>")) {
                section = &resolvers.servers;
            } else if (line.starts_with("SupplementalMatchDomains : <array>")) {
                section = &resolvers.domains;
            } else if (line.starts_with("}")) {
                section = nullptr;
            } else if (const std::size_t colon = line.find(':'); section != nullptr && colon != std::string::npos) {
                const std::string value = line.substr(colon + 1);
                const std::size_t begin = value.find_first_not_of(" \t");
                const std::size_t end = value.find_last_not_of(" \t\r");
                section->push_back(begin == std::string::npos ? std::string() : value.substr(begin, end - begin + 1));
            }
        }
        return resolvers;
    }
#else
    inline std::optional<std::vector<std::string>> resolvectl(const char *verb, const std::string &tun)
    {
        for (const char *path : { "/usr/bin/resolvectl", "/bin/resolvectl" }) {
            if (::access(path, X_OK) != 0) {
                continue;
            }

            const auto output = libxtun::spawn::run(path, { verb, tun }, {});
            const std::size_t colon = output ? output.value().find("):") : std::string::npos;
            if (colon == std::string::npos) {
                return std::nullopt;
            }
            return split(output.value().substr(colon + 2), " \t\r\n");
        }
        return std::nullopt;
    }

    inline std::optional<Resolvers> getTunResolvers(const std::string &tun)
    {
        auto servers = resolvectl("dns", tun);
        auto domains = resolvectl("domain", tun);
        if (!servers || !domains) {
            return std::nullopt;
        }
        return Resolvers { std::move(*servers), std::move(*domains) };
    }
#endif

    inline void expectResolvers(const Tunnel &tun, const Resolvers &expected)
    {
        const std::optional<Resolvers> actual = getTunResolvers(tun.name());
        ASSERT_TRUE(actual) << "could not read the resolvers of " << tun.name();
        EXPECT_EQ(*actual, expected);
    }
}

#endif
