#include "dns_windows.h"
#include "net/ip.h"
#include "util/os_error.h"
#include "util/process.h"
#include "util/result.h"
#include "xtun.h"

#include <windows.h>

#include <netioapi.h>
#include <winerror.h>

#include <algorithm>
#include <iterator>
#include <memory>
#include <string>
#include <variant>
#include <vector>

namespace libxtun
{
    namespace
    {
        ResultXtunText<std::monostate> netsh(const std::vector<std::string> &args)
        {
            const ResultXtun<int> result = process::run("netsh.exe", args);
            if (result && result.value() == 0) {
                return std::monostate {};
            }
            std::string command = "netsh";
            for (const std::string &arg : args) {
                command += " " + arg;
            }
            return fail(LIBXTUN_ERR_DNS,
                        result ? "\"" + command + "\" exited with code " + std::to_string(result.value())
                               : "cannot start \"" + command + "\"");
        }
    }

    std::unique_ptr<WindowsDns> WindowsDns::open(int ifIndex, const TunnelLog &log)
    {
        if (ifIndex <= 0) {
            return nullptr;
        }
        NET_LUID luid {};
        GUID guid {};
        NETIO_STATUS rc = ::ConvertInterfaceIndexToLuid(static_cast<NET_IFINDEX>(ifIndex), &luid);
        if (rc == NO_ERROR) {
            rc = ::ConvertInterfaceLuidToGuid(&luid, &guid);
        }
        if (rc != NO_ERROR) {
            log.warning("DNS: cannot find the TUN interface (ifindex " + std::to_string(ifIndex)
                        + "), DNS servers will not be set: " + osError(rc));
            return nullptr;
        }

        const auto setSettings = reinterpret_cast<SetInterfaceDnsSettingsFn>(
                ::GetProcAddress(::GetModuleHandleW(L"iphlpapi.dll"), "SetInterfaceDnsSettings"));
        return std::make_unique<WindowsDns>(ifIndex, guid, setSettings, log);
    }

    libxtun_error WindowsDns::applyResolvers(const std::vector<net::IpAddress> &resolvers)
    {
        for (const int family : { AF_INET, AF_INET6 }) {
            std::vector<net::IpAddress> servers;
            std::ranges::copy_if(resolvers, std::back_inserter(servers),
                                 [family](const net::IpAddress &resolver) { return resolver.family() == family; });
            if (const auto result = setNameServers(family, servers); !result) {
                m_log.error(std::string("DNS: cannot set ") + (family == AF_INET6 ? "IPv6" : "IPv4") + " DNS servers to "
                            + serverList(servers) + " on the TUN interface: " + result.error().text);
                revert();
                return LIBXTUN_ERR_DNS;
            }
        }
        flushResolverCache();
        return LIBXTUN_OK;
    }

    void WindowsDns::revertResolvers() noexcept
    {
        try {
            for (const int family : { AF_INET, AF_INET6 }) {
                if (const auto result = setNameServers(family, {}); !result) {
                    m_log.warning(std::string("DNS: cannot remove ") + (family == AF_INET6 ? "IPv6" : "IPv4")
                                  + " DNS servers from the TUN interface: " + result.error().text);
                }
            }
        } catch (...) {
        }
    }

    void WindowsDns::flushResolverCache()
    {
        const HMODULE dnsapi = ::LoadLibraryExW(L"dnsapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (dnsapi == nullptr) {
            return;
        }
        if (const auto flush = reinterpret_cast<BOOL(WINAPI *)()>(::GetProcAddress(dnsapi, "DnsFlushResolverCache"))) {
            flush();
        }
        ::FreeLibrary(dnsapi);
    }

    ResultXtunText<std::monostate> WindowsDns::setNameServers(int family, const std::vector<net::IpAddress> &servers)
    {
        if (m_setSettings != nullptr) {
            std::wstring list;
            for (const net::IpAddress &server : servers) {
                const std::string address = server.toString();
                list += (list.empty() ? L"" : L",") + std::wstring(address.begin(), address.end());
            }

            DNS_INTERFACE_SETTINGS settings {};
            settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
            settings.Flags = DNS_SETTING_NAMESERVER | (family == AF_INET6 ? DNS_SETTING_IPV6 : 0);
            settings.NameServer = list.data();
            if (const NETIO_STATUS rc = m_setSettings(m_guid, &settings); rc != NO_ERROR) {
                return fail(LIBXTUN_ERR_DNS, "SetInterfaceDnsSettings returned " + osError(rc));
            }
            return std::monostate {};
        }

        const std::string protocol = family == AF_INET6 ? "ipv6" : "ipv4";
        const std::string name = "name=" + std::to_string(m_ifIndex);
        if (auto result = netsh({ "interface", protocol, "set", "dnsservers", name, "source=static", "address=none",
                                  "validate=no" });
            !result) {
            return result;
        }
        for (const net::IpAddress &server : servers) {
            if (auto result = netsh({ "interface", protocol, "add", "dnsservers", name, "address=" + server.toString(),
                                      "validate=no" });
                !result) {
                return result;
            }
        }
        return std::monostate {};
    }
}
