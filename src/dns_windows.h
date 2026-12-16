#ifndef LIBXTUN_DNS_WINDOWS_H
#define LIBXTUN_DNS_WINDOWS_H

#include "dns.h"
#include "util/result.h"
#include "xtun.h"

#include <winsock2.h>

#include <iphlpapi.h>
#include <netioapi.h>

#include <memory>
#include <variant>

namespace libxtun
{
    using SetInterfaceDnsSettingsFn = NETIO_STATUS(WINAPI *)(GUID, const DNS_INTERFACE_SETTINGS *);

    class WindowsDns final : public Dns
    {
    public:
        WindowsDns(int ifIndex, const GUID &guid, SetInterfaceDnsSettingsFn setSettings, const TunnelLog &log = {}) noexcept
            : m_ifIndex(ifIndex), m_guid(guid), m_setSettings(setSettings), m_log(log)
        {
        }

        static std::unique_ptr<WindowsDns> open(int ifIndex, const TunnelLog &log);

    protected:
        libxtun_error applyResolvers(const std::vector<net::IpAddress> &resolvers) override;
        void revertResolvers() noexcept override;

    private:
        ResultXtunText<std::monostate> setNameServers(int family, const std::vector<net::IpAddress> &servers);
        void flushResolverCache();

        int m_ifIndex = 0;
        GUID m_guid {};
        SetInterfaceDnsSettingsFn m_setSettings = nullptr;
        const TunnelLog m_log;
    };
}

#endif // LIBXTUN_DNS_WINDOWS_H
