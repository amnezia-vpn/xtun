#ifndef LIBXTUN_DNS_LINUX_H
#define LIBXTUN_DNS_LINUX_H

#include "dns.h"
#include "xtun.h"

#include <systemd/sd-bus.h>

#include <memory>
#include <utility>

namespace libxtun
{
    struct SdBusDeleter
    {
        void operator()(sd_bus *bus) const noexcept
        {
            sd_bus_unref(bus);
        }
    };

    struct SdBusMessageDeleter
    {
        void operator()(sd_bus_message *message) const noexcept
        {
            sd_bus_message_unref(message);
        }
    };

    struct SdBusErrorDeleter
    {
        void operator()(sd_bus_error *error) const noexcept
        {
            sd_bus_error_free(error);
        }
    };

    class LinuxDns final : public Dns
    {
    public:
        LinuxDns(std::unique_ptr<sd_bus, SdBusDeleter> bus, int ifIndex, const TunnelLog &log) noexcept
            : m_bus(std::move(bus)), m_ifIndex(ifIndex), m_log(log)
        {
        }

        static std::unique_ptr<LinuxDns> open(int ifIndex, const TunnelLog &log);

    protected:
        libxtun_error applyResolvers(const std::vector<net::IpAddress> &resolvers) override;
        void revertResolvers() noexcept override;

    private:
        void flushResolverCache();

        std::unique_ptr<sd_bus, SdBusDeleter> m_bus;
        int m_ifIndex = -1;
        const TunnelLog m_log;
    };
}

#endif // LIBXTUN_DNS_LINUX_H
