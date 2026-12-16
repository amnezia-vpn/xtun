#include "dns_linux.h"
#include "net/ip.h"
#include "util/os_error.h"
#include "xtun.h"

#include <systemd/sd-bus.h>

#include <cstddef>
#include <memory>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace libxtun
{
    namespace
    {
        constexpr const char *RESOLVED_NAME = "org.freedesktop.resolve1";
        constexpr const char *RESOLVED_PATH = "/org/freedesktop/resolve1";
        constexpr const char *RESOLVED_MANAGER = "org.freedesktop.resolve1.Manager";

        class BusMessage final : private NonCopyable
        {
        public:
            BusMessage(sd_bus *bus, const char *member) : m_bus(bus)
            {
                sd_bus_message *raw = nullptr;
                m_status = sd_bus_message_new_method_call(bus, &raw, RESOLVED_NAME, RESOLVED_PATH, RESOLVED_MANAGER,
                                                          member);
                m_message.reset(raw);
            }

            template<typename... A> BusMessage &append(const char *types, A... args)
            {
                return then([&](sd_bus_message *message) { return sd_bus_message_append(message, types, args...); });
            }

            BusMessage &open(char type, const char *contents)
            {
                return then([&](sd_bus_message *message) {
                    return sd_bus_message_open_container(message, type, contents);
                });
            }

            BusMessage &close()
            {
                return then(sd_bus_message_close_container);
            }

            BusMessage &appendBytes(std::span<const std::byte> bytes)
            {
                return then([&](sd_bus_message *message) {
                    return sd_bus_message_append_array(message, 'y', bytes.data(), bytes.size());
                });
            }

            int send()
            {
                if (m_status < 0) {
                    return m_status;
                }

                sd_bus_error error = SD_BUS_ERROR_NULL;
                const std::unique_ptr<sd_bus_error, SdBusErrorDeleter> errorGuard(&error);
                return sd_bus_call(m_bus, m_message.get(), 0, &error, nullptr);
            }

        private:
            template<typename F> BusMessage &then(F &&call)
            {
                if (m_status >= 0) {
                    m_status = call(m_message.get());
                }
                return *this;
            }

            sd_bus *m_bus;
            std::unique_ptr<sd_bus_message, SdBusMessageDeleter> m_message;
            int m_status = 0;
        };

        int setLinkDns(sd_bus *bus, int ifIndex, const std::vector<net::IpAddress> &resolvers)
        {
            BusMessage message(bus, "SetLinkDNS");
            message.append("i", ifIndex).open('a', "(iay)");
            for (const net::IpAddress &resolver : resolvers) {
                message.open('r', "iay").append("i", resolver.family()).appendBytes(resolver.octets()).close();
            }
            return message.close().send();
        }

        int setLinkDomains(sd_bus *bus, int ifIndex)
        {
            return BusMessage(bus, "SetLinkDomains")
                    .append("i", ifIndex)
                    .open('a', "(sb)")
                    .append("(sb)", ".", 1)
                    .close()
                    .send();
        }
    }

    std::unique_ptr<LinuxDns> LinuxDns::open(int ifIndex, const TunnelLog &log)
    {
        sd_bus *rawBus = nullptr;
        if (const int rc = sd_bus_open_system(&rawBus); rc < 0) {
            log.warning("DNS: cannot connect to the system D-Bus, DNS servers will not be set: " + osError(-rc));
            return nullptr;
        }
        std::unique_ptr<sd_bus, SdBusDeleter> bus(rawBus);

        sd_bus_error error = SD_BUS_ERROR_NULL;
        const std::unique_ptr<sd_bus_error, SdBusErrorDeleter> errorGuard(&error);
        sd_bus_message *rawReply = nullptr;
        const int rc = sd_bus_call_method(bus.get(), "org.freedesktop.DBus", "/org/freedesktop/DBus",
                                          "org.freedesktop.DBus", "NameHasOwner", &error, &rawReply, "s",
                                          RESOLVED_NAME);
        const std::unique_ptr<sd_bus_message, SdBusMessageDeleter> reply(rawReply);

        if (rc < 0) {
            log.warning("DNS: cannot check whether systemd-resolved is running, DNS servers will not be set: "
                        + osError(-rc));
            return nullptr;
        }
        int hasOwner = 0;
        if (sd_bus_message_read(reply.get(), "b", &hasOwner) < 0 || hasOwner == 0) {
            log.warning("DNS: systemd-resolved is not running, DNS servers will not be set");
            return nullptr;
        }
        return std::make_unique<LinuxDns>(std::move(bus), ifIndex, log);
    }

    libxtun_error LinuxDns::applyResolvers(const std::vector<net::IpAddress> &resolvers)
    {
        if (const int rc = setLinkDns(m_bus.get(), m_ifIndex, resolvers); rc < 0) {
            m_log.error("DNS: cannot set DNS servers to " + serverList(resolvers)
                        + " on the TUN interface in systemd-resolved: " + osError(-rc));
            revert();
            return LIBXTUN_ERR_DNS;
        }
        if (const int rc = setLinkDomains(m_bus.get(), m_ifIndex); rc < 0) {
            m_log.error("DNS: cannot send all DNS queries to the TUN interface in systemd-resolved: " + osError(-rc));
            revert();
            return LIBXTUN_ERR_DNS;
        }
        flushResolverCache();
        return LIBXTUN_OK;
    }

    void LinuxDns::revertResolvers() noexcept
    {
        if (const int rc = BusMessage(m_bus.get(), "RevertLink").append("i", m_ifIndex).send(); rc < 0) {
            m_log.warning("DNS: cannot remove DNS settings of the TUN interface in systemd-resolved: " + osError(-rc));
        }
    }

    void LinuxDns::flushResolverCache()
    {
        BusMessage(m_bus.get(), "FlushCaches").send();
    }
}
