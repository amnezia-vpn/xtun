#include "killswitch_linux.h"
#include "fwmark.h"
#include "net/iptables.h"
#include "xtun.h"

#include <sstream>
#include <string>
#include <vector>

namespace libxtun
{
    namespace
    {
        std::string iptablesRules(int family, const std::string &ifName, const std::vector<net::IpPrefix> &prefixes,
                                  const std::vector<net::IpPrefix> &excludes,
                                  const std::vector<net::IpAddress> &dnsServers)
        {
            std::ostringstream input;
            input << "*filter\n"
                  << ':' << CHAIN << " - [0:0]\n"
                  << ':' << DNS_CHAIN << " - [0:0]\n"
                  << "-A " << CHAIN << " -o lo -j ACCEPT\n"
                  << "-A " << CHAIN << " -m mark --mark " << std::showbase << std::hex << PROXY_FWMARK << " -j ACCEPT\n"
                  << "-A " << CHAIN << " -p udp "
                  << (family == AF_INET6 ? "--sport 546 --dport 547" : "--sport 68 --dport 67") << " -j ACCEPT\n";
            if (family == AF_INET6) {
                for (const char *type : { "router-solicitation", "neighbour-solicitation", "neighbour-advertisement" }) {
                    input << "-A " << CHAIN << " -p ipv6-icmp --icmpv6-type " << type << " -j ACCEPT\n";
                }
            }
            if (!prefixes.empty()) {
                input << "-A " << CHAIN << " -p udp --dport 53 -j " << DNS_CHAIN << "\n"
                      << "-A " << CHAIN << " -p tcp -m multiport --dports 53,853 -j " << DNS_CHAIN << "\n";
                for (const net::IpAddress &server : dnsServers) {
                    if (server.family() == family) {
                        input << "-A " << DNS_CHAIN << " -d " << server.toString() << " -j RETURN\n";
                    }
                }
                input << "-A " << DNS_CHAIN << " -j REJECT\n";
            }
            input << "-A " << CHAIN << " -o " << ifName << " -j ACCEPT\n";
            for (const net::IpPrefix &exclude : excludes) {
                if (exclude.address().family() == family) {
                    input << "-A " << CHAIN << " -d " << exclude.toString() << " -j ACCEPT\n";
                }
            }
            for (const net::IpPrefix &prefix : prefixes) {
                if (prefix.address().family() == family) {
                    input << "-A " << CHAIN << " -d " << prefix.toString() << " -j REJECT\n";
                }
            }
            input << "COMMIT\n";
            return input.str();
        }
    }

    LinuxKillswitch::~LinuxKillswitch()
    {
        if (installed() && !persistent()) {
            remove();
        }
    }

    libxtun_error LinuxKillswitch::install(int ifIndex, const std::string &ifName)
    {
        (void)ifIndex;

        m_ifName = ifName;
        if (const auto rc = setProtected({}, {}, {}); rc != LIBXTUN_OK) {
            remove();
            return rc;
        }

        for (const int family : { AF_INET, AF_INET6 }) {
            if (!iptables::run(family, { "-t", "filter", "-C", "OUTPUT", "-j", CHAIN })) {
                if (const auto inserted = iptables::run(family, { "-t", "filter", "-I", "OUTPUT", "1", "-j", CHAIN });
                    !inserted) {
                    m_log.error("killswitch: cannot send outgoing traffic through the " + std::string(CHAIN)
                                + " chain: " + inserted.error().text);
                    remove();
                    return LIBXTUN_ERR_SYSTEM;
                }
            }
        }

        return LIBXTUN_OK;
    }

    libxtun_error LinuxKillswitch::setProtected(const std::vector<net::IpPrefix> &prefixes,
                                                const std::vector<net::IpPrefix> &excludes,
                                                const std::vector<net::IpAddress> &dnsServers)
    {
        for (const int family : { AF_INET, AF_INET6 }) {
            if (const auto loaded =
                        iptables::restore(family, iptablesRules(family, m_ifName, prefixes, excludes, dnsServers));
                !loaded) {
                m_log.error(std::string("killswitch: cannot load ") + (family == AF_INET6 ? "IPv6" : "IPv4")
                            + " firewall rules: " + loaded.error().text);
                if (family == AF_INET6) {
                    if (const auto restored = iptables::restore(
                                AF_INET, iptablesRules(AF_INET, m_ifName, m_prefixes, m_excludes, m_dnsServers));
                        !restored) {
                        m_log.warning("killswitch: cannot restore the previous IPv4 firewall rules: "
                                      + restored.error().text);
                    }
                }
                return loaded.error().code;
            }
        }
        m_prefixes = prefixes;
        m_excludes = excludes;
        m_dnsServers = dnsServers;
        return LIBXTUN_OK;
    }

    void LinuxKillswitch::remove() noexcept
    {
        m_prefixes.clear();
        m_excludes.clear();
        m_dnsServers.clear();
        for (const int family : { AF_INET, AF_INET6 }) {
            iptables::run(family, { "-t", "filter", "-D", "OUTPUT", "-j", CHAIN });
            iptables::run(family, { "-t", "filter", "-F", CHAIN });
            iptables::run(family, { "-t", "filter", "-X", CHAIN });
            iptables::run(family, { "-t", "filter", "-F", DNS_CHAIN });
            iptables::run(family, { "-t", "filter", "-X", DNS_CHAIN });
        }
    }
}
