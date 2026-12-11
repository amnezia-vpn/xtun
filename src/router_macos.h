#ifndef ROUTER_MACOS_H
#define ROUTER_MACOS_H

#include "router.h"
#include "xtun.h"

#include <mutex>

namespace libxtun
{
    class MacosRouter : public Router
    {
    public:
        MacosRouter(RouterListener &listener, const TunnelLog &log) : Router(listener), m_log(log)
        {
        }

        libxtun_error configureInterface(const std::string &ifname, int ifindex,
                                         const std::vector<net::IpPrefix> &addresses) override;
        libxtun_error setMtu(int mtu) override;
        void revert() override;
        void protectSocket(int fd) override;
        void onRouteChanged() override;

    protected:
        libxtun_error addProxyRoutes(const std::vector<net::IpPrefix> &routes,
                                     const std::vector<net::IpPrefix> &excludes) override;
        void removeProxyRoutes() override;

    private:
        struct Uplink
        {
            unsigned ifindex = 0;
            unsigned char gw[16] = { 0 };

            friend bool operator==(const Uplink &, const Uplink &) = default;
        };

        libxtun_error setUp();
        libxtun_error addAddress(const net::IpPrefix &prefix);
        libxtun_error addV4Address(const unsigned char *octets);
        libxtun_error addV6Address(const unsigned char *octets);
        libxtun_error rtSend(int family, const unsigned char *dst, int prefix, const void *gw, unsigned gwLen,
                             int flags, unsigned index, bool add);
        libxtun_error updateRoute(int family, const unsigned char *dst, int prefix, bool add);
        libxtun_error updateGatewayRoute(int family, const unsigned char *dst, int prefix, const unsigned char *gw,
                                         unsigned scope, bool add);
        libxtun_error updateRouteFor(const net::IpPrefix &prefix, bool add);
        libxtun_error updateFullTunnelRoutes(int family, bool add);
        libxtun_error updateUplinkRoutes(int family, const Uplink &uplink, bool add);
        Uplink getGatewayAndIface(int family);

        const TunnelLog m_log;
        std::recursive_mutex m_mtx;
        int m_ifindex = -1;
        std::string m_ifname;
        std::vector<net::IpPrefix> m_addresses;
        std::vector<net::IpPrefix> m_routes;
        std::vector<net::IpPrefix> m_excludes;
        bool m_fullV4 = false;
        bool m_fullV6 = false;
        Uplink m_uplinkV4;
        Uplink m_uplinkV6;
        int m_rtseq = 1;
    };
}

#endif // ROUTER_MACOS_H
