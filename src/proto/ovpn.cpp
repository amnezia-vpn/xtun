#include "proto/ovpn.h"
#include "net/ip.h"
#include "proxy.h"
#include "tunnel_io.h"
#include "util/result.h"
#include "xtun.h"

#include <asio/impl/error_code.ipp>
#include <asio/io_context.hpp>
#include <cstddef>
#include <memory>
#include <mutex>
#include <openvpn/addr/addrpair.hpp>
#include <openvpn/buffer/buffer.hpp>
#include <openvpn/client/cliconstants.hpp>
#include <openvpn/client/dns.hpp>
#include <openvpn/client/dns_options.hpp>
#include <openvpn/client/rgopt.hpp>
#include <openvpn/common/exception.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/common/stop.hpp>
#include <openvpn/crypto/cryptodc.hpp>
#include <openvpn/frame/frame.hpp>
#include <openvpn/io/io.hpp>
#include <openvpn/transport/client/transbase.hpp>
#include <openvpn/tun/builder/capture.hpp>
#include <openvpn/tun/client/tunbase.hpp>
#include <openvpn/tun/client/tunprop.hpp>
#include <openvpn/tun/extern/config.hpp>
#include <openvpn/tun/tunmtu.hpp>
#include <ranges>
#include <string>
#include <thread>
#include <utility>

// source define internal protected structures, so embedding is necessary
#include <client/ovpncli.cpp>

namespace libxtun::proto
{
    ProxyProfile Ovpn::profileOf(const openvpn::OptionList &opt)
    {
        ProxyProfile profile;

        static constexpr struct
        {
            const char *name;
            int family;
        } params[] = {
            { "route", AF_INET },
            { "route-ipv6", AF_INET6 },
        };
        for (const auto &param : params) {
            if (const auto *idx = opt.get_index_ptr(param.name)) {
                for (const auto i : *idx) {
                    const openvpn::Option &o = opt[i];
                    const auto route =
                            openvpn::IP::AddrMaskPair::from_string(o.get(1, 256), o.get_optional(2, 256), "route");
                    const auto gateway = o.get_default(3, 256, "vpn_gateway");
                    const auto address = net::IpAddress::parse(route.addr.to_string());
                    if (!address || address->family() != param.family || !route.is_canonical()) {
                        throw openvpn::Exception(std::string(param.name) + " must be a valid canonical prefix");
                    }
                    if (gateway == "vpn_gateway") {
                        profile.routes.emplace_back(*address, route.netmask.prefix_len());
                    } else if (gateway == "net_gateway") {
                        profile.excludeRoutes.emplace_back(*address, route.netmask.prefix_len());
                    } else {
                        throw openvpn::Exception(
                                std::string(param.name)
                                + " destinations other than vpn_gateway or net_gateway are not supported");
                    }
                }
            }
        }

        openvpn::DnsOptionsParser dnsParser(opt, false);
        if (!dnsParser.search_domains.empty()) {
            throw openvpn::Exception("DNS search domains are unsupported");
        }
        for (const auto &server : dnsParser.servers | std::views::values) {
            if (!server.domains.empty() || !server.sni.empty() || server.dnssec != openvpn::DnsServer::Security::Unset
                || (server.transport != openvpn::DnsServer::Transport::Unset
                    && server.transport != openvpn::DnsServer::Transport::Plain)) {
                throw openvpn::Exception("only plain DNS servers supported");
            }
            for (const auto &addr : server.addresses) {
                const auto parsed = net::IpAddress::parse(addr.address);
                if (!parsed) {
                    throw openvpn::Exception("invalid DNS server address");
                }
                if (addr.port != 0 && addr.port != 53) {
                    throw openvpn::Exception("only either 53, or 0(default) port supported for DNS");
                }
                profile.dnsServers.emplace_back(*parsed);
            }
        }

        const openvpn::RedirectGatewayFlags rg(opt);
        if (rg.redirect_gateway_ipv4_enabled()) {
            profile.routes.emplace_back(net::IpAddress::fromV4(in_addr {}), 0);
        }
        if (rg.redirect_gateway_ipv6_enabled()) {
            profile.routes.emplace_back(net::IpAddress::fromV6(in6_addr {}), 0);
        }

        profile.mtu = openvpn::parse_tun_mtu(opt, 0);

        return profile;
    }

    Ovpn::Ovpn(std::unique_ptr<OvpnClient> client, ProxyProfile profile, ProxyInit init)
        : Proxy(std::move(init), std::move(profile)), m_client(std::move(client))
    {
        m_client->m_ovpn = this;
    }

    Ovpn::~Ovpn() = default;

    ResultXtun<std::unique_ptr<Ovpn>> Ovpn::create(const std::string &str, ProxyInit init)
    {
        auto callbacks = init.callbacks;

        openvpn::ClientAPI::OpenVPNClientHelper helper;
        openvpn::ClientAPI::MergeConfig mc = helper.merge_config_string(str);

        try {
            openvpn::ClientAPI::Config config;
            config.content = mc.profileContent;
            config.dco = false;

            auto cli = std::make_unique<Ovpn::OvpnClient>();

            const openvpn::ClientAPI::EvalConfig ec = cli->eval_config(config);
            if (ec.error) {
                throw openvpn::Exception(ec.message);
            }
            if (!ec.autologin || ec.externalPki || ec.privateKeyPasswordRequired || !ec.staticChallenge.empty()) {
                throw openvpn::Exception(
                        "openvpn: an inline client certificate and an unencrypted private key are required; "
                        "username/password, External PKI and interactive authentication are not supported");
            }

            auto profile = profileOf(cli->opt());
            return std::unique_ptr<Ovpn>(new Ovpn(std::move(cli), std::move(profile), std::move(init)));
        } catch (const openvpn::Exception &ex) {
            if (callbacks.onLog) {
                callbacks.onLog(ex.what(), callbacks.onLogPriv);
            }
            return fail(LIBXTUN_ERR_INVALID_ARGS);
        }
    }

    void Ovpn::attachIo(TunnelIo *io)
    {
        if (io == nullptr) {
            Proxy::attachIo(nullptr);
            return;
        }

        Proxy::attachIo(io);
    }

    void Ovpn::event(ProxyEvent ev)
    {
        std::unique_lock lock(m_eventMutex);
        eventLocked(ev);
    }

    void Ovpn::eventLocked(ProxyEvent ev)
    {
        switch (ev) {
        case ProxyEvent::Up:
            m_asyncStop->stop();
            m_asyncStop.emplace();
            m_workerThread = std::thread([this]() { run(); });
            break;
        case ProxyEvent::Down: m_asyncStop->stop(); break;
        case ProxyEvent::MtuUpdate:
            if (profile().mtu != m_io.mtu()) {
                // ovpn has no way to update MTU on-the-fly
                // so restart is the only option here
                eventLocked(ProxyEvent::Down);
                eventLocked(ProxyEvent::Up);
            }
            break;
        }
    }

    void Ovpn::run() noexcept
    {
        openvpn::Stop::Scope close(&*m_asyncStop, [this]() {
            m_io.halt();
            if (m_workerThread.joinable() && m_workerThread.get_id() != std::this_thread::get_id()) {
                m_workerThread.join();
            }
        });

        while (!openvpn::Stop::is_triggered(&*m_asyncStop)) {
            try {
                if (const auto result = m_client->connect(); result.error) {
                    if (result.status == "NETWORK_UNAVAILABLE") {
                        publishStatus(LIBXTUN_STATUS_NO_NETWORK);
                    }
                    throw openvpn::Exception("connect failed: " + result.status + ": " + result.message);
                }
            } catch (const openvpn::Exception &e) {
                // backoff ?
                emitLog(e.what());
            }
        }
    }

    Ovpn::OvpnClient::OvpnClient()
    {
    }

    const openvpn::OptionList &Ovpn::OvpnClient::opt()
    {
        return state->options;
    }

    openvpn::TunClientFactory *Ovpn::OvpnClient::new_tun_factory(const openvpn::ExternalTun::Config &conf,
                                                                 const openvpn::OptionList &opt)
    {
        m_ovpn->publishProfile(Ovpn::profileOf(opt));
        return new Ovpn::OvpnTunFactory(*m_ovpn, conf);
    }

    bool Ovpn::OvpnClient::socket_protect(openvpn_io::detail::socket_type socket, std::string, bool ipv6)
    {
        m_ovpn->sockCb(static_cast<int>(socket));
        return true;
    }

    bool Ovpn::OvpnClient::pause_on_connection_timeout()
    {
        return false;
    }

    void Ovpn::OvpnClient::event(const openvpn::ClientAPI::Event &ev)
    {
        m_ovpn->emitLog(std::string(ev.name + (ev.info.empty() ? "" : ": " + ev.info)).c_str());
        if (ev.name == "CONNECTED") {
            m_ovpn->publishStatus(LIBXTUN_STATUS_CONNECTED);
            return;
        }
        if (ev.name == "RECONNECTING" || ev.name == "DISCONNECTED") {
            m_ovpn->publishStatus(LIBXTUN_STATUS_DISCONNECTED);
            return;
        }
    }

    void Ovpn::OvpnClient::acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent &ev)
    {
        (void)ev;
    }

    void Ovpn::OvpnClient::log(const openvpn::ClientAPI::LogInfo &info)
    {
        m_ovpn->emitLog(info.text.c_str());
    }

    void Ovpn::OvpnClient::external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest &request)
    {
        request.error = true;
        request.errorText = "external PKI is not supported";
    }

    void Ovpn::OvpnClient::external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest &request)
    {
        request.error = true;
        request.errorText = "external PKI is not supported";
    }

    openvpn::Stop *Ovpn::OvpnClient::get_async_stop()
    {
        return &*m_ovpn->m_asyncStop;
    }

    Ovpn::OvpnTunFactory::OvpnTunFactory(Ovpn &ovpn, const openvpn::ExternalTun::Config &conf)
        : m_ovpn(ovpn), m_conf(conf)
    {
    }

    openvpn::TunClient::Ptr Ovpn::OvpnTunFactory::new_tun_client_obj(openvpn_io::io_context &context,
                                                                     openvpn::TunClientParent &parent,
                                                                     openvpn::TransportClient *)
    {
        return new Ovpn::OvpnTunClient(m_ovpn, context, parent, m_conf);
    }

    bool Ovpn::OvpnTunFactory::supports_epoch_data()
    {
        return true;
    }

    Ovpn::OvpnTunClient::OvpnTunClient(Ovpn &ovpn, openvpn_io::io_context &context, openvpn::TunClientParent &parent,
                                       const openvpn::ExternalTun::Config &conf)
        : m_ovpn(ovpn), m_context(context), m_parent(parent), m_conf(conf)
    {
    }

    Ovpn::OvpnTunClient::~OvpnTunClient()
    {
    }

    std::string Ovpn::OvpnTunClient::tun_name() const
    {
        return "xtun";
    }

    void Ovpn::OvpnTunClient::tun_start(const openvpn::OptionList &opt, openvpn::TransportClient &transport,
                                        openvpn::CryptoDCSettings &)
    {
        openvpn::TunBuilderCapture capture;
        openvpn::TunProp::configure_builder(&capture, &*m_state, m_conf.stats.get(), transport.server_endpoint_addr(),
                                            m_conf.tun_prop, opt, nullptr, false);
        auto &frame = (*m_conf.frame)[openvpn::Frame::READ_TUN];

        m_parent.tun_connected();
    }

    void Ovpn::OvpnTunClient::stop()
    {
        m_state.emplace();
    }

    void Ovpn::OvpnTunClient::set_disconnect()
    {
    }

    bool Ovpn::OvpnTunClient::tun_send(openvpn::BufferAllocated &packet)
    {
        int n = m_ovpn.m_io.write({ reinterpret_cast<const std::byte *>(packet.c_data()), packet.size() });
        return n == static_cast<int>(packet.size());
    }

    std::string Ovpn::OvpnTunClient::vpn_ip4() const
    {
        return m_state->vpn_ip4_addr.specified() ? m_state->vpn_ip4_addr.to_string() : "";
    }

    std::string Ovpn::OvpnTunClient::vpn_ip6() const
    {
        return m_state->vpn_ip6_addr.specified() ? m_state->vpn_ip6_addr.to_string() : "";
    }

    int Ovpn::OvpnTunClient::vpn_mtu() const
    {
        return m_state->mtu;
    }

    void Ovpn::OvpnTunClient::apply_push_update(const openvpn::OptionList &opt, openvpn::TransportClient &)
    {
        m_ovpn.publishProfile(Ovpn::profileOf(opt));
    }
}
