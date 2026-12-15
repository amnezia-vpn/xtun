#ifndef OVPN_H
#define OVPN_H

#include "io/remapping_io.h"

#include "proxy.h"
#include "tunnel_io.h"
#include "util/result.h"

#include <asio/impl/error_code.ipp>
#include <asio/io_context.hpp>
#include <client/ovpncli.hpp>
#include <memory>
#include <mutex>
#include <openvpn/buffer/buffer.hpp>
#include <openvpn/common/options.hpp>
#include <openvpn/common/stop.hpp>
#include <openvpn/crypto/cryptodc.hpp>
#include <openvpn/io/io.hpp>
#include <openvpn/transport/client/transbase.hpp>
#include <openvpn/tun/client/tunbase.hpp>
#include <openvpn/tun/client/tunprop.hpp>
#include <openvpn/tun/extern/config.hpp>
#include <optional>
#include <string>
#include <thread>
#include <utility>

namespace libxtun::proto
{
    class Ovpn final : public Proxy
    {
    public:
        static ResultXtun<std::unique_ptr<Ovpn>> create(const std::string &str, ProxyInit init);
        ~Ovpn() override;

        void attachIo(TunnelIo *io) override;
        void event(ProxyEvent ev) override;

        const char *name() override
        {
            return "openvpn";
        }

    protected:
        static ProxyProfile profileOf(const openvpn::OptionList &opts);

    private:
        class OvpnClient;
        class OvpnTunFactory;
        class OvpnTunClient;

        Ovpn(std::unique_ptr<OvpnClient> client, ProxyProfile profile, ProxyInit init);

        void eventLocked(ProxyEvent ev);
        void run() noexcept;

        std::optional<openvpn::Stop> m_asyncStop { std::in_place };
        std::thread m_workerThread;
        std::mutex m_eventMutex;
        std::unique_ptr<OvpnClient> m_client;
    };

    class Ovpn::OvpnClient final : public openvpn::ClientAPI::OpenVPNClient
    {
        friend class Ovpn;

    public:
        OvpnClient();

        const openvpn::OptionList &opt();

        openvpn::TunClientFactory *new_tun_factory(const openvpn::ExternalTun::Config &conf,
                                                   const openvpn::OptionList &) override;
        bool socket_protect(openvpn_io::detail::socket_type socket, std::string, bool ipv6) override;
        bool pause_on_connection_timeout() override;
        void event(const openvpn::ClientAPI::Event &ev) override;
        void acc_event(const openvpn::ClientAPI::AppCustomControlMessageEvent &ev) override;
        void log(const openvpn::ClientAPI::LogInfo &info) override;
        void external_pki_cert_request(openvpn::ClientAPI::ExternalPKICertRequest &request) override;
        void external_pki_sign_request(openvpn::ClientAPI::ExternalPKISignRequest &request) override;

    protected:
        openvpn::Stop *get_async_stop() override;
        Ovpn *m_ovpn;
    };

    class Ovpn::OvpnTunFactory final : public openvpn::TunClientFactory
    {
    public:
        OvpnTunFactory(Ovpn &ovpn, const openvpn::ExternalTun::Config &conf);

        openvpn::TunClient::Ptr new_tun_client_obj(openvpn_io::io_context &context, openvpn::TunClientParent &parent,
                                                   openvpn::TransportClient *) override;
        bool supports_epoch_data() override;

    private:
        Ovpn &m_ovpn;
        openvpn::ExternalTun::Config m_conf;
    };

    class Ovpn::OvpnTunClient final : public openvpn::TunClient
    {
    public:
        OvpnTunClient(Ovpn &ovpn, openvpn_io::io_context &context, openvpn::TunClientParent &parent,
                      const openvpn::ExternalTun::Config &conf);
        ~OvpnTunClient() override;

        std::string tun_name() const override;
        void tun_start(const openvpn::OptionList &opt, openvpn::TransportClient &transport,
                       openvpn::CryptoDCSettings &) override;
        void stop() override;
        void set_disconnect() override;
        bool tun_send(openvpn::BufferAllocated &packet) override;
        std::string vpn_ip4() const override;
        std::string vpn_ip6() const override;
        int vpn_mtu() const override;
        void apply_push_update(const openvpn::OptionList &, openvpn::TransportClient &) override;

    private:
        void handleOptions(const openvpn::OptionList &opt);

        Ovpn &m_ovpn;
        openvpn_io::io_context &m_context;
        openvpn::TunClientParent &m_parent;
        openvpn::ExternalTun::Config m_conf;
        std::optional<openvpn::TunProp::State> m_state { std::in_place };
        int m_mtu = 0;
        std::unique_ptr<RemappingIo> m_remapIo;
        TunnelIo *m_packetIo = nullptr;
    };
}

#endif // OVPN_H
