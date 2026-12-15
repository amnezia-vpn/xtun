#ifndef OVPN_IMPL_H
#define OVPN_IMPL_H

#include "ovpn.h"

#include <client/ovpncli.hpp>
#include <openvpn/io/io.hpp>

// Use the same thread-local log receiver as ovpncli.cpp in every adapter source file.
#define OPENVPN_LOG_CLASS openvpn::ClientAPI::LogReceiver
#define OPENVPN_LOG_INFO  openvpn::ClientAPI::LogInfo
#include <openvpn/log/logthread.hpp>

#include <openvpn/common/stop.hpp>
#include <openvpn/tun/extern/config.hpp>

#include <algorithm>
#include <atomic>
#include <initializer_list>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <thread>

namespace libxtun::proto
{
    namespace ovpn
    {
        inline bool isOneOf(std::string_view value, std::initializer_list<std::string_view> values)
        {
            return std::find(values.begin(), values.end(), value) != values.end();
        }

        [[noreturn]] inline void unsupported(const std::string &feature)
        {
            throw std::domain_error("openvpn: unsupported feature: " + feature);
        }

        ProxyProfile parseLocalProfile(const std::string &content);
        void validateSessionOptions(const openvpn::OptionList &opt);
        ProxyProfile makeLocalProfile(const openvpn::OptionList &opt);
        void validateRoutes(const ProxyProfile &profile, const openvpn::IP::Addr &server);
        int configureSession(const openvpn::OptionList &opt, const openvpn::ExternalTun::Config &conf,
                             const openvpn::IP::Addr &server, int initialMtu, openvpn::TunProp::State &state);
    }

    // Owns the OpenVPN3 client, connection threads, and local route profile.
    // Keeps OpenVPN3 details out of Ovpn's interface and stops its threads before deleting their objects.
    class Ovpn::Impl
    {
    public:
        explicit Impl(Ovpn &owner);
        ~Impl();
        
        void attachIo(TunnelIo *io);
        void event(ProxyEvent ev);
        ProxyProfile profile() const;

    private:
    };
}

#endif // OVPN_IMPL_H
