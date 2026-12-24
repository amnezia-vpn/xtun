#ifndef DIRECT_H
#define DIRECT_H

#include "../proxy.h"
#include "tunnel_io.h"
#include "util/result.h"
#include "xtun.h"
#include <atomic>
#include <memory>
#include <string>

namespace libxtun::proto
{
    class Direct : public Proxy
    {
    public:
        static ResultXtun<std::unique_ptr<Direct>> create(const std::string &conf, ClientCallbacks callbacks);
        ~Direct();

        ProxyProfile buildProfile() const override;
        void event(ProxyEvent ev) override;
        void attachIo(TunnelIo *io) override;

        const char *name() override
        {
            return "direct";
        }

    private:
        Direct(ClientCallbacks callbacks);
        void transitionStatus(libxtun_status status);

        void *m_handle = nullptr;
        std::atomic<libxtun_status> m_status = LIBXTUN_STATUS_DISCONNECTED;
    };

}

#endif // DIRECT_H
