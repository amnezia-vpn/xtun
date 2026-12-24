#ifndef LIBXTUN_APP_SPLIT_TUNNEL_H
#define LIBXTUN_APP_SPLIT_TUNNEL_H

#include "log.h"
#include "util/noncopyable.h"
#include "util/result.h"
#include "xtun.h"

#include <memory>
#include <string>
#include <vector>

namespace libxtun
{
    class AppSplitTunnel : private NonCopyable
    {
    public:
        virtual ~AppSplitTunnel() = default;

        virtual libxtun_error activate(int ifIndex) = 0;
        virtual libxtun_error deactivate() = 0;
        virtual libxtun_error updateAddresses() = 0;
        virtual libxtun_error setTrafficBlocked(bool blocked) = 0;

        static ResultXtun<std::unique_ptr<AppSplitTunnel>> create(std::vector<std::string> apps,
                                                                  std::string serviceName, const Log &log);
    };
}

#endif // LIBXTUN_APP_SPLIT_TUNNEL_H
