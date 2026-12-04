#ifndef TEST_IP_H
#define TEST_IP_H

#include "guaranteed.h"
#include "net/ip.h"

#include <string>
#include <vector>

namespace libxtun::test
{
    inline std::vector<net::IpPrefix> prefixes(const std::vector<std::string> &cidrs)
    {
        std::vector<net::IpPrefix> out;
        for (const std::string &cidr : cidrs) {
            out.push_back(guaranteed(net::IpPrefix::parse(cidr)));
        }
        return out;
    }

    inline std::vector<net::IpAddress> addresses(const std::vector<std::string> &texts)
    {
        std::vector<net::IpAddress> out;
        for (const std::string &text : texts) {
            out.push_back(guaranteed(net::IpAddress::parse(text)));
        }
        return out;
    }
}

#endif
