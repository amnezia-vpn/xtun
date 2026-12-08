#ifndef LIBXTUN_NET_IPTABLES_H
#define LIBXTUN_NET_IPTABLES_H
#include "util/result.h"
#include "xtun.h"

#include <string>
#include <vector>

namespace libxtun::iptables
{
    ResultXtunText<std::string> run(int family, const std::vector<std::string> &args);
    ResultXtunText<std::string> restore(int family, const std::string &rules);
    ResultXtunText<std::string> rules(int family, const std::string &table, const std::string &chain);
}
#endif
