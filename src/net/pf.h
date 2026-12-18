#ifndef LIBXTUN_NET_PF_H
#define LIBXTUN_NET_PF_H
#include "util/result.h"
#include "xtun.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace libxtun::pf
{
    constexpr const char *BINARY = "/sbin/pfctl";
    constexpr const char *ANCHOR_REF = "com.apple/*";
    constexpr std::string_view TOKEN_MARKER = "Token :";

    ResultXtunText<std::string> pfctl(const std::vector<std::string> &args, const std::string &input);
    ResultXtunText<std::string> loadRules(const std::string &rules, const std::string &anchor);
    ResultXtunText<std::string> flushRules(const std::string &anchor);
    ResultXtunText<std::string> enable(std::uint64_t &token);
    ResultXtunText<std::string> disable(std::uint64_t token);
}
#endif
