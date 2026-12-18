#include "pf.h"
#include "xtun.h"
#include "util/result.h"
#include "util/spawn.h"

#include <cstdlib>
#include <vector>

namespace libxtun::pf
{
    ResultXtunText<std::string> pfctl(const std::vector<std::string> &args, const std::string &input)
    {
        return spawn::run(BINARY, args, input);
    }

    ResultXtunText<std::string> loadRules(const std::string &rules, const std::string &anchor)
    {

        if (const auto result = pfctl({"-s", "rules"}, {}); !result) {
            return fail(result.error().code, "cannot read the main pf ruleset: " + result.error().text);
        } else if (result.has_value() && (result.value().find(ANCHOR_REF) == std::string::npos)) {
            return fail(LIBXTUN_ERR_SYSTEM, std::string("the main pf ruleset does not reference anchor ") + ANCHOR_REF);
        }
        return pfctl({ "-a", anchor, "-f", "-" }, rules);
    }

    ResultXtunText<std::string> flushRules(const std::string &anchor)
    {
        return pfctl({ "-a", anchor, "-F", "all" }, {});
    }

    ResultXtunText<std::string> enable(std::uint64_t &token)
    {
        auto result = pfctl({ "-E" }, {});
        if (!result) {
            return result;
        }

        const std::string &output = result.value();
        const std::size_t marker = output.find(TOKEN_MARKER);

        if (marker == std::string::npos || (token = std::strtoull(output.c_str() + marker + TOKEN_MARKER.size(), nullptr, 10)) == 0) {
            (void)pfctl({ "-d" }, {});
            return fail(LIBXTUN_ERR_SYSTEM, std::string(BINARY) + " -E printed no reference token");
        }
        return result;
    }

    ResultXtunText<std::string> disable(std::uint64_t token)
    {
        return pfctl({ "-X", std::to_string(token) }, {});
    }
}
