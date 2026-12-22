#include "http_parser.h"
#include "net/ip.h"
#include "track/parser.h"
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <iterator>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace libxtun::track
{
    namespace
    {
        constexpr std::string_view TOKEN_SYMBOLS = "!#$%&'*+-.^_`|~";
        constexpr std::string_view WHITESPACE = " \t";
        constexpr std::string_view HOST_HEADER = "host";

        bool isTokenChar(char c)
        {
            return std::isalnum(static_cast<unsigned char>(c)) != 0 || TOKEN_SYMBOLS.find(c) != std::string_view::npos;
        }

        char toLower(char c)
        {
            return static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
    }

    std::optional<std::string> HttpParser::parse(std::span<const std::span<const std::byte>> payloads) const
    {
        const auto payload = payloads.front();
        std::string_view text(reinterpret_cast<const char *>(payload.data()), payload.size());

        const auto methodEnd = std::ranges::find_if_not(text, isTokenChar);
        if (methodEnd == text.end()) {
            return std::nullopt;
        }
        if (methodEnd == text.begin() || *methodEnd != ' ') {
            return std::string {};
        }

        auto next = text.find('\n');
        while (next != std::string_view::npos) {
            text.remove_prefix(next + 1);
            next = text.find('\n');
            if (next == std::string_view::npos) {
                break;
            }
            auto line = text.substr(0, next);
            if (line.ends_with('\r')) {
                line.remove_suffix(1);
            }
            if (line.empty()) {
                return std::string {};
            }
            const auto colon = line.find(':');
            if (colon == std::string_view::npos || !std::ranges::equal(line.substr(0, colon), HOST_HEADER, {}, toLower)) {
                continue;
            }

            auto value = line.substr(colon + 1);
            const auto first = value.find_first_not_of(WHITESPACE);
            value = first == std::string_view::npos ? std::string_view {}
                                                    : value.substr(first, value.find_last_not_of(WHITESPACE) + 1 - first);
            const auto host = value.starts_with('[') ? std::string_view {} : value.substr(0, value.find(':'));
            std::string domain;
            if (!net::IpAddress::parse(host)) {
                std::ranges::transform(host, std::back_inserter(domain), toLower);
            }
            return domain;
        }
        return std::nullopt;
    }
}
