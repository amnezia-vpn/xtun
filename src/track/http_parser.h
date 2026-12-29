#ifndef TRACK_HTTP_PARSER_H
#define TRACK_HTTP_PARSER_H

#include "track/parser.h"
#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace libxtun::track
{
    class HttpParser final : public Parser
    {
    public:
        std::optional<std::string> parse(std::span<const std::span<const std::byte>> payloads) const override;
    };
}

#endif // TRACK_HTTP_PARSER_H
