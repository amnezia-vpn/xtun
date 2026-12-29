#ifndef TRACK_TLS_PARSER_H
#define TRACK_TLS_PARSER_H

#include "track/parser.h"
#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace libxtun::track
{
    class TlsParser final : public Parser
    {
    public:
        std::optional<std::string> parse(std::span<const std::span<const std::byte>> payloads) const override;
    };
}

#endif // TRACK_TLS_PARSER_H
