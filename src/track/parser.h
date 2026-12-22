#ifndef TRACK_PARSER_H
#define TRACK_PARSER_H

#include "net/flow_key.h"
#include <cstddef>
#include <optional>
#include <span>
#include <string>

namespace libxtun::track
{
    class Parser
    {
    public:
        virtual ~Parser() = default;

        virtual std::optional<std::string> parse(std::span<const std::span<const std::byte>> payloads) const = 0;
    };

    const Parser *parserFor(const net::FlowKey &key);
}

#endif // TRACK_PARSER_H
