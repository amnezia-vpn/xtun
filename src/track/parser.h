#ifndef TRACK_PARSER_H
#define TRACK_PARSER_H

#include "net/flow_key.h"
#include <cstddef>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace libxtun::track
{
    class Parser
    {
    public:
        virtual ~Parser() = default;

        virtual std::optional<std::string> parse(std::span<const std::span<const std::byte>> payloads) const = 0;
    };

    const Parser *parserFor(const net::FlowKey &key);
    std::string domainOf(std::string_view host);
}

#endif // TRACK_PARSER_H
