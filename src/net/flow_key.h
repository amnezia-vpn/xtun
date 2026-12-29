#ifndef NET_FLOW_KEY_H
#define NET_FLOW_KEY_H

#include "net/ip.h"
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace libxtun::net
{
    struct FlowKey
    {
        IpAddress src;
        IpAddress dst;
        uint16_t sport = 0;
        uint16_t dport = 0;
        uint8_t proto = 0;

        [[nodiscard]] static std::optional<FlowKey> parse(std::span<const std::byte> pkt, std::size_t &l4Offset) noexcept;

        FlowKey reversed() const noexcept;
        friend bool operator==(const FlowKey &, const FlowKey &) = default;
    };

    struct FlowKeyHash
    {
        std::size_t operator()(const FlowKey &key) const noexcept;
    };
}

#endif // NET_FLOW_KEY_H
