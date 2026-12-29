#include "flow_key.h"
#include "net/ip.h"
#include "net/sys.h"
#include "net/tcp.h"
#include "net/udp.h"
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>

namespace libxtun::net
{
    namespace
    {
        constexpr uint64_t FNV_OFFSET = 0xcbf29ce484222325;
        constexpr uint64_t FNV_PRIME = 0x100000001b3;
    }

    std::size_t FlowKeyHash::operator()(const FlowKey &key) const noexcept
    {
        uint64_t hash = FNV_OFFSET;
        const auto mix = [&hash](uint64_t value) { hash = (hash ^ value) * FNV_PRIME; };
        for (const auto octet : key.src.octets()) {
            mix(std::to_integer<uint64_t>(octet));
        }
        for (const auto octet : key.dst.octets()) {
            mix(std::to_integer<uint64_t>(octet));
        }
        mix(key.sport);
        mix(key.dport);
        mix(key.proto);
        return static_cast<std::size_t>(hash);
    }

    std::optional<FlowKey> FlowKey::parse(std::span<const std::byte> pkt, std::size_t &l4Offset) noexcept
    {
        if (pkt.empty()) {
            return std::nullopt;
        }

        FlowKey key;
        std::size_t offset = 0;
        switch (std::to_integer<unsigned>(pkt[0]) >> 4) {
        case 4: {
            if (pkt.size() < IpView::HEADER_LEN) {
                return std::nullopt;
            }
            const IpView ip(pkt.first<IpView::HEADER_LEN>());
            if (ip.fragmentOffset() != 0 || ip.ihlBytes() < IpView::HEADER_LEN) {
                return std::nullopt;
            }
            offset = ip.ihlBytes();
            key.src = ip.srcAddress();
            key.dst = ip.dstAddress();
            key.proto = ip.protocol();
        } break;
        case 6: {
            uint16_t fragOffset = 0;
            const int off = ipv6L4Offset(pkt.data(), static_cast<int>(pkt.size()), key.proto, fragOffset);
            if (off < 0 || fragOffset != 0) {
                return std::nullopt;
            }
            const Ip6View ip(pkt.first<Ip6View::HEADER_LEN>());
            offset = static_cast<std::size_t>(off);
            key.src = ip.srcAddress();
            key.dst = ip.dstAddress();
        } break;
        default: return std::nullopt;
        }

        if (key.proto == IPPROTO_TCP && pkt.size() >= offset + TcpView::HEADER_LEN) {
            const TcpView tcp(pkt.subspan(offset).first<TcpView::HEADER_LEN>());
            key.sport = tcp.sport();
            key.dport = tcp.dport();
        } else if (key.proto == IPPROTO_UDP && pkt.size() >= offset + UdpView::HEADER_LEN) {
            const UdpView udp(pkt.subspan(offset).first<UdpView::HEADER_LEN>());
            key.sport = udp.sport();
            key.dport = udp.dport();
        } else {
            return std::nullopt;
        }
        l4Offset = offset;
        return key;
    }

    FlowKey FlowKey::reversed() const noexcept
    {
        return FlowKey { .src = dst, .dst = src, .sport = dport, .dport = sport, .proto = proto };
    }
}
