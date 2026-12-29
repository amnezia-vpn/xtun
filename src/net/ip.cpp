#include "ip.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <cstddef>
#include <cstring>
#include <span>
#include <sstream>

namespace libxtun::net
{
    int ipv6L4Offset(const void *b, int n, uint8_t &proto)
    {
        uint16_t fragOffset = 0;
        return ipv6L4Offset(b, n, proto, fragOffset);
    }

    int ipv6L4Offset(const void *b, int n, uint8_t &proto, uint16_t &fragOffset)
    {
        auto *p = reinterpret_cast<const uint8_t *>(b);
        if (n < 40) {
            return -1;
        }
        uint8_t nh = p[6];
        int off = 40;
        fragOffset = 0;

        for (;;) {
            switch (nh) {
            case 0:     // Hop-by-Hop Options
            case 43:    // Routing
            case 60:    // Destination Options
            case 135:   // Mobility
            case 139:   // HIP
            case 140: { // Shim6
                if (off + 2 > n) {
                    return -1;
                }
                int extLen = (p[off + 1] + 1) * 8;
                if (off + extLen > n) {
                    return -1;
                }
                nh = p[off];
                off += extLen;
            } break;
            case 44: { // Fragment Header
                if (off + 8 > n) {
                    return -1;
                }
                nh = p[off];
                fragOffset = static_cast<uint16_t>((p[off + 2] << 8 | p[off + 3]) >> 3);
                off += 8;
            } break;
            case 51: { // IPSec Authentication Header
                if (off + 12 > n) {
                    return -1;
                }
                int extLen = (p[off + 1] + 2) * 4;
                if (off + extLen > n) {
                    return -1;
                }
                nh = p[off];
                off += extLen;
            } break;
            case 50: // IPSec Encapsulating Security Payload
                return -1;
            case 59: // No Next Header
                return -1;
            default: proto = nh; return off;
            }
        }
    }

    namespace
    {

        constexpr std::size_t V4_OCTETS = 4;
        constexpr std::size_t V6_OCTETS = 16;

        std::size_t octetsFor(int family) noexcept
        {
            return family == AF_INET6 ? V6_OCTETS : V4_OCTETS;
        }

        unsigned octetAt(std::span<const std::byte> octets, std::size_t index) noexcept
        {
            return std::to_integer<unsigned>(octets[index]);
        }

        bool routableV4(std::span<const std::byte> o) noexcept
        {
            const unsigned first = octetAt(o, 0);
            const unsigned second = octetAt(o, 1);

            if (first == 0 || first == 127 || first >= 224) {
                return false;
            }
            if (first == 10 || (first == 172 && (second & 0xf0u) == 16) || (first == 192 && second == 168)) {
                return false;
            }
            if (first == 169 && second == 254) {
                return false;
            }
            return !(first == 100 && (second & 0xc0u) == 64);
        }

        bool routableV6(std::span<const std::byte> o) noexcept
        {
            in6_addr addr {};
            std::memcpy(&addr, o.data(), V6_OCTETS);

            if (IN6_IS_ADDR_UNSPECIFIED(&addr) || IN6_IS_ADDR_LOOPBACK(&addr) || IN6_IS_ADDR_LINKLOCAL(&addr)
                || IN6_IS_ADDR_SITELOCAL(&addr) || IN6_IS_ADDR_MULTICAST(&addr) || IN6_IS_ADDR_V4MAPPED(&addr)) {
                return false;
            }
            return (octetAt(o, 0) & 0xfeu) != 0xfcu;
        }
    }

    std::optional<IpAddress> IpAddress::parse(std::string_view text)
    {
        const std::string value(text);

        in_addr v4 {};
        if (::inet_pton(AF_INET, value.c_str(), &v4) == 1) {
            return fromV4(v4);
        }
        in6_addr v6 {};
        if (::inet_pton(AF_INET6, value.c_str(), &v6) == 1) {
            return fromV6(v6);
        }
        return std::nullopt;
    }

    IpAddress IpAddress::fromOctets(int family, std::span<const std::byte> octets) noexcept
    {
        IpAddress out;
        out.m_family = family;
        std::copy_n(octets.begin(), octetsFor(family), out.m_octets.begin());
        return out;
    }

    IpAddress IpAddress::fromV4(const in_addr &addr) noexcept
    {
        return fromOctets(AF_INET, std::as_bytes(std::span(&addr, 1)));
    }

    IpAddress IpAddress::fromV6(const in6_addr &addr) noexcept
    {
        return fromOctets(AF_INET6, std::as_bytes(std::span(&addr, 1)));
    }

    std::span<const std::byte> IpAddress::octets() const noexcept
    {
        return { m_octets.data(), valid() ? octetsFor(m_family) : 0 };
    }

    std::string IpAddress::toString() const
    {
        if (!valid()) {
            return {};
        }
        std::array<char, INET6_ADDRSTRLEN> buf {};
        if (::inet_ntop(m_family, m_octets.data(), buf.data(), buf.size()) == nullptr) {
            return {};
        }
        return buf.data();
    }

    bool IpAddress::globallyRoutable() const noexcept
    {
        switch (m_family) {
        case AF_INET: return routableV4(octets());
        case AF_INET6: return routableV6(octets());
        default: return false;
        }
    }

    IpPrefix::IpPrefix(IpAddress address, unsigned bits) noexcept : m_address(address), m_bits(bits)
    {
    }

    std::optional<IpPrefix> IpPrefix::parse(std::string_view cidr)
    {
        const auto slash = cidr.find('/');
        const auto address = IpAddress::parse(cidr.substr(0, slash));
        if (!address) {
            return std::nullopt;
        }

        const unsigned hostBits = address->family() == AF_INET6 ? 128u : 32u;
        if (slash == std::string_view::npos) {
            return IpPrefix(*address, hostBits);
        }

        const std::string_view text = cidr.substr(slash + 1);
        unsigned bits = 0;
        const auto *end = text.data() + text.size();
        const auto [stopped, ec] = std::from_chars(text.data(), end, bits);
        if (ec != std::errc {} || stopped != end || bits > hostBits) {
            return std::nullopt;
        }
        return IpPrefix(*address, bits);
    }

    bool IpPrefix::contains(const IpAddress &addr) const noexcept
    {
        if (!m_address.valid() || addr.family() != m_address.family()) {
            return false;
        }

        return IpPrefix(addr, m_bits).network() == network();
    }

    bool IpPrefix::contains(const IpPrefix &prefix) const noexcept
    {
        return m_bits <= prefix.bits() && contains(prefix.address());
    }

    IpPrefix IpPrefix::network() const noexcept
    {
        if (!m_address.valid()) {
            return *this;
        }

        const auto source = m_address.octets();
        std::array<std::byte, V6_OCTETS> masked {};
        const std::size_t whole = m_bits / 8;
        const unsigned remainder = m_bits % 8;

        std::copy_n(source.begin(), whole, masked.begin());
        if (remainder != 0) {
            const unsigned mask = (0xffu << (8 - remainder)) & 0xffu;
            masked[whole] = static_cast<std::byte>(octetAt(source, whole) & mask);
        }

        return IpPrefix(IpAddress::fromOctets(m_address.family(), masked), m_bits);
    }

    std::array<IpPrefix, 2> IpPrefix::bisect() const noexcept
    {
        const IpPrefix lower = IpPrefix(m_address, m_bits + 1).network();
        std::array<std::byte, V6_OCTETS> octets {};
        std::ranges::copy(lower.address().octets(), octets.begin());
        octets[m_bits / 8] |= static_cast<std::byte>(0x80u >> (m_bits % 8));
        const IpPrefix upper(IpAddress::fromOctets(m_address.family(), octets), m_bits + 1);
        return { lower, upper };
    }

    std::string IpPrefix::toString() const
    {
        std::ostringstream ss;
        ss << m_address.toString() << '/' << m_bits;
        return ss.str();
    }

    PrefixSet PrefixSet::parseAll(std::span<const std::string> cidrs)
    {
        PrefixSet out;
        for (const std::string &cidr : cidrs) {
            if (const auto prefix = IpPrefix::parse(cidr)) {
                out.insert(*prefix);
            }
        }
        return out;
    }

    void PrefixSet::insert(IpPrefix prefix)
    {
        m_prefixes.push_back(prefix);
    }

    bool PrefixSet::contains(const IpAddress &addr) const noexcept
    {
        return std::ranges::any_of(m_prefixes, [&addr](const IpPrefix &prefix) { return prefix.contains(addr); });
    }

    bool PrefixSet::hasDefaultRoute(int family) const noexcept
    {
        return std::ranges::any_of(m_prefixes, [family](const IpPrefix &prefix) {
            return prefix.isDefaultRoute() && prefix.address().family() == family;
        });
    }

    SockAddr::SockAddr(const IpAddress &addr, std::uint16_t port) noexcept
    {
        const auto octets = addr.octets();

        if (addr.family() == AF_INET) {
            auto *v4 = reinterpret_cast<sockaddr_in *>(&m_storage);
            v4->sin_family = AF_INET;
            v4->sin_port = htons(port);
            std::memcpy(&v4->sin_addr, octets.data(), octets.size());
            m_size = sizeof(sockaddr_in);
        } else if (addr.family() == AF_INET6) {
            auto *v6 = reinterpret_cast<sockaddr_in6 *>(&m_storage);
            v6->sin6_family = AF_INET6;
            v6->sin6_port = htons(port);
            std::memcpy(&v6->sin6_addr, octets.data(), octets.size());
            m_size = sizeof(sockaddr_in6);
        }
    }

    const sockaddr *SockAddr::data() const noexcept
    {
        return reinterpret_cast<const sockaddr *>(&m_storage);
    }
}
