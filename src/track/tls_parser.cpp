#include "tls_parser.h"
#include "net/network_order.h"
#include "track/parser.h"
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>

namespace libxtun::track
{
    namespace
    {
        constexpr std::byte HANDSHAKE_RECORD { 0x16 };
        constexpr std::byte MAJOR_VERSION { 0x03 };
        constexpr std::byte MIN_MINOR_VERSION { 0x01 };
        constexpr std::byte MAX_MINOR_VERSION { 0x04 };
        constexpr std::byte CLIENT_HELLO { 0x01 };
        constexpr std::byte HOST_NAME { 0x00 };
        constexpr uint16_t SERVER_NAME = 0;
        constexpr std::size_t RECORD_HEADER_LEN = 5;
        constexpr std::size_t HANDSHAKE_HEADER_LEN = 4;
        constexpr std::size_t VERSION_AND_RANDOM_LEN = 2 + 32;

        std::optional<std::span<const std::byte>> readVector(std::span<const std::byte> data, std::size_t &offset, std::size_t lengthSize)
        {
            if (offset + lengthSize > data.size()) {
                return std::nullopt;
            }
            const std::size_t length = lengthSize == 1 ? std::to_integer<std::size_t>(data[offset]) : net::readBigEndian16(data, offset);
            offset += lengthSize;
            if (offset + length > data.size()) {
                return std::nullopt;
            }
            const auto vector = data.subspan(offset, length);
            offset += length;
            return vector;
        }
    }

    std::optional<std::string> TlsParser::parse(std::span<const std::span<const std::byte>> payloads) const
    {
        const auto payload = payloads.front();
        if (payload.size() < RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN) {
            return std::nullopt;
        }
        if (payload[0] != HANDSHAKE_RECORD || payload[1] != MAJOR_VERSION || payload[2] < MIN_MINOR_VERSION
            || payload[2] > MAX_MINOR_VERSION || payload[5] != CLIENT_HELLO) {
            return std::string {};
        }
        const std::size_t recordLength = net::readBigEndian16(payload, 3);
        const std::size_t helloLength = std::to_integer<std::size_t>(payload[6]) << 16 | net::readBigEndian16(payload, 7);
        if (HANDSHAKE_HEADER_LEN + helloLength > recordLength) {
            return std::string {};
        }
        if (payload.size() < RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN + helloLength) {
            return std::nullopt;
        }

        const auto hello = payload.subspan(RECORD_HEADER_LEN + HANDSHAKE_HEADER_LEN, helloLength);
        std::size_t offset = VERSION_AND_RANDOM_LEN;
        if (!readVector(hello, offset, 1) || !readVector(hello, offset, 2) || !readVector(hello, offset, 1)) {
            return std::string {};
        }
        const auto extensions = readVector(hello, offset, 2);
        if (!extensions) {
            return std::string {};
        }

        std::size_t extensionOffset = 0;
        while (extensionOffset + sizeof(uint16_t) <= extensions->size()) {
            const auto type = net::readBigEndian16(*extensions, extensionOffset);
            extensionOffset += sizeof(uint16_t);
            const auto extension = readVector(*extensions, extensionOffset, 2);
            if (!extension) {
                return std::string {};
            }
            if (type != SERVER_NAME) {
                continue;
            }

            std::size_t listOffset = 0;
            const auto names = readVector(*extension, listOffset, 2);
            if (!names || names->empty() || names->front() != HOST_NAME) {
                return std::string {};
            }
            std::size_t nameOffset = 1;
            const auto name = readVector(*names, nameOffset, 2);
            if (!name) {
                return std::string {};
            }
            return domainOf(std::string_view(reinterpret_cast<const char *>(name->data()), name->size()));
        }
        return std::string {};
    }
}
