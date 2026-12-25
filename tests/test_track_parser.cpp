#include "net/network_order.h"
#include "track/http_parser.h"
#include "track/parser.h"
#include "track/tls_parser.h"
#include "util/bytes.h"
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <gtest/gtest.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>

using namespace libxtun;

namespace
{
    using test::makeBytes;

    const track::HttpParser HTTP_PARSER {};
    const track::TlsParser TLS_PARSER {};

    constexpr std::string_view REQUEST = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";

    // clang-format off
    constexpr auto CLIENT_HELLO = makeBytes(
        // TLS record: handshake, TLS 1.0, length 69
        0x16, 0x03, 0x01, 0x00, 0x45,
        // handshake: ClientHello, length 65
        0x01, 0x00, 0x00, 0x41,
        // client version TLS 1.2, random
        0x03, 0x03,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        // session ID: empty; cipher suites: TLS_AES_128_GCM_SHA256; compression methods: null
        0x00,
        0x00, 0x02, 0x13, 0x01,
        0x01, 0x00,
        // extensions, length 22
        0x00, 0x16,
        // server_name, length 11: name list, length 9: host_name, length 6
        0x00, 0x00, 0x00, 0x0b, 0x00, 0x09, 0x00, 0x00, 0x06,
        's', 'e', 'r', 'v', 'e', 'r',
        // supported_versions, length 3: TLS 1.3
        0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04
    );
    // clang-format on
    constexpr std::size_t SERVER_NAME_EXTENSION_OFFSET = 52;
    constexpr std::size_t SERVER_NAME_EXTENSION_LEN = 15;
    constexpr uint16_t GREASE_EXTENSION = 0x0a0a;

    std::optional<std::string> parse(const track::Parser &parser, std::span<const std::byte> payload)
    {
        const std::array payloads { payload };
        return parser.parse(payloads);
    }

    std::optional<std::string> parse(const track::Parser &parser, std::string_view payload)
    {
        return parse(parser, std::as_bytes(std::span(payload)));
    }
}

TEST(HttpParser, HostWithPortAndCapitalsGivesDomain)
{
    EXPECT_EQ(parse(HTTP_PARSER, "GET / HTTP/1.1\r\nHost: Example.COM:8080\r\n\r\n"), "example.com")
            << "the port or the upper case of Host: Example.COM:8080 reached the domain";
}

TEST(HttpParser, HostAfterOtherHeadersGivesDomain)
{
    EXPECT_EQ(parse(HTTP_PARSER, "GET / HTTP/1.1\r\nUser-Agent: curl/8.5.0\r\nAccept: */*\r\nHost: example.com\r\n\r\n"), "example.com")
            << "the Host header after User-Agent and Accept was not found";
}

TEST(HttpParser, TruncatedRequestGivesNullopt)
{
    for (std::size_t len = 0; len <= REQUEST.find("\r\n\r\n") + 1; ++len) {
        EXPECT_EQ(parse(HTTP_PARSER, REQUEST.substr(0, len)), std::nullopt)
                << "the first " << len << " bytes of the request end before the Host line, but the parser did not return nullopt";
    }
    EXPECT_EQ(parse(HTTP_PARSER, REQUEST), "example.com") << "the complete request gave no host";
}

TEST(HttpParser, IpLiteralHostGivesEmptyDomain)
{
    EXPECT_EQ(parse(HTTP_PARSER, "GET / HTTP/1.1\r\nHost: 93.184.216.34\r\n\r\n"), "")
            << "the IPv4 address in Host reached the classifiers as a domain";
    EXPECT_EQ(parse(HTTP_PARSER, "GET / HTTP/1.1\r\nHost: [2001:db8::1]:8080\r\n\r\n"), "")
            << "the IPv6 address in Host reached the classifiers as a domain";
}

TEST(HttpParser, ClientHelloGivesEmptyDomain)
{
    EXPECT_EQ(parse(HTTP_PARSER, CLIENT_HELLO), "") << "the HTTP parser returned nullopt or a domain for the TLS ClientHello";
}

TEST(TlsParser, ServerNameFirstGivesDomain)
{
    EXPECT_EQ(parse(TLS_PARSER, CLIENT_HELLO), "server") << "server_name as the first extension was not read";
}

TEST(TlsParser, ServerNameLastGivesDomain)
{
    auto serverNameLast = CLIENT_HELLO;
    std::rotate(serverNameLast.begin() + SERVER_NAME_EXTENSION_OFFSET,
                serverNameLast.begin() + SERVER_NAME_EXTENSION_OFFSET + SERVER_NAME_EXTENSION_LEN, serverNameLast.end());
    EXPECT_EQ(parse(TLS_PARSER, serverNameLast), "server") << "server_name after supported_versions was not found";
}

TEST(TlsParser, TruncatedClientHelloGivesNullopt)
{
    for (std::size_t len = 0; len < CLIENT_HELLO.size(); ++len) {
        EXPECT_EQ(parse(TLS_PARSER, std::span(CLIENT_HELLO).first(len)), std::nullopt)
                << "the ClientHello has " << CLIENT_HELLO.size() << " bytes, but the parser did not return nullopt for the first " << len;
    }
}

TEST(TlsParser, NoServerNameGivesEmptyDomain)
{
    auto withoutServerName = CLIENT_HELLO;
    net::writeBigEndian16(withoutServerName, SERVER_NAME_EXTENSION_OFFSET, GREASE_EXTENSION);
    EXPECT_EQ(parse(TLS_PARSER, withoutServerName), "") << "the parser returned nullopt or a domain for the ClientHello without server_name";
}

TEST(TlsParser, HttpRequestGivesEmptyDomain)
{
    EXPECT_EQ(parse(TLS_PARSER, REQUEST), "") << "the TLS parser returned nullopt or a domain for the HTTP request";
}
