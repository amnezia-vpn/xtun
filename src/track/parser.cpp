#include "parser.h"
#include "net/flow_key.h"
#include "net/ip.h"
#include "net/sys.h"
#include "track/http_parser.h"
#include "track/tls_parser.h"
#include <algorithm>
#include <cctype>
#include <cstdint>
#include <iterator>
#include <string>
#include <string_view>

namespace libxtun::track
{
    namespace
    {
        constexpr uint16_t HTTP_PORT = 80;
        constexpr uint16_t HTTPS_PORT = 443;

        const HttpParser HTTP_PARSER {};
        const TlsParser TLS_PARSER {};
    }

    const Parser *parserFor(const net::FlowKey &key)
    {
        if (key.proto == IPPROTO_TCP && key.dport == HTTP_PORT) {
            return &HTTP_PARSER;
        }
        if (key.proto == IPPROTO_TCP && key.dport == HTTPS_PORT) {
            return &TLS_PARSER;
        }
        return nullptr;
    }

    std::string domainOf(std::string_view host)
    {
        std::string domain;
        if (!net::IpAddress::parse(host)) {
            std::ranges::transform(host, std::back_inserter(domain),
                                   [](char c) { return static_cast<char>(std::tolower(static_cast<unsigned char>(c))); });
        }
        return domain;
    }
}
