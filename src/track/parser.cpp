#include "parser.h"
#include "net/flow_key.h"
#include "net/sys.h"
#include "track/http_parser.h"
#include <cstdint>

namespace libxtun::track
{
    namespace
    {
        constexpr uint16_t HTTP_PORT = 80;

        const HttpParser HTTP_PARSER {};
    }

    const Parser *parserFor(const net::FlowKey &key)
    {
        if (key.proto == IPPROTO_TCP && key.dport == HTTP_PORT) {
            return &HTTP_PARSER;
        }
        return nullptr;
    }
}
