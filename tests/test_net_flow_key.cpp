#include "net/flow_key.h"
#include "net/ip.h"
#include "net/network_order.h"
#include "net/sys.h"
#include "util/guaranteed.h"
#include <cstddef>
#include <cstdint>
#include <gtest/gtest.h>
#include <initializer_list>
#include <vector>

using namespace libxtun;

namespace
{
    using Bytes = std::vector<std::byte>;

    constexpr uint8_t IP_OPTION_EOL = 0;
    constexpr uint8_t IP_OPTION_NOP = 1;
    constexpr uint8_t HOP_BY_HOP = 0;
    constexpr uint8_t FRAGMENT = 44;
    constexpr uint8_t DESTINATION_OPTIONS = 60;
    constexpr uint8_t PAD_N = 1;

    net::IpAddress addr(const char *text)
    {
        return test::guaranteed(net::IpAddress::parse(text));
    }

    void appendBytes(Bytes &packet, std::initializer_list<uint8_t> values)
    {
        for (const auto value : values) {
            packet.push_back(std::byte { value });
        }
    }

    void appendAddress(Bytes &packet, const char *text)
    {
        const auto octets = addr(text).octets();
        packet.insert(packet.end(), octets.begin(), octets.end());
    }

    Bytes ipv4Packet(uint8_t proto, uint16_t fragmentOffset = 0, bool moreFragments = false, std::initializer_list<uint8_t> options = {})
    {
        Bytes packet;
        appendBytes(packet, { static_cast<uint8_t>(0x40 | (5 + options.size() / 4)), 0, 0, 0, 0, 0 });
        net::appendBigEndian16(packet, static_cast<uint16_t>((moreFragments ? 0x2000 : 0) | fragmentOffset / 8));
        appendBytes(packet, { 64, proto, 0, 0 });
        appendAddress(packet, "10.9.9.1");
        appendAddress(packet, "93.184.216.34");
        appendBytes(packet, options);
        return packet;
    }

    Bytes ipv6Packet(uint8_t nextHeader)
    {
        Bytes packet;
        appendBytes(packet, { 0x60, 0, 0, 0, 0, 0, nextHeader, 64 });
        appendAddress(packet, "fd00::1");
        appendAddress(packet, "fd00::2");
        return packet;
    }

    void appendExtensionHeader(Bytes &packet, uint8_t nextHeader)
    {
        appendBytes(packet, { nextHeader, 0, PAD_N, 4, 0, 0, 0, 0 });
    }

    void appendFragmentHeader(Bytes &packet, uint8_t nextHeader, uint16_t fragmentOffset, bool moreFragments)
    {
        appendBytes(packet, { nextHeader, 0 });
        net::appendBigEndian16(packet, static_cast<uint16_t>(fragmentOffset / 8 << 3 | (moreFragments ? 1 : 0)));
        appendBytes(packet, { 0, 0, 0, 0 });
    }

    void appendTcpHeader(Bytes &packet, uint16_t sport, uint16_t dport)
    {
        net::appendBigEndian16(packet, sport);
        net::appendBigEndian16(packet, dport);
        appendBytes(packet, { 0, 0, 0, 0, 0, 0, 0, 0, 0x50, 0, 0, 0, 0, 0, 0, 0 });
    }

    void appendUdpHeader(Bytes &packet, uint16_t sport, uint16_t dport)
    {
        net::appendBigEndian16(packet, sport);
        net::appendBigEndian16(packet, dport);
        appendBytes(packet, { 0, 8, 0, 0 });
    }
}

TEST(NetFlowKey, ParsesBothFamilies)
{
    std::size_t l4Offset = 0;

    Bytes v4Tcp = ipv4Packet(IPPROTO_TCP, 0, false, { IP_OPTION_NOP, IP_OPTION_NOP, IP_OPTION_NOP, IP_OPTION_EOL });
    appendTcpHeader(v4Tcp, 12345, 80);
    EXPECT_EQ(net::FlowKey::parse(v4Tcp, l4Offset),
              (net::FlowKey { .src = addr("10.9.9.1"), .dst = addr("93.184.216.34"), .sport = 12345, .dport = 80, .proto = IPPROTO_TCP }));
    EXPECT_EQ(l4Offset, 24U);

    Bytes v4Udp = ipv4Packet(IPPROTO_UDP);
    appendUdpHeader(v4Udp, 12345, 53);
    EXPECT_EQ(net::FlowKey::parse(v4Udp, l4Offset),
              (net::FlowKey { .src = addr("10.9.9.1"), .dst = addr("93.184.216.34"), .sport = 12345, .dport = 53, .proto = IPPROTO_UDP }));
    EXPECT_EQ(l4Offset, 20U);

    Bytes v6Tcp = ipv6Packet(IPPROTO_TCP);
    appendTcpHeader(v6Tcp, 12345, 443);
    EXPECT_EQ(net::FlowKey::parse(v6Tcp, l4Offset),
              (net::FlowKey { .src = addr("fd00::1"), .dst = addr("fd00::2"), .sport = 12345, .dport = 443, .proto = IPPROTO_TCP }));
    EXPECT_EQ(l4Offset, 40U);

    Bytes v6Udp = ipv6Packet(HOP_BY_HOP);
    appendExtensionHeader(v6Udp, DESTINATION_OPTIONS);
    appendExtensionHeader(v6Udp, IPPROTO_UDP);
    appendUdpHeader(v6Udp, 12345, 443);
    EXPECT_EQ(net::FlowKey::parse(v6Udp, l4Offset),
              (net::FlowKey { .src = addr("fd00::1"), .dst = addr("fd00::2"), .sport = 12345, .dport = 443, .proto = IPPROTO_UDP }));
    EXPECT_EQ(l4Offset, 56U);
}

TEST(NetFlowKey, OnlyFirstFragmentGetsTheKey)
{
    std::size_t l4Offset = 0;

    Bytes v4First = ipv4Packet(IPPROTO_UDP, 0, true);
    appendUdpHeader(v4First, 12345, 443);
    EXPECT_TRUE(net::FlowKey::parse(v4First, l4Offset).has_value());

    Bytes v4Later = ipv4Packet(IPPROTO_UDP, 8, false);
    appendUdpHeader(v4Later, 12345, 443);
    EXPECT_FALSE(net::FlowKey::parse(v4Later, l4Offset).has_value());

    Bytes v6First = ipv6Packet(FRAGMENT);
    appendFragmentHeader(v6First, IPPROTO_UDP, 0, true);
    appendUdpHeader(v6First, 12345, 443);
    EXPECT_TRUE(net::FlowKey::parse(v6First, l4Offset).has_value());

    Bytes v6Later = ipv6Packet(FRAGMENT);
    appendFragmentHeader(v6Later, IPPROTO_UDP, 8, false);
    appendUdpHeader(v6Later, 12345, 443);
    EXPECT_FALSE(net::FlowKey::parse(v6Later, l4Offset).has_value());
}

TEST(NetFlowKey, TruncatedPacketsGetNoKey)
{
    std::size_t l4Offset = 0;

    Bytes tcp = ipv4Packet(IPPROTO_TCP);
    appendTcpHeader(tcp, 12345, 80);
    tcp.pop_back();
    EXPECT_FALSE(net::FlowKey::parse(tcp, l4Offset).has_value());

    Bytes udp = ipv6Packet(IPPROTO_UDP);
    appendUdpHeader(udp, 12345, 443);
    udp.pop_back();
    EXPECT_FALSE(net::FlowKey::parse(udp, l4Offset).has_value());
}
