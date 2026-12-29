#include "dispatch/conntrack.h"
#include "io/injection_io.h"
#include "mock/memproxy.h"
#include "mock/memtun.h"
#include "net/flow_key.h"
#include "net/ip.h"
#include "net/packet_builder.h"
#include "net/tcp.h"
#include "proxy.h"
#include "util/fake_time.h"
#include "util/guaranteed.h"
#include "util/scheduler.h"
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <gtest/gtest.h>
#include <memory>
#include <span>
#include <string_view>
#include <vector>

using namespace libxtun;

namespace
{
    constexpr std::chrono::milliseconds ARRIVAL { 100 };
    constexpr std::chrono::milliseconds SILENCE { 10 };
    constexpr uint32_t ACK_NUMBER = 1000;
    constexpr const char *APP = "10.9.9.1";
    constexpr const char *SERVER = "93.184.216.34";

    net::IpAddress addr(const char *text)
    {
        return test::guaranteed(net::IpAddress::parse(text));
    }

    std::vector<std::byte> udpPacket(uint16_t sport)
    {
        std::array<std::byte, 64> buf {};
        const auto packet = test::guaranteed(net::PacketBuilder(buf).ip(addr(APP), addr(SERVER)).udp(sport, 53).finish());
        return { packet.begin(), packet.end() };
    }

    std::vector<std::byte> tcpPacket(uint8_t flags)
    {
        std::array<std::byte, 64> buf {};
        const auto packet = test::guaranteed(net::PacketBuilder(buf)
                                                     .ip(addr(APP), addr(SERVER))
                                                     .tcp(12345, 80)
                                                     .withHeader([flags](net::TcpRef &h) { h.setFlags(flags).setAckNumber(ACK_NUMBER); })
                                                     .finish());
        return { packet.begin(), packet.end() };
    }

    bool isRst(std::span<const std::byte> packet)
    {
        std::size_t l4Offset = 0;
        return net::FlowKey::parse(packet, l4Offset).has_value()
                && (net::TcpView(packet.subspan(l4Offset).first<net::TcpView::HEADER_LEN>()).flags() & net::TcpFlag::RST);
    }
}

class Conntrack : public testing::Test
{
protected:
    void SetUp() override
    {
        m_a.attachIo(&m_ioA);
        m_b.attachIo(&m_ioB);
        m_a.event(ProxyEvent::Up);
        m_b.event(ProxyEvent::Up);
    }

    void send(std::vector<std::byte> packet)
    {
        m_conntrack.fromTun(packet, packet.size());
    }

    template<typename T> static std::vector<std::byte> received(T &endpoint, std::chrono::milliseconds timeout)
    {
        std::array<std::byte, 1500> buf {};
        const int n = endpoint.waitForArrival(buf, timeout);
        return { buf.begin(), buf.begin() + n };
    }

    test::MemTun m_tun;
    test::FakeClock m_clock;
    util::Scheduler::Tick m_expireFlows;
    util::Scheduler::Tick m_expireSessions;
    InjectionIo *m_classified = &m_ioA;
    dispatch::Conntrack m_conntrack { m_tun, [this](std::span<const std::byte>, std::string_view) { return m_classified; },
                                      std::make_unique<test::FakeScheduler>(m_expireFlows),
                                      std::make_unique<test::FakeScheduler>(m_expireSessions), m_clock };
    dispatch::ConntrackIo m_ioA { m_tun, m_conntrack };
    dispatch::ConntrackIo m_ioB { m_tun, m_conntrack };
    test::MemProxy m_a { ClientCallbacks {} };
    test::MemProxy m_b { ClientCallbacks {} };
};

TEST_F(Conntrack, IdleFlowExpires)
{
    const auto packet = udpPacket(12345);
    send(packet);
    EXPECT_EQ(received(m_a, ARRIVAL), packet) << "the first packet did not reach A";
    m_classified = &m_ioB;

    m_clock.advance(std::chrono::seconds { 89 });
    m_expireFlows();
    send(packet);
    EXPECT_EQ(received(m_a, ARRIVAL), packet) << "the connection expired before 90 s";

    m_clock.advance(std::chrono::seconds { 2 });
    m_expireFlows();
    send(packet);
    EXPECT_EQ(received(m_a, ARRIVAL), packet) << "the idle time was counted from the first packet, not the last";

    m_clock.advance(std::chrono::seconds { 91 });
    m_expireFlows();
    send(packet);
    EXPECT_EQ(received(m_b, ARRIVAL), packet) << "the connection did not expire 90 s after its last packet";
}

TEST_F(Conntrack, NextExpiryIsAtEarliestDeadline)
{
    EXPECT_EQ(m_expireFlows(), std::chrono::seconds { 90 }) << "an empty table must keep the scheduler running";

    const auto x = udpPacket(12345);
    send(x);
    EXPECT_EQ(received(m_a, ARRIVAL), x) << "X did not reach A";
    m_clock.advance(std::chrono::seconds { 10 });
    const auto y = udpPacket(12346);
    send(y);
    EXPECT_EQ(received(m_a, ARRIVAL), y) << "Y did not reach A";
    m_classified = &m_ioB;

    m_clock.advance(std::chrono::seconds { 81 });
    EXPECT_EQ(m_expireFlows(), std::chrono::seconds { 9 }) << "the next run is not at Y's deadline";
    send(x);
    EXPECT_EQ(received(m_b, ARRIVAL), x) << "X did not expire 90 s after its last packet";
    send(y);
    EXPECT_EQ(received(m_a, ARRIVAL), y) << "Y expired before its deadline";
}

TEST_F(Conntrack, ResetMarkerCountsFromDetach)
{
    const auto packet = tcpPacket(net::TcpFlag::ACK);
    send(packet);
    EXPECT_EQ(received(m_a, ARRIVAL), packet) << "the connection did not reach A";

    m_clock.advance(std::chrono::seconds { 85 });
    m_conntrack.purgeIo(&m_ioA);
    m_classified = &m_ioB;
    m_clock.advance(std::chrono::seconds { 10 });
    m_expireFlows();

    send(packet);
    EXPECT_TRUE(isRst(received(m_tun, ARRIVAL))) << "the marker expired with the connection's old deadline";
    EXPECT_TRUE(received(m_b, SILENCE).empty()) << "the reset connection reached B";
}

TEST_F(Conntrack, SynAfterDetachOpensNewConnection)
{
    send(tcpPacket(net::TcpFlag::ACK));
    EXPECT_FALSE(received(m_a, ARRIVAL).empty()) << "the connection did not reach A";
    m_conntrack.purgeIo(&m_ioA);
    m_classified = &m_ioB;

    const auto syn = tcpPacket(net::TcpFlag::SYN);
    send(syn);
    EXPECT_EQ(received(m_b, ARRIVAL), syn) << "a new connection with the same 5-tuple did not reach B";
    EXPECT_TRUE(received(m_tun, SILENCE).empty()) << "the marker answered a new connection with a reset";
}
