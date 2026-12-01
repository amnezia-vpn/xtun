#include "mock/memtun.h"
#include "net/ip.h"
#include "net/packet_builder.h"
#include "net/socket.h"
#include "net/udp.h"
#include "proxy.h"
#include "util/log.h"
#include "util/os.h"
#include "xtun.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <gtest/gtest.h>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace std::chrono;
using namespace libxtun;

namespace
{
    constexpr auto WAIT = seconds(5);
    constexpr uint16_t APP_PORT = 40000;
    const net::IpAddress APP_ADDR = *net::IpAddress::parse("10.9.9.1");

    struct UdpServer
    {
        test::ScopedFd fd;
        uint16_t port = 0;
    };

    struct Request
    {
        std::string payload;
        ::sockaddr_in from {};
    };

    struct Datagram
    {
        net::IpAddress src;
        net::IpAddress dst;
        uint16_t sport = 0;
        uint16_t dport = 0;
        std::string payload;
    };

    std::optional<net::IpAddress> localIpv4()
    {
        auto probe = net::Socket::udp(AF_INET);
        if (!probe || !probe->connect(net::SockAddr(*net::IpAddress::parse("8.8.8.8"), 53))) {
            return std::nullopt;
        }
        ::sockaddr_in local {};
        ::socklen_t size = sizeof(local);
        if (::getsockname(net::fromAbiDescriptor(probe->native()), reinterpret_cast<::sockaddr *>(&local), &size) != 0
            || local.sin_addr.s_addr == htonl(INADDR_ANY) || (ntohl(local.sin_addr.s_addr) >> 24) == 127) {
            return std::nullopt;
        }
        return net::IpAddress::fromV4(local.sin_addr);
    }

    UdpServer bindUdp(const net::IpAddress &address)
    {
        test::ScopedFd sock(static_cast<int>(::socket(AF_INET, SOCK_DGRAM, 0)));
        const net::SockAddr local(address, 0);
        ::sockaddr_in bound {};
        ::socklen_t size = sizeof(bound);
        if (!sock || ::bind(sock.get(), local.data(), local.size()) != 0
            || ::getsockname(sock.get(), reinterpret_cast<::sockaddr *>(&bound), &size) != 0) {
            return {};
        }
        return { std::move(sock), ntohs(bound.sin_port) };
    }

    std::optional<Request> receiveFrom(int fd, milliseconds timeout)
    {
        ::pollfd pfd {};
        pfd.fd = fd;
        pfd.events = POLLIN;
        if (::poll(&pfd, 1, static_cast<int>(timeout.count())) <= 0) {
            return std::nullopt;
        }
        char buf[2048];
        Request request;
        ::socklen_t size = sizeof(request.from);
        const int n = static_cast<int>(::recvfrom(fd, buf, static_cast<int>(sizeof(buf)), 0,
                                                  reinterpret_cast<::sockaddr *>(&request.from), &size));
        if (n < 0) {
            return std::nullopt;
        }
        request.payload.assign(buf, n);
        return request;
    }

    bool sendTo(int fd, std::string_view data, const ::sockaddr_in &to)
    {
        return ::sendto(fd, data.data(), static_cast<int>(data.size()), 0, reinterpret_cast<const ::sockaddr *>(&to),
                        static_cast<::socklen_t>(sizeof(to)))
                == static_cast<int>(data.size());
    }

    std::vector<std::byte> udpPacket(const net::IpAddress &src, uint16_t sport, const net::IpAddress &dst,
                                     uint16_t dport, std::string_view payload)
    {
        std::vector<std::byte> buf(net::IpView::HEADER_LEN + net::UdpView::HEADER_LEN + payload.size());
        auto packet = net::PacketBuilder(buf)
                              .ip(src, dst)
                              .udp(sport, dport)
                              .withPayload([&](std::span<std::byte> out) -> std::size_t {
                                  std::memcpy(out.data(), payload.data(), payload.size());
                                  return payload.size();
                              })
                              .finish();
        buf.resize(packet ? packet->size() : 0);
        return buf;
    }

    std::optional<Datagram> awaitUdp(test::MemTun &tun, milliseconds timeout)
    {
        const auto deadline = steady_clock::now() + timeout;
        std::vector<std::byte> buf(65536);
        while (steady_clock::now() < deadline) {
            const int n = tun.waitForArrival(buf, duration_cast<milliseconds>(deadline - steady_clock::now()));
            const auto packet = std::span<const std::byte>(buf).first(static_cast<std::size_t>(n));
            if (packet.size() < net::IpView::HEADER_LEN + net::UdpView::HEADER_LEN) {
                continue;
            }
            const net::IpView ip(packet.first<net::IpView::HEADER_LEN>());
            if (ip.version() != 4 || ip.protocol() != IPPROTO_UDP || ip.totalLen() > packet.size()
                || ip.ihlBytes() + net::UdpView::HEADER_LEN > ip.totalLen()) {
                continue;
            }
            const auto udpBytes = packet.subspan(ip.ihlBytes(), ip.totalLen() - ip.ihlBytes());
            const net::UdpView udp(udpBytes.first<net::UdpView::HEADER_LEN>());
            const auto data = udpBytes.subspan(net::UdpView::HEADER_LEN);
            return Datagram { ip.srcAddress(), ip.dstAddress(), udp.sport(), udp.dport(),
                              std::string(reinterpret_cast<const char *>(data.data()), data.size()) };
        }
        return std::nullopt;
    }
}

TEST(DirectTraffic, UdpRoundtrip)
{
    const auto local = localIpv4();
    if (!local) {
        GTEST_SKIP() << "skipped: the test server needs a non-loopback IPv4 address with a default route";
    }
    auto server = bindUdp(*local);
    ASSERT_TRUE(server.fd);

    std::atomic<int> sockets = 0;
    test::Logger log("direct");
    test::MemTun tun;

    ClientCallbacks callbacks {};
    log.wrapCallbacks(callbacks);
    callbacks.onSocket = [](int, void *priv) { (*static_cast<std::atomic<int> *>(priv))++; };
    callbacks.onSocketPriv = &sockets;

    auto res = Proxy::create(LIBXTUN_PROXY_PROTO_DIRECT, "", callbacks);
    ASSERT_TRUE(res) << "Proxy::create failed with " << res.error() << " error code";
    auto &proxy = res.value();
    proxy->attachIo(&tun);
    proxy->event(ProxyEvent::Up);

    tun.injectPacket(udpPacket(APP_ADDR, APP_PORT, *local, server.port, "ping"));

    auto request = receiveFrom(server.fd.get(), WAIT);
    ASSERT_TRUE(request) << "the datagram did not reach the server";
    EXPECT_EQ(request->payload, "ping");
    EXPECT_GT(sockets.load(), 0) << "onsockspawn was not called for the direct socket";

    ASSERT_TRUE(sendTo(server.fd.get(), "pong", request->from));

    auto reply = awaitUdp(tun, WAIT);
    ASSERT_TRUE(reply) << "the reply did not reach the tun";
    EXPECT_EQ(reply->src.toString(), local->toString());
    EXPECT_EQ(reply->sport, server.port);
    EXPECT_EQ(reply->dst.toString(), APP_ADDR.toString());
    EXPECT_EQ(reply->dport, APP_PORT);
    EXPECT_EQ(reply->payload, "pong");
}

TEST(DirectStatus, FollowsTunnelEvents)
{
    std::vector<int> statuses;
    test::Logger log;
    test::MemTun tun;

    ClientCallbacks callbacks {};
    log.wrapCallbacks(callbacks);
    callbacks.onStatus = [](int status, void *priv) { static_cast<std::vector<int> *>(priv)->push_back(status); };
    callbacks.onStatusPriv = &statuses;

    auto res = Proxy::create(LIBXTUN_PROXY_PROTO_DIRECT, "", callbacks);
    ASSERT_TRUE(res) << "Proxy::create failed with " << res.error() << " error code";
    auto &proxy = res.value();

    proxy->attachIo(&tun);
    EXPECT_TRUE(statuses.empty());

    proxy->event(ProxyEvent::Up);
    proxy->event(ProxyEvent::Up);
    EXPECT_EQ(statuses, std::vector<int>({ LIBXTUN_STATUS_CONNECTED }));

    proxy->event(ProxyEvent::Down);
    proxy->event(ProxyEvent::Up);
    proxy->attachIo(nullptr);
    EXPECT_EQ(statuses,
              std::vector<int>({ LIBXTUN_STATUS_CONNECTED, LIBXTUN_STATUS_DISCONNECTED, LIBXTUN_STATUS_CONNECTED,
                                 LIBXTUN_STATUS_DISCONNECTED }));
}
