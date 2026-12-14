#include "conntrack.h"
#include "io/injection_io.h"
#include "net/flow_key.h"
#include "net/packet_builder.h"
#include "net/sys.h"
#include "net/tcp.h"
#include "tunnel_io.h"
#include "util/clock.h"
#include "util/scheduler.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <unordered_map>
#include <utility>
#include <vector>

namespace libxtun::dispatch
{
    namespace
    {
        constexpr std::chrono::seconds IDLE_TIMEOUT { 90 };
        constexpr int NO_JITTER = 0;

        std::optional<std::span<std::byte>> buildRst(std::span<std::byte> buf, const net::FlowKey &key, uint32_t seq)
        {
            return net::PacketBuilder(buf).ipAuto(key.src, key.dst, [&](auto &&ip) {
                return ip.tcp(key.sport, key.dport)
                        .withHeader([&](net::TcpRef &tcp) { tcp.setSeqNumber(seq).setFlags(net::TcpFlag::RST); })
                        .finish();
            });
        }
    }

    Conntrack::Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc)
        : Conntrack(tun, std::move(classifyFunc), std::make_unique<util::ThreadedScheduler>(NO_JITTER), RealClock::instance())
    {
    }

    Conntrack::Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc, std::unique_ptr<util::Scheduler> scheduler, const Clock &clock)
        : m_tun(tun), m_classifyFunc(std::move(classifyFunc)), m_scheduler(std::move(scheduler)), m_clock(clock)
    {
        m_scheduler->start([this] { return expire(); }, IDLE_TIMEOUT);
    }

    Conntrack::~Conntrack()
    {
        m_scheduler->stop();
    }

    void Conntrack::classifyAndInject(const std::optional<net::FlowKey> &key, std::vector<std::byte> &buf, std::size_t size,
                                      std::chrono::steady_clock::time_point now)
    {
        auto *const io = m_classifyFunc(std::span<const std::byte>(buf).first(size));
        if (!io) {
            return;
        }
        if (key) {
            m_flows.emplace(*key, m_lru.insert(m_lru.end(), Flow { .key = *key, .io = io, .state = State::Pinned, .lastSeen = now }));
        }
        io->inject(buf, size);
    }

    void Conntrack::detachIo(InjectionIo *io) noexcept
    {
        std::lock_guard lock(m_mutex);
        for (auto flow = m_lru.begin(); flow != m_lru.end();) {
            if (flow->io != io) {
                ++flow;
            } else if (flow->key.proto != IPPROTO_TCP) {
                m_flows.erase(flow->key);
                flow = m_lru.erase(flow);
            } else {
                flow->io = nullptr;
                flow->state = State::Reset;
                ++flow;
            }
        }
    }

    std::optional<std::chrono::milliseconds> Conntrack::expire() noexcept
    {
        std::lock_guard lock(m_mutex);
        const auto now = m_clock.steadyNow();
        while (!m_lru.empty() && now - m_lru.front().lastSeen >= IDLE_TIMEOUT) {
            m_flows.erase(m_lru.front().key);
            m_lru.pop_front();
        }
        if (m_lru.empty()) {
            return IDLE_TIMEOUT;
        }
        return std::chrono::ceil<std::chrono::milliseconds>(m_lru.front().lastSeen + IDLE_TIMEOUT - now);
    }

    void Conntrack::fromTun(std::vector<std::byte> &buf, std::size_t size)
    {
        const auto pkt = std::span<const std::byte>(buf).first(size);
        std::size_t l4Offset = 0;
        const auto key = net::FlowKey::parse(pkt, l4Offset);

        std::unique_lock lock(m_mutex);
        const auto now = m_clock.steadyNow();
        const auto entry = key ? m_flows.find(*key) : m_flows.end();
        if (entry == m_flows.end()) {
            classifyAndInject(key, buf, size, now);
            return;
        }

        const auto flow = entry->second;
        switch (flow->state) {
        case State::Pinned:
            flow->lastSeen = now;
            m_lru.splice(m_lru.end(), m_lru, flow);
            flow->io->inject(buf, size);
            break;
        case State::Reset: {
            m_lru.erase(flow);
            m_flows.erase(entry);
            const net::TcpView tcp(pkt.subspan(l4Offset).first<net::TcpView::HEADER_LEN>());
            if ((tcp.flags() & (net::TcpFlag::SYN | net::TcpFlag::ACK)) == net::TcpFlag::SYN) {
                classifyAndInject(key, buf, size, now);
            } else if ((tcp.flags() & (net::TcpFlag::ACK | net::TcpFlag::RST)) == net::TcpFlag::ACK) {
                std::array<std::byte, std::max(net::IpView::HEADER_LEN, net::Ip6View::HEADER_LEN) + net::TcpView::HEADER_LEN> out {};
                const auto rst = buildRst(out, key->reversed(), tcp.ackNumber());
                lock.unlock();
                m_tun.write(*rst);
            }
            break;
        }
        }
    }
}
