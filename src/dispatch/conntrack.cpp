#include "conntrack.h"
#include "io/injection_io.h"
#include "net/flow_key.h"
#include "net/sys.h"
#include "track/parser.h"
#include "track/tcp_tracker.h"
#include "tunnel_io.h"
#include "util/clock.h"
#include "util/scheduler.h"
#include <chrono>
#include <cstddef>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <tuple>
#include <unordered_map>
#include <utility>
#include <vector>

namespace libxtun::dispatch
{
    namespace
    {
        constexpr std::chrono::seconds IDLE_TIMEOUT { 90 };
        constexpr int NO_JITTER = 0;
    }

    ConntrackIo::ConntrackIo(TunnelIo &tun, Conntrack &conntrack) : InjectionIo(tun), m_conntrack(conntrack)
    {
    }

    int ConntrackIo::write(std::span<const std::byte> packet)
    {
        return m_conntrack.fromProxy(packet);
    }

    Conntrack::Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc)
        : Conntrack(tun, std::move(classifyFunc), std::make_unique<util::ThreadedScheduler>(NO_JITTER),
                    std::make_unique<util::ThreadedScheduler>(NO_JITTER), RealClock::instance())
    {
    }

    Conntrack::Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc, std::unique_ptr<util::Scheduler> scheduler,
                         std::unique_ptr<util::Scheduler> tcpScheduler, const Clock &clock)
        : m_tun(tun),
          m_classifyFunc(std::move(classifyFunc)),
          m_scheduler(std::move(scheduler)),
          m_clock(clock),
          m_flowTable(m_tcpTracker),
          m_tcpTracker(std::move(tcpScheduler), [this] { return expireSessions(); })
    {
        m_scheduler->start([this] { return expireFlows(); }, IDLE_TIMEOUT);
    }

    Conntrack::~Conntrack()
    {
        m_scheduler->stop();
    }

    void Conntrack::applyTrackResult(std::list<Flow>::iterator flow, track::TrackResult &result)
    {
        if (result.domain) {
            flow->io = m_classifyFunc(result.toUpstream.front(), *result.domain);
            if (!flow->io) {
                if (!flow->session) {
                    m_flowTable.erase(flow);
                    return;
                }
                result = m_tcpTracker.abort(*flow->session);
            }
        }
        for (auto &packet : result.toUpstream) {
            flow->io->inject(packet, packet.size());
        }
        if (result.connectionClosed) {
            m_flowTable.erase(flow);
        }
    }

    std::optional<std::chrono::milliseconds> Conntrack::expireFlows() noexcept
    {
        std::lock_guard lock(m_mutex);
        const auto now = m_clock.steadyNow();
        m_flowTable.expire(now);
        const auto deadline = m_flowTable.earliest();
        if (!deadline) {
            return IDLE_TIMEOUT;
        }
        return std::chrono::ceil<std::chrono::milliseconds>(*deadline - now);
    }

    std::optional<std::chrono::milliseconds> Conntrack::expireSessions()
    {
        std::vector<std::pair<track::TcpTracker::Session, track::TrackResult>> due;
        std::chrono::milliseconds delay = track::TcpTracker::CONNECT_TIMEOUT;
        {
            std::lock_guard lock(m_mutex);
            const auto now = m_clock.steadyNow();
            due = m_tcpTracker.expire(now);
            for (auto &[session, result] : due) {
                if (const auto flow = m_flowTable.find(session->key)) {
                    applyTrackResult(*flow, result);
                }
            }
            if (const auto deadline = m_tcpTracker.earliest()) {
                delay = std::chrono::ceil<std::chrono::milliseconds>(*deadline - now);
            }
        }
        for (const auto &[session, result] : due) {
            if (!result.toDownstream.empty()) {
                m_tun.write(result.toDownstream);
            }
        }
        return delay;
    }

    int Conntrack::fromProxy(std::span<const std::byte> pkt)
    {
        if (m_tcpTracker.empty()) {
            return m_tun.write(pkt);
        }
        std::size_t l4Offset = 0;
        const auto key = net::FlowKey::parse(pkt, l4Offset);

        std::unique_lock lock(m_mutex);
        const auto flow = key ? m_flowTable.find(key->reversed()) : std::nullopt;
        if (!flow || !(*flow)->session) {
            lock.unlock();
            return m_tun.write(pkt);
        }
        m_flowTable.move(*flow, m_clock.steadyNow());
        const std::span<std::byte> packet(const_cast<std::byte *>(pkt.data()), pkt.size());
        auto result = m_tcpTracker.fromUpstream(*(*flow)->session, packet, l4Offset);
        applyTrackResult(*flow, result);
        lock.unlock();

        if (!result.toDownstream.empty()) {
            m_tun.write(result.toDownstream);
        }
        return result.forward ? m_tun.write(pkt) : static_cast<int>(pkt.size());
    }

    void Conntrack::fromTun(std::vector<std::byte> &buf, std::size_t size)
    {
        const auto pkt = std::span<std::byte>(buf).first(size);
        std::size_t l4Offset = 0;
        const auto key = net::FlowKey::parse(pkt, l4Offset);

        track::TrackResult result;
        {
            std::lock_guard lock(m_mutex);
            const auto now = m_clock.steadyNow();
            const auto flow = key ? m_flowTable.find(*key) : std::nullopt;
            if (flow && ((*flow)->io || (*flow)->session)) {
                m_flowTable.move(*flow, now);
                if ((*flow)->session) {
                    result = m_tcpTracker.fromDownstream(*(*flow)->session, pkt, l4Offset, now);
                    if (result.forward) {
                        (*flow)->io->inject(buf, size);
                    }
                    applyTrackResult(*flow, result);
                } else {
                    (*flow)->io->inject(buf, size);
                }
            } else if (flow && !track::TcpTracker::isConnectionRequest(pkt, l4Offset)) {
                m_flowTable.erase(*flow);
                result = track::TcpTracker::rejectConnection(*key, pkt, l4Offset);
            } else {
                if (flow) {
                    m_flowTable.erase(*flow);
                }
                if (key && m_tracking && key->proto == IPPROTO_TCP && track::parserFor(*key)
                    && track::TcpTracker::isConnectionRequest(pkt, l4Offset)) {
                    std::optional<track::TcpTracker::Session> session;
                    std::tie(session, result) = m_tcpTracker.acceptConnection(*key, pkt, l4Offset, m_tun.mtu(), now);
                    applyTrackResult(m_flowTable.insert(Flow { .key = *key, .session = session }, now), result);
                } else if (auto *const io = m_classifyFunc(pkt, {})) {
                    if (key) {
                        m_flowTable.insert(Flow { .key = *key, .io = io }, now);
                    }
                    io->inject(buf, size);
                }
            }
        }
        if (!result.toDownstream.empty()) {
            m_tun.write(result.toDownstream);
        }
    }

    void Conntrack::purgeIo(InjectionIo *io) noexcept
    {
        std::lock_guard lock(m_mutex);
        m_flowTable.purge(io, m_clock.steadyNow());
    }

    void Conntrack::setTracking(bool on)
    {
        std::lock_guard lock(m_mutex);
        m_tracking = on;
    }

    Conntrack::FlowTable::FlowTable(track::TcpTracker &tcpTracker) : m_tcpTracker(tcpTracker)
    {
    }

    std::optional<std::chrono::steady_clock::time_point> Conntrack::FlowTable::earliest() const noexcept
    {
        if (m_list.empty()) {
            return std::nullopt;
        }
        return m_list.front().deadline;
    }

    void Conntrack::FlowTable::erase(std::list<Flow>::iterator flow) noexcept
    {
        if (flow->session) {
            m_tcpTracker.erase(*flow->session);
        }
        m_flows.erase(flow->key);
        m_list.erase(flow);
    }

    void Conntrack::FlowTable::expire(std::chrono::steady_clock::time_point now) noexcept
    {
        while (!m_list.empty() && m_list.front().deadline <= now) {
            const auto flow = m_list.begin();
            if (flow->session) {
                reset(flow, now);
            } else {
                erase(flow);
            }
        }
    }

    std::optional<std::list<Conntrack::Flow>::iterator> Conntrack::FlowTable::find(const net::FlowKey &key)
    {
        const auto entry = m_flows.find(key);
        if (entry == m_flows.end()) {
            return std::nullopt;
        }
        return entry->second;
    }

    std::list<Conntrack::Flow>::iterator Conntrack::FlowTable::insert(Flow flow, std::chrono::steady_clock::time_point now)
    {
        flow.deadline = now + IDLE_TIMEOUT;
        const auto node = m_list.insert(m_list.end(), std::move(flow));
        m_flows.emplace(node->key, node);
        return node;
    }

    void Conntrack::FlowTable::move(std::list<Flow>::iterator flow, std::chrono::steady_clock::time_point now) noexcept
    {
        flow->deadline = now + IDLE_TIMEOUT;
        m_list.splice(m_list.end(), m_list, flow);
    }

    void Conntrack::FlowTable::purge(InjectionIo *io, std::chrono::steady_clock::time_point now) noexcept
    {
        for (auto flow = m_list.begin(); flow != m_list.end();) {
            const auto current = flow++;
            if (current->io != io) {
                continue;
            }
            if (current->key.proto == IPPROTO_TCP) {
                reset(current, now);
            } else {
                erase(current);
            }
        }
    }

    void Conntrack::FlowTable::reset(std::list<Flow>::iterator flow, std::chrono::steady_clock::time_point now) noexcept
    {
        if (flow->session) {
            m_tcpTracker.erase(*flow->session);
            flow->session.reset();
        }
        flow->io = nullptr;
        move(flow, now);
    }
}
