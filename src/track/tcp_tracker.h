#ifndef TRACK_TCP_TRACKER_H
#define TRACK_TCP_TRACKER_H

#include "net/flow_key.h"
#include "util/noncopyable.h"
#include "util/scheduler.h"
#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace libxtun::track
{
    using Packets = std::vector<std::vector<std::byte>>;

    struct TrackResult
    {
        std::optional<std::string> domain;
        Packets toUpstream;
        std::vector<std::byte> toDownstream;
        bool forward = false;
        bool connectionClosed = false;
    };

    struct TcpSession
    {
        enum class State
        {
            Parse,
            Connect,
            Translate,
            StateSize
        };

        net::FlowKey key;
        State state = State::Parse;
        std::chrono::steady_clock::time_point deadline;
        std::vector<std::byte> syn;
        std::vector<std::byte> synAck;
        Packets pendingUpstream;
        uint32_t appIsn = 0;
        uint32_t fakeIsn = 0;
        uint32_t delta = 0;
        int8_t appScale = -1;
        int8_t serverScale = -1;
    };

    class TcpTracker : private NonCopyable
    {
    public:
        using Session = std::list<TcpSession>::iterator;

        static constexpr std::chrono::milliseconds CONNECT_TIMEOUT = std::chrono::seconds { 30 };

        TcpTracker(std::unique_ptr<util::Scheduler> scheduler, util::Scheduler::Tick tick);

        static bool isConnectionRequest(std::span<const std::byte> pkt, std::size_t l4Offset);
        static TrackResult rejectConnection(const net::FlowKey &key, std::span<const std::byte> pkt, std::size_t l4Offset);

        std::pair<std::optional<Session>, TrackResult> acceptConnection(const net::FlowKey &key, std::span<const std::byte> pkt, std::size_t l4Offset,
                                                                        int mtu, std::chrono::steady_clock::time_point now);
        TrackResult fromDownstream(Session session, std::span<std::byte> pkt, std::size_t l4Offset, std::chrono::steady_clock::time_point now);
        TrackResult fromUpstream(Session session, std::span<std::byte> pkt, std::size_t l4Offset);
        TrackResult abort(Session session);
        std::vector<std::pair<Session, TrackResult>> expire(std::chrono::steady_clock::time_point now);
        void erase(Session session) noexcept;
        std::optional<std::chrono::steady_clock::time_point> earliest() const;
        bool empty() const noexcept;

    private:
        using State = TcpSession::State;

        static constexpr std::chrono::milliseconds PARSE_TIMEOUT { 300 };

        void moveTo(Session session, State state) noexcept;
        TrackResult moveToConnect(Session session, std::string domain, std::chrono::steady_clock::time_point now);
        std::list<TcpSession> &sessionsByState(State state) noexcept;

        std::array<std::list<TcpSession>, static_cast<std::size_t>(State::StateSize)> m_lists;
        std::atomic<std::size_t> m_sessionCount = 0;
        std::unique_ptr<util::Scheduler> m_scheduler;
    };
}

#endif // TRACK_TCP_TRACKER_H
