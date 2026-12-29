#include "tcp_tracker.h"
#include "net/checksum.h"
#include "net/flow_key.h"
#include "net/ip.h"
#include "net/network_order.h"
#include "net/packet_builder.h"
#include "net/sys.h"
#include "net/tcp.h"
#include "track/parser.h"
#include "util/random.h"
#include "util/scheduler.h"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <initializer_list>
#include <list>
#include <memory>
#include <optional>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace libxtun::track
{
    namespace
    {
        constexpr uint16_t FAKE_WINDOW = 16384;
        constexpr uint8_t FAKE_WINDOW_SCALE = 7;
        constexpr uint8_t MAX_WINDOW_SCALE = 14;
        constexpr uint32_t MAX_WINDOW = 0xFFFF;
        constexpr std::size_t MAX_TCP_OPTIONS_LEN = 40;
        constexpr std::size_t MAX_HEADERS_LEN =
                std::max(net::IpView::HEADER_LEN, net::Ip6View::HEADER_LEN) + net::TcpView::HEADER_LEN + MAX_TCP_OPTIONS_LEN;

        std::vector<std::byte> buildSegment(const net::FlowKey &key, uint32_t seq, uint32_t ack, uint8_t flags, uint16_t window,
                                            std::span<const std::byte> options = {})
        {
            std::vector<std::byte> packet(MAX_HEADERS_LEN);
            const auto built = net::PacketBuilder(packet).ipAuto(key.src, key.dst, [&](auto &&ip) {
                return ip.tcp(key.sport, key.dport)
                        .withHeader([&](net::TcpRef &tcp) { tcp.setSeqNumber(seq).setAckNumber(ack).setFlags(flags).setWindow(window); })
                        .withOptions(options)
                        .finish();
            });
            packet.resize(built->size());
            return packet;
        }

        template<typename T> net::TcpSegmentT<T> segmentOf(std::span<T> pkt) noexcept
        {
            std::size_t l4Offset = 0;
            (void)net::FlowKey::parse(pkt, l4Offset);
            return net::TcpSegmentT<T>(pkt.subspan(l4Offset));
        }

        int8_t windowScaleOf(net::TcpSegmentRef segment) noexcept
        {
            const auto option = segment.option(net::TcpOption::WINDOW_SCALE);
            if (option.size() != 3) {
                return -1;
            }
            return static_cast<int8_t>(std::min(std::to_integer<uint8_t>(option[2]), MAX_WINDOW_SCALE));
        }

        template<typename F> void updateHeader(net::TcpSegmentRef segment, F &&edit)
        {
            std::array<std::byte, net::TcpRef::HEADER_LEN> oldHeader {};
            std::ranges::copy(segment.header().bytes(), oldHeader.begin());
            std::array<std::byte, MAX_TCP_OPTIONS_LEN> oldOptions {};
            std::ranges::copy(segment.options(), oldOptions.begin());
            edit(segment);
            const auto delta = net::checksumDelta(oldHeader.data(), segment.header().bytes().data(), static_cast<int>(oldHeader.size()))
                    + net::checksumDelta(oldOptions.data(), segment.options().data(), static_cast<int>(segment.options().size()));
            segment.header().setChecksum(net::checksumIncrement(segment.header().checksum(), delta));
        }

        void translateToUpstream(net::TcpSegmentRef segment, const TcpSession &session)
        {
            updateHeader(segment, [&](net::TcpSegmentRef edited) {
                auto header = edited.header();
                header.setAckNumber(header.ackNumber() - session.delta);
                const auto sack = edited.option(net::TcpOption::SACK);
                for (std::size_t offset = 2; offset + sizeof(uint32_t) <= sack.size(); offset += sizeof(uint32_t)) {
                    net::writeBigEndian32(sack, offset, net::readBigEndian32(sack, offset) - session.delta);
                }
                if (session.appScale > 0 && session.serverScale < 0) {
                    header.setWindow(static_cast<uint16_t>(std::min(uint32_t { header.window() } << session.appScale, MAX_WINDOW)));
                }
            });
        }

        template<typename T> uint32_t seqLengthOf(net::TcpSegmentT<T> segment) noexcept
        {
            return static_cast<uint32_t>(segment.payload().size()) + ((segment.header().flags() & net::TcpFlag::FIN) ? 1U : 0U);
        }

        bool addToPendingUpstream(TcpSession &session, std::span<const std::byte> pkt, std::size_t l4Offset)
        {
            const net::TcpSegmentView segment(pkt.subspan(l4Offset));
            const auto seqBase = session.appIsn + 1;
            const auto seqOffsetOf = [&](std::span<const std::byte> pending) { return segmentOf(pending).header().seqNumber() - seqBase; };
            const auto seqOffset = segment.header().seqNumber() - seqBase;
            if (seqOffset >= FAKE_WINDOW) {
                return false;
            }
            const auto position = std::ranges::find_if(session.pendingUpstream, [&](const auto &pending) { return seqOffsetOf(pending) >= seqOffset; });
            if (position == session.pendingUpstream.end() || seqOffsetOf(*position) != seqOffset) {
                session.pendingUpstream.emplace(position, pkt.begin(), pkt.end());
                return true;
            }
            if (seqLengthOf(segment) <= seqLengthOf(segmentOf(std::span<const std::byte>(*position)))) {
                return false;
            }
            position->assign(pkt.begin(), pkt.end());
            return true;
        }
    }

    TcpTracker::TcpTracker(std::unique_ptr<util::Scheduler> scheduler, util::Scheduler::Tick tick) : m_scheduler(std::move(scheduler))
    {
        m_scheduler->start(std::move(tick), CONNECT_TIMEOUT);
    }

    bool TcpTracker::isConnectionRequest(std::span<const std::byte> pkt, std::size_t l4Offset)
    {
        const net::TcpView tcpView(pkt.subspan(l4Offset).first<net::TcpView::HEADER_LEN>());
        return (tcpView.flags() & (net::TcpFlag::SYN | net::TcpFlag::ACK)) == net::TcpFlag::SYN;
    }

    TrackResult TcpTracker::rejectConnection(const net::FlowKey &key, std::span<const std::byte> pkt, std::size_t l4Offset)
    {
        const net::TcpView tcpView(pkt.subspan(l4Offset).first<net::TcpView::HEADER_LEN>());
        if ((tcpView.flags() & (net::TcpFlag::ACK | net::TcpFlag::RST)) == net::TcpFlag::ACK) {
            return { .toDownstream = buildSegment(key.reversed(), tcpView.ackNumber(), 0, net::TcpFlag::RST, 0) };
        }
        return {};
    }

    std::pair<std::optional<TcpTracker::Session>, TrackResult> TcpTracker::acceptConnection(const net::FlowKey &key, std::span<const std::byte> pkt,
                                                                                            std::size_t l4Offset, int mtu,
                                                                                            std::chrono::steady_clock::time_point now)
    {
        const net::TcpSegmentView request(pkt.subspan(l4Offset));
        if (!request.payload().empty()) {
            const std::array payloads { request.payload() };
            TrackResult result { .domain = parserFor(key)->parse(payloads).value_or("") };
            result.toUpstream.emplace_back(pkt.begin(), pkt.end());
            return { std::nullopt, std::move(result) };
        }

        auto &parseSessions = sessionsByState(State::Parse);
        const auto session = parseSessions.emplace(parseSessions.end(), TcpSession { .key = key,
                                                                                    .deadline = now + PARSE_TIMEOUT,
                                                                                    .syn = std::vector<std::byte>(pkt.begin(), pkt.end()),
                                                                                    .appIsn = request.header().seqNumber(),
                                                                                    .fakeIsn = rand::next32() });
        ++m_sessionCount;

        const auto syn = segmentOf(std::span(session->syn));
        session->appScale = windowScaleOf(syn);
        const bool sackPermitted = !syn.option(net::TcpOption::SACK_PERMITTED).empty();
        updateHeader(syn, [](net::TcpSegmentRef edited) {
            edited.forEachOption([](uint8_t kind, std::span<std::byte> option) {
                if (kind != net::TcpOption::MSS && kind != net::TcpOption::WINDOW_SCALE && kind != net::TcpOption::SACK_PERMITTED) {
                    std::ranges::fill(option, static_cast<std::byte>(net::TcpOption::NOP));
                }
            });
            edited.header().setReserved(0);
            edited.header().setFlags(static_cast<uint8_t>(edited.header().flags() & ~(net::TcpFlag::ECE | net::TcpFlag::CWR)));
        });

        std::vector<std::byte> options;
        const auto append = [&](std::initializer_list<uint8_t> bytes) {
            for (const auto b : bytes) {
                options.push_back(static_cast<std::byte>(b));
            }
        };
        const auto ipHeaderLen = key.src.family() == AF_INET6 ? net::Ip6View::HEADER_LEN : net::IpView::HEADER_LEN;
        if (mtu > static_cast<int>(ipHeaderLen + net::TcpView::HEADER_LEN)) {
            append({ net::TcpOption::MSS, 4 });
            net::appendBigEndian16(options, static_cast<uint16_t>(mtu - ipHeaderLen - net::TcpView::HEADER_LEN));
        }
        if (session->appScale >= 0) {
            append({ net::TcpOption::NOP, net::TcpOption::WINDOW_SCALE, 3, FAKE_WINDOW_SCALE });
        }
        if (sackPermitted) {
            append({ net::TcpOption::NOP, net::TcpOption::NOP, net::TcpOption::SACK_PERMITTED, 2 });
        }

        session->synAck = buildSegment(key.reversed(), session->fakeIsn, session->appIsn + 1, net::TcpFlag::SYN | net::TcpFlag::ACK,
                                       FAKE_WINDOW, options);

        m_scheduler->wake();
        return { session, TrackResult { .toDownstream = session->synAck } };
    }

    TrackResult TcpTracker::fromDownstream(Session session, std::span<std::byte> pkt, std::size_t l4Offset,
                                           std::chrono::steady_clock::time_point now)
    {
        const net::TcpSegmentRef segment(pkt.subspan(l4Offset));
        const auto flags = segment.header().flags();
        if ((flags & net::TcpFlag::RST) && session->state != State::Translate) {
            return { .forward = session->state == State::Connect, .connectionClosed = true };
        }

        switch (session->state) {
        case State::Parse: {
            if (flags & net::TcpFlag::SYN) {
                return { .toDownstream = session->synAck };
            }
            if (seqLengthOf(segment) == 0 || !addToPendingUpstream(*session, pkt, l4Offset)) {
                return {};
            }

            const auto seqBase = session->appIsn + 1;
            std::vector<std::byte> joined;
            for (const auto &pending : session->pendingUpstream) {
                const auto pendingSegment = segmentOf(std::span(pending));
                const std::size_t pendingSeqOffset = pendingSegment.header().seqNumber() - seqBase;
                if (pendingSeqOffset > joined.size()) {
                    break;
                }
                const auto payload = pendingSegment.payload();
                if (pendingSeqOffset + payload.size() > joined.size()) {
                    joined.insert(joined.end(), payload.begin() + (joined.size() - pendingSeqOffset), payload.end());
                }
            }
            const std::array payloads { std::span<const std::byte>(joined) };
            auto domain = parserFor(session->key)->parse(payloads);
            if (!domain && joined.size() < FAKE_WINDOW) {
                return {};
            }
            return moveToConnect(session, std::move(domain).value_or(""), now);
        }
        case State::Connect:
            if (seqLengthOf(segment) == 0 || addToPendingUpstream(*session, pkt, l4Offset)) {
                return {};
            }
            return { .toUpstream = { session->syn } };
        case State::Translate:
            translateToUpstream(segment, *session);
            return { .forward = true };
        case State::StateSize:
            break;
        }
        return {};
    }

    TrackResult TcpTracker::fromUpstream(Session session, std::span<std::byte> pkt, std::size_t l4Offset)
    {
        const net::TcpSegmentRef segment(pkt.subspan(l4Offset));
        const auto header = segment.header();
        switch (session->state) {
        case State::Parse:
            return {};
        case State::Connect: {
            if (!(header.flags() & net::TcpFlag::ACK) || header.ackNumber() != session->appIsn + 1) {
                return {};
            }
            if (header.flags() & net::TcpFlag::RST) {
                return abort(session);
            }
            if (!(header.flags() & net::TcpFlag::SYN)) {
                return {};
            }
            session->delta = session->fakeIsn - header.seqNumber();
            session->serverScale = windowScaleOf(segment);

            uint16_t window = segmentOf(std::span(session->syn)).header().window();
            if (session->serverScale >= 0 && session->appScale > 0) {
                window >>= session->appScale;
            }
            TrackResult result;
            result.toUpstream.push_back(buildSegment(session->key, session->appIsn + 1, header.seqNumber() + 1, net::TcpFlag::ACK, window));
            for (auto &pending : session->pendingUpstream) {
                translateToUpstream(segmentOf(std::span(pending)), *session);
                result.toUpstream.push_back(std::move(pending));
            }
            session->pendingUpstream.clear();

            moveTo(session, State::Translate);
            return result;
        }
        case State::Translate:
            updateHeader(segment, [&](net::TcpSegmentRef edited) {
                auto translated = edited.header();
                translated.setSeqNumber(translated.seqNumber() + session->delta);
                const int serverScale = std::max<int>(session->serverScale, 0);
                if (session->appScale >= 0 && serverScale != FAKE_WINDOW_SCALE) {
                    const uint32_t window = serverScale > FAKE_WINDOW_SCALE
                            ? uint32_t { translated.window() } << (serverScale - FAKE_WINDOW_SCALE)
                            : uint32_t { translated.window() } >> (FAKE_WINDOW_SCALE - serverScale);
                    translated.setWindow(static_cast<uint16_t>(std::min(window, MAX_WINDOW)));
                }
            });
            return { .forward = true };
        case State::StateSize:
            break;
        }
        return {};
    }

    TrackResult TcpTracker::abort(Session session)
    {
        return { .toDownstream = buildSegment(session->key.reversed(), session->fakeIsn + 1, 0, net::TcpFlag::RST, 0),
                 .connectionClosed = true };
    }

    std::vector<std::pair<TcpTracker::Session, TrackResult>> TcpTracker::expire(std::chrono::steady_clock::time_point now)
    {
        std::vector<std::pair<Session, TrackResult>> results;
        auto &parseSessions = sessionsByState(State::Parse);
        while (!parseSessions.empty() && parseSessions.front().deadline <= now) {
            const auto session = parseSessions.begin();
            results.emplace_back(session, moveToConnect(session, "", now));
        }
        auto &connectSessions = sessionsByState(State::Connect);
        for (auto session = connectSessions.begin(); session != connectSessions.end() && session->deadline <= now; ++session) {
            results.emplace_back(session, abort(session));
        }
        return results;
    }

    void TcpTracker::erase(Session session) noexcept
    {
        sessionsByState(session->state).erase(session);
        --m_sessionCount;
    }

    std::optional<std::chrono::steady_clock::time_point> TcpTracker::earliest() const
    {
        std::optional<std::chrono::steady_clock::time_point> deadline;
        for (const auto state : { State::Parse, State::Connect }) {
            const auto &stateSessions = m_lists[static_cast<std::size_t>(state)];
            if (!stateSessions.empty() && (!deadline || stateSessions.front().deadline < *deadline)) {
                deadline = stateSessions.front().deadline;
            }
        }
        return deadline;
    }

    bool TcpTracker::empty() const noexcept
    {
        return m_sessionCount == 0;
    }

    void TcpTracker::moveTo(Session session, State state) noexcept
    {
        sessionsByState(state).splice(sessionsByState(state).end(), sessionsByState(session->state), session);
        session->state = state;
    }

    TrackResult TcpTracker::moveToConnect(Session session, std::string domain, std::chrono::steady_clock::time_point now)
    {
        session->deadline = now + CONNECT_TIMEOUT;
        moveTo(session, State::Connect);
        return { .domain = std::move(domain), .toUpstream = { session->syn } };
    }

    std::list<TcpSession> &TcpTracker::sessionsByState(State state) noexcept
    {
        return m_lists[static_cast<std::size_t>(state)];
    }
}
