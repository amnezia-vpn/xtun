#ifndef DISPATCH_CONNTRACK_H
#define DISPATCH_CONNTRACK_H

#include "io/injection_io.h"
#include "net/flow_key.h"
#include "track/tcp_tracker.h"
#include "tunnel_io.h"
#include "util/clock.h"
#include "util/noncopyable.h"
#include "util/scheduler.h"
#include <chrono>
#include <cstddef>
#include <functional>
#include <list>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string_view>
#include <unordered_map>
#include <vector>

namespace libxtun::dispatch
{
    class Conntrack : private NonCopyable
    {
    public:
        using ClassifyFunc = std::function<InjectionIo *(std::span<const std::byte>, std::string_view)>;

        Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc);
        Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc, std::unique_ptr<util::Scheduler> scheduler,
                  std::unique_ptr<util::Scheduler> tcpScheduler, const Clock &clock);
        ~Conntrack();

        void fromTun(std::vector<std::byte> &buf, std::size_t size);
        void purgeIo(InjectionIo *io) noexcept;
        void setTracking(bool on);

    private:
        friend class ConntrackIo;

        struct Flow
        {
            net::FlowKey key;
            InjectionIo *io = nullptr;
            std::chrono::steady_clock::time_point deadline;
            std::optional<track::TcpTracker::Session> session;
        };

        class FlowTable
        {
        public:
            explicit FlowTable(track::TcpTracker &tcpTracker);

            std::optional<std::list<Flow>::iterator> find(const net::FlowKey &key);
            std::list<Flow>::iterator insert(Flow flow, std::chrono::steady_clock::time_point now);
            void move(std::list<Flow>::iterator flow, std::chrono::steady_clock::time_point now) noexcept;
            void erase(std::list<Flow>::iterator flow) noexcept;
            void reset(std::list<Flow>::iterator flow, std::chrono::steady_clock::time_point now) noexcept;
            void expire(std::chrono::steady_clock::time_point now) noexcept;
            std::optional<std::chrono::steady_clock::time_point> earliest() const noexcept;
            void purge(InjectionIo *io, std::chrono::steady_clock::time_point now) noexcept;

        private:
            track::TcpTracker &m_tcpTracker;
            std::list<Flow> m_list;
            std::unordered_map<net::FlowKey, std::list<Flow>::iterator, net::FlowKeyHash> m_flows;
        };

        void applyTrackResult(std::list<Flow>::iterator flow, track::TrackResult &result);
        int fromProxy(std::span<const std::byte> pkt);
        std::optional<std::chrono::milliseconds> expireFlows() noexcept;
        std::optional<std::chrono::milliseconds> expireSessions();

        TunnelIo &m_tun;
        ClassifyFunc m_classifyFunc;
        std::unique_ptr<util::Scheduler> m_scheduler;
        const Clock &m_clock;
        std::mutex m_mutex;
        FlowTable m_flowTable;
        track::TcpTracker m_tcpTracker;
        bool m_tracking = false;
    };

    class ConntrackIo final : public InjectionIo
    {
    public:
        ConntrackIo(TunnelIo &tun, Conntrack &conntrack);

        int write(std::span<const std::byte> packet) override;

    private:
        Conntrack &m_conntrack;
    };
}

#endif // DISPATCH_CONNTRACK_H
