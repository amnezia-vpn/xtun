#ifndef DISPATCH_CONNTRACK_H
#define DISPATCH_CONNTRACK_H

#include "io/injection_io.h"
#include "net/flow_key.h"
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
#include <unordered_map>
#include <vector>

namespace libxtun::dispatch
{
    class Conntrack : private NonCopyable
    {
    public:
        using ClassifyFunc = std::function<InjectionIo *(std::span<const std::byte>)>;

        Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc);
        Conntrack(TunnelIo &tun, ClassifyFunc classifyFunc, std::unique_ptr<util::Scheduler> scheduler, const Clock &clock);
        ~Conntrack();

        void fromTun(std::vector<std::byte> &buf, std::size_t size);
        void detachIo(InjectionIo *io) noexcept;

    private:
        enum class State
        {
            Pinned,
            Reset
        };

        struct Flow
        {
            net::FlowKey key;
            InjectionIo *io = nullptr;
            State state = State::Pinned;
            std::chrono::steady_clock::time_point lastSeen;
        };

        void classifyAndInject(const std::optional<net::FlowKey> &key, std::vector<std::byte> &buf, std::size_t size,
                               std::chrono::steady_clock::time_point now);
        std::optional<std::chrono::milliseconds> expire() noexcept;

        TunnelIo &m_tun;
        ClassifyFunc m_classifyFunc;
        std::unique_ptr<util::Scheduler> m_scheduler;
        const Clock &m_clock;
        std::mutex m_mutex;
        std::list<Flow> m_lru;
        std::unordered_map<net::FlowKey, std::list<Flow>::iterator, net::FlowKeyHash> m_flows;
    };
}

#endif // DISPATCH_CONNTRACK_H
