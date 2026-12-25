#ifndef TEST_FAKE_TIME_H
#define TEST_FAKE_TIME_H

#include "util/clock.h"
#include "util/scheduler.h"
#include <chrono>
#include <utility>

namespace libxtun::test
{
    class FakeClock final : public Clock
    {
    public:
        std::chrono::steady_clock::time_point steadyNow() const noexcept override
        {
            return m_now;
        }

        std::chrono::system_clock::time_point wallNow() const noexcept override
        {
            return {};
        }

        void advance(std::chrono::milliseconds delta)
        {
            m_now += delta;
        }

    private:
        std::chrono::steady_clock::time_point m_now;
    };

    class FakeScheduler final : public util::Scheduler
    {
    public:
        explicit FakeScheduler(Tick &tick) : m_tick(tick)
        {
        }

        void start(Tick tick, std::chrono::milliseconds firstDelay) override
        {
            (void)firstDelay;
            m_tick = std::move(tick);
        }

        void stop() noexcept override
        {
        }

        void wake() override
        {
        }

        bool running() const noexcept override
        {
            return static_cast<bool>(m_tick);
        }

    private:
        Tick &m_tick;
    };
}

#endif // TEST_FAKE_TIME_H
