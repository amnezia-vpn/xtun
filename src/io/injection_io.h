#ifndef INJECTION_IO
#define INJECTION_IO

#include "tunnel_io.h"
#include <condition_variable>
#include <cstddef>
#include <mutex>
#include <span>
#include <vector>

namespace libxtun
{
    class InjectionIo : public TunnelIo
    {
    public:
        InjectionIo(TunnelIo &io);
        ~InjectionIo();

        void inject(std::vector<std::byte> &buffer, std::size_t size);

        int read(std::span<std::byte> buf) override;
        int write(std::span<const std::byte> packet) override;
        void protectSocket(int fd) override;
        void wake() override;
        void halt() override;
        int mtu() const override;
        std::vector<net::IpPrefix> addresses() override;

    private:
        static constexpr std::size_t RING_SIZE = 100;

        struct RingSlot
        {
            std::vector<std::byte> bytes;
            std::size_t size = 0;
        };

        TunnelIo &m_io;
        std::mutex m_mutex;
        std::condition_variable m_cond;
        std::vector<RingSlot> m_ring = std::vector<RingSlot>(RING_SIZE);
        std::size_t m_head = 0;
        std::size_t m_count = 0;
        bool m_awake = false;
        bool m_halted = false;
    };
}

#endif // INJECTION_IO
