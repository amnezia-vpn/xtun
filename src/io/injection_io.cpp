#include "injection_io.h"
#include "net/ip.h"
#include "tunnel_io.h"
#include <algorithm>
#include <cstddef>
#include <mutex>
#include <vector>

namespace libxtun
{
    InjectionIo::InjectionIo(TunnelIo &io) : m_io(io)
    {
    }

    InjectionIo::~InjectionIo()
    {
    }

    void InjectionIo::inject(std::vector<std::byte> &buffer, std::size_t size)
    {
        {
            std::lock_guard lock(m_mutex);
            if (m_halted || m_count == RING_SIZE) {
                return;
            }
            RingSlot &slot = m_ring[(m_head + m_count) % RING_SIZE];
            slot.bytes.swap(buffer);
            slot.size = size;
            ++m_count;
        }
        m_cond.notify_one();
    }

    int InjectionIo::read(std::span<std::byte> buf)
    {
        std::unique_lock lock(m_mutex);

        for (;;) {
            m_cond.wait(lock, [&]() { return m_count > 0 || m_awake || m_halted; });
            if (m_awake) {
                m_awake = false;
                return READ_WAKE;
            }
            if (m_halted) {
                return IO_FATAL;
            }
            const RingSlot &slot = m_ring[m_head];
            const std::size_t n = slot.size;
            const bool fits = n <= buf.size();
            if (fits) {
                std::copy_n(slot.bytes.begin(), n, buf.begin());
            }
            m_head = (m_head + 1) % RING_SIZE;
            --m_count;
            if (fits) {
                return static_cast<int>(n);
            }
        }
    }

    int InjectionIo::write(std::span<const std::byte> packet)
    {
        return m_io.write(packet);
    }

    void InjectionIo::protectSocket(int fd)
    {
        m_io.protectSocket(fd);
    }

    void InjectionIo::halt()
    {
        std::unique_lock lock(m_mutex);
        m_cond.notify_all();
        m_halted = true;
    }

    void InjectionIo::wake()
    {
        std::unique_lock lock(m_mutex);
        m_cond.notify_all();
        m_awake = true;
    }

    int InjectionIo::mtu() const
    {
        return m_io.mtu();
    }

    std::vector<net::IpPrefix> InjectionIo::addresses()
    {
        return m_io.addresses();
    }
}
