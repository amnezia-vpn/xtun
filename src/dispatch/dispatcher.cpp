#include "dispatcher.h"
#include "dispatch/conntrack.h"
#include "dispatch/ip_classifier.h"
#include "io/injection_io.h"
#include "net/ip.h"
#include "proxy.h"
#include "tunnel_io.h"
#include <algorithm>
#include <cstddef>
#include <iterator>
#include <memory>
#include <mutex>
#include <ranges>
#include <span>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace libxtun::dispatch
{
    namespace
    {
        std::vector<net::IpPrefix> splitAround(const net::IpPrefix &excludes, std::span<const net::IpPrefix> includes)
        {
            std::vector<net::IpPrefix> pieces;
            std::vector<net::IpPrefix> pending { excludes };
            while (!pending.empty()) {
                const net::IpPrefix range = pending.back();
                pending.pop_back();
                if (std::ranges::any_of(includes, [&](const net::IpPrefix &include) { return include.contains(range); })) {
                    continue;
                }
                if (std::ranges::none_of(includes, [&](const net::IpPrefix &include) { return range.contains(include); })) {
                    pieces.push_back(range);
                    continue;
                }
                const auto [lower, upper] = range.bisect();
                pending.push_back(upper);
                pending.push_back(lower);
            }
            return pieces;
        }
    }

    Dispatcher::Dispatcher(TunnelIo &io)
        : m_io(io), m_conntrack(m_io, [this](std::span<const std::byte> pkt, std::string_view domain) { return pickIo(pkt, domain); })
    {
        m_classifiers.push_back(std::make_unique<IpClassifier>());
    }

    Dispatcher::~Dispatcher()
    {
        std::unique_lock lock(m_mutex);
        downLocked();
    }

    bool Dispatcher::attach(Proxy *proxy)
    {
        std::unique_lock lock(m_mutex);
        Entry entry {
            .io = std::make_unique<ConntrackIo>(m_io, m_conntrack),
            .priority = m_nextPriority++,
        };
        auto res = m_iomap.emplace(proxy, std::move(entry));
        if (!res.second) {
            return false;
        }
        const auto &inserted = res.first->second;
        const auto profile = proxy->profile();

        proxy->attachIo(inserted.io.get());
        {
            std::unique_lock table(m_tableMutex);
            for (auto &classifier : m_classifiers) {
                classifier->set(inserted.io.get(), profile, inserted.priority);
            }
        }
        proxy->event(m_pump.joinable() ? ProxyEvent::Up : ProxyEvent::Down);
        return true;
    }

    bool Dispatcher::detach(Proxy *proxy)
    {
        std::unique_lock lock(m_mutex);
        auto removed = m_iomap.extract(proxy);
        if (removed.empty()) {
            return false;
        }
        teardown(removed.key(), removed.mapped());
        return true;
    }

    void Dispatcher::clear()
    {
        std::unique_lock lock(m_mutex);
        auto old = std::exchange(m_iomap, {});
        for (auto &[proxy, entry] : old) {
            teardown(proxy, entry);
        }
    }

    bool Dispatcher::empty() const
    {
        std::unique_lock lock(m_mutex);
        return m_iomap.empty();
    }

    bool Dispatcher::up() const
    {
        std::unique_lock lock(m_mutex);
        return m_pump.joinable();
    }

    void Dispatcher::teardown(Proxy *proxy, IoMap::mapped_type &entry)
    {
        {
            std::unique_lock table(m_tableMutex);
            for (auto &classifier : m_classifiers) {
                classifier->del(entry.io.get());
            }
        }
        m_conntrack.purgeIo(entry.io.get());
        proxy->event(ProxyEvent::Down);
        proxy->attachIo(nullptr);
    }

    void Dispatcher::event(ProxyEvent ev)
    {
        std::unique_lock lock(m_mutex);

        switch (ev) {
        case ProxyEvent::Up: upLocked(); break;
        case ProxyEvent::Down: downLocked(); break;
        case ProxyEvent::MtuUpdate: m_io.wake(); break;
        }

        for (const auto &proxy : m_iomap | std::views::keys) {
            proxy->event(ev);
        }
    }

    void Dispatcher::reconnect()
    {
        std::unique_lock lock(m_mutex);
        if (!m_pump.joinable()) {
            return;
        }

        for (const auto &proxy : m_iomap | std::views::keys) {
            proxy->event(ProxyEvent::Down);
            proxy->event(ProxyEvent::Up);
        }
    }

    ProxyProfile Dispatcher::profile() const
    {
        std::unique_lock lock(m_mutex);

        using Item = decltype(m_iomap)::value_type;
        std::vector<const Item *> items;
        items.reserve(m_iomap.size());
        for (const auto &kv : m_iomap) {
            items.push_back(&kv);
        }
        std::ranges::sort(items, {}, [](const auto *kv) { return kv->second.priority; });

        std::vector<ProxyProfile> profiles;
        profiles.reserve(items.size());
        for (const auto &proxy : items | std::views::transform(&Item::first)) {
            profiles.emplace_back(proxy->profile());
        }

        ProxyProfile merged;
        for (const auto &profile : profiles) {
            if (profile.mtu != 0 && (merged.mtu == 0 || profile.mtu < merged.mtu)) {
                merged.mtu = profile.mtu;
            }
            for (const auto &server : profile.dnsServers) {
                if (std::ranges::all_of(merged.dnsServers, [&](const net::IpAddress &addr) { return addr != server; })) {
                    merged.dnsServers.push_back(server);
                }
            }
            for (const auto &include : profile.includeRoutes) {
                const bool known = std::ranges::find(merged.includeRoutes, include) != merged.includeRoutes.end();
                if (!known) {
                    merged.includeRoutes.push_back(include);
                }
            }
            for (const auto &exclude : profile.excludeRoutes) {
                const bool covered = std::ranges::any_of(profiles, [&](const ProxyProfile &other) {
                    const auto contains = [&](const net::IpPrefix &prefix) { return prefix.contains(exclude); };
                    return &other != &profile && std::ranges::any_of(other.includeRoutes, contains)
                           && std::ranges::none_of(other.excludeRoutes, contains);
                });
                if (covered) {
                    continue;
                }
                std::vector<net::IpPrefix> nestedIncludes;
                for (const auto &other : profiles) {
                    if (&other == &profile) {
                        continue;
                    }
                    std::ranges::copy_if(other.includeRoutes, std::back_inserter(nestedIncludes),
                                         [&](const net::IpPrefix &include) { return exclude.contains(include); });
                }
                for (const auto &split : splitAround(exclude, nestedIncludes)) {
                    const bool known = std::ranges::find(merged.excludeRoutes, split) != merged.excludeRoutes.end();
                    if (!known) {
                        merged.excludeRoutes.push_back(split);
                    }
                }
            }
        }
        return merged;
    }

    void Dispatcher::upLocked()
    {
        downLocked();
        m_stop = false;
        m_pump = std::thread(&Dispatcher::pump, this);
    }

    void Dispatcher::downLocked()
    {
        if (!m_pump.joinable()) {
            return;
        }
        m_stop = true;
        m_io.wake();
        m_pump.join();
    }

    InjectionIo *Dispatcher::pickIo(std::span<const std::byte> pkt, std::string_view domain) const
    {
        std::unique_lock table(m_tableMutex);
        for (const auto &classifier : m_classifiers) {
            if (auto *io = classifier->classify(pkt, domain)) {
                return io;
            }
        }
        return nullptr;
    }

    void Dispatcher::pump()
    {
        std::vector<std::byte> buf;

        while (!m_stop) {
            const int mtu = m_io.mtu();
            const std::size_t bufSize = mtu > 0 ? mtu : 1500;
            while (!m_stop) {
                if (buf.size() < bufSize) {
                    buf.resize(bufSize);
                }
                int n = m_io.read(std::span(buf).first(bufSize));
                if (n < 0) {
                    return;
                }
                if (n == READ_WAKE) {
                    break;
                }
                m_conntrack.fromTun(buf, n);
            }
        }
    }
}
