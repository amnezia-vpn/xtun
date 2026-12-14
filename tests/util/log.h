#ifndef TEST_LOG_H
#define TEST_LOG_H

#include "proxy.h"
#include "wrapper.h"
#include "xtun.h"

#include <algorithm>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace libxtun::test
{
    class Logger : public ProxyWrapper
    {
    public:
        Logger() {};
        explicit Logger(std::string prefix) : m_prefix(prefix) {};

        ClientCallbacks &wrapCallbacks(ClientCallbacks &callbacks) override
        {
            callbacks.onLog = Logger::clog;
            callbacks.onLogPriv = this;
            return callbacks;
        }
        ClientCallbacks defaultCallbacks() override
        {
            ClientCallbacks callbacks {};
            return wrapCallbacks(callbacks);
        }

        libxtun_proxy &wrapProxy(libxtun_proxy &proxy) override
        {
            proxy.loghandler = Logger::clog;
            proxy.loghandler_priv = this;
            return proxy;
        }
        libxtun_proxy defaultProxy() override
        {
            libxtun_proxy proxy {};
            return wrapProxy(proxy);
        }

        static void clog(const char *message, void *priv)
        {
            reinterpret_cast<Logger *>(priv)->log(message);
        }
        void log(const char *message)
        {
            if (!m_prefix.empty()) {
                printf("[%s] %s\n", m_prefix.c_str(), message);
            } else {
                printf("%s\n", message);
            }
            // Call fflush() so that the full log can be read when a test crashes or hangs in CI.
            fflush(stdout);
        }

        static void tunnelLog(int level, const char *message, void *priv)
        {
            auto *self = static_cast<Logger *>(priv);
            self->log(message);
            std::lock_guard<std::mutex> lock(self->m_mutex);
            self->m_lines.push_back({ level, message });
        }

        bool has(int level, std::string_view part) const
        {
            std::lock_guard<std::mutex> lock(m_mutex);
            return std::any_of(m_lines.begin(), m_lines.end(), [&](const Line &line) {
                return line.level == level && line.text.find(part) != std::string::npos;
            });
        }

    private:
        struct Line
        {
            int level;
            std::string text;
        };

        std::string m_prefix;
        mutable std::mutex m_mutex;
        std::vector<Line> m_lines;
    };
}

#endif
