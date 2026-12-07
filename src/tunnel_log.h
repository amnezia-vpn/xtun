#ifndef LIBXTUN_TUNNEL_LOG_H
#define LIBXTUN_TUNNEL_LOG_H

#include "xtun.h"

#include <string>

namespace libxtun
{
    class TunnelLog
    {
    public:
        using Handler = void (*)(int level, const char *message, void *priv);

        TunnelLog() = default;
        TunnelLog(Handler handler, void *priv) : m_handler(handler), m_priv(priv)
        {
        }

        void error(const std::string &message) const
        {
            write(LIBXTUN_LOG_ERROR, message);
        }

        void warning(const std::string &message) const
        {
            write(LIBXTUN_LOG_WARNING, message);
        }

        void info(const std::string &message) const
        {
            write(LIBXTUN_LOG_INFO, message);
        }

    private:
        void write(libxtun_log_level level, const std::string &message) const
        {
            if (m_handler != nullptr) {
                m_handler(level, message.c_str(), m_priv);
            }
        }

        Handler m_handler = nullptr;
        void *m_priv = nullptr;
    };
}

#endif // LIBXTUN_TUNNEL_LOG_H
