#ifndef LIBXTUN_LOG_H
#define LIBXTUN_LOG_H

#include "xtun.h"

#include <concepts>
#include <ranges>
#include <string>
#include <string_view>
#include <type_traits>

namespace libxtun
{
    class Log
    {
    public:
        using Handler = void (*)(int level, const char *message, void *priv);

        Log(Handler handler, void *priv) : m_handler(handler), m_priv(priv)
        {
        }

        template<typename... PARTS> void error(const PARTS &...parts) const
        {
            write(LIBXTUN_LOG_ERROR, parts...);
        }

        template<typename... PARTS> void warning(const PARTS &...parts) const
        {
            write(LIBXTUN_LOG_WARNING, parts...);
        }

        template<typename... PARTS> void info(const PARTS &...parts) const
        {
            write(LIBXTUN_LOG_INFO, parts...);
        }

    private:
        template<typename... PARTS> void write(libxtun_log_level level, const PARTS &...parts) const
        {
            if (m_handler == nullptr) {
                return;
            }
            std::string message;
            (append(message, parts), ...);
            m_handler(level, message.c_str(), m_priv);
        }

        static void append(std::string &message, std::string_view text)
        {
            message += text;
        }

        template<typename NUMBER>
            requires(std::is_integral_v<NUMBER> && !std::is_same_v<NUMBER, bool> && !std::is_same_v<NUMBER, char>)
        static void append(std::string &message, NUMBER number)
        {
            message += std::to_string(number);
        }

        template<typename VALUE>
            requires requires(const VALUE &value) {
                { value.toString() } -> std::convertible_to<std::string_view>;
            }
        static void append(std::string &message, const VALUE &value)
        {
            message += value.toString();
        }

        template<std::ranges::input_range RANGE>
            requires(!std::convertible_to<const RANGE &, std::string_view>)
        static void append(std::string &message, const RANGE &range)
        {
            std::string_view separator;
            for (const auto &item : range) {
                message += separator;
                append(message, item);
                separator = ", ";
            }
        }

        Handler m_handler = nullptr;
        void *m_priv = nullptr;
    };
}

#endif // LIBXTUN_LOG_H
