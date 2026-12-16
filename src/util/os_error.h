#ifndef LIBXTUN_UTIL_OS_ERROR_H
#define LIBXTUN_UTIL_OS_ERROR_H

#include <cstdio>
#include <string>

namespace libxtun
{
    inline std::string osError(unsigned long code)
    {
        char text[32];
        if (code >= 0x80000000UL) {
            std::snprintf(text, sizeof(text), "error 0x%lx", code);
        } else {
            std::snprintf(text, sizeof(text), "error %lu", code);
        }
        return text;
    }
}

#endif
