#ifndef TEST_BYTES_H
#define TEST_BYTES_H

#include <array>
#include <cstddef>
#include <stdexcept>

namespace libxtun::test
{
    template<typename... T> consteval auto makeBytes(T... vs)
    {
        ((vs < 0 || vs > 0xFF ? throw std::out_of_range("byte out of range") : void()), ...);
        return std::array<std::byte, sizeof...(T)> { static_cast<std::byte>(vs)... };
    }
}

#endif
