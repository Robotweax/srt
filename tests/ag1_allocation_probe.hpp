// SPDX-License-Identifier: MIT
#pragma once
#include <cstddef>
namespace ag1_allocation_probe {
inline thread_local bool enabled = false;
inline thread_local std::size_t calls = 0;
inline void note() noexcept
{
    if (enabled)
        ++calls;
}
}
