// SPDX-License-Identifier: MIT
// Linked only into the private observer fixture executable, never the library.
#include "ag1_allocation_probe.hpp"
#include <cstdlib>
#include <new>
#ifdef _WIN32
#include <malloc.h>
#endif
void* operator new(std::size_t size)
{
    ag1_allocation_probe::note();
    if (void* p = std::malloc(size ? size : 1))
        return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size)
{
    return ::operator new(size);
}
void operator delete(void* p) noexcept
{
    std::free(p);
}
void operator delete[](void* p) noexcept
{
    std::free(p);
}
void operator delete(void* p, std::size_t) noexcept
{
    std::free(p);
}
void operator delete[](void* p, std::size_t) noexcept
{
    std::free(p);
}
void* operator new(std::size_t size, std::align_val_t alignment)
{
    ag1_allocation_probe::note();
    void* p = nullptr;
#ifdef _WIN32
    p = _aligned_malloc(size ? size : 1, static_cast<std::size_t>(alignment));
#else
    if (posix_memalign(&p, static_cast<std::size_t>(alignment), size ? size : 1)
        != 0)
        p = nullptr;
#endif
    if (p)
        return p;
    throw std::bad_alloc();
}
void* operator new[](std::size_t size, std::align_val_t alignment)
{
    return ::operator new(size, alignment);
}
void operator delete(void* p, std::align_val_t) noexcept
{
#ifdef _WIN32
    _aligned_free(p);
#else
    std::free(p);
#endif
}
void operator delete[](void* p, std::align_val_t alignment) noexcept
{
    ::operator delete(p, alignment);
}
void operator delete(void* p, std::size_t, std::align_val_t alignment) noexcept
{
    ::operator delete(p, alignment);
}
void operator delete[](
    void* p, std::size_t, std::align_val_t alignment) noexcept
{
    ::operator delete(p, alignment);
}
