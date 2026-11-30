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
// The nothrow forms are replaced as well. A default nothrow operator new
// forwards to the replaced throwing form, but a sanitizer runtime supplies
// its own, and memory from that one must not reach the std::free above.
void* operator new(std::size_t size, const std::nothrow_t&) noexcept
{
    ag1_allocation_probe::note();
    return std::malloc(size ? size : 1);
}
void* operator new[](std::size_t size, const std::nothrow_t& tag) noexcept
{
    return ::operator new(size, tag);
}
void operator delete(void* p, const std::nothrow_t&) noexcept
{
    std::free(p);
}
void operator delete[](void* p, const std::nothrow_t&) noexcept
{
    std::free(p);
}
void* operator new(std::size_t size, std::align_val_t alignment,
    const std::nothrow_t&) noexcept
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
    return p;
}
void* operator new[](std::size_t size, std::align_val_t alignment,
    const std::nothrow_t& tag) noexcept
{
    return ::operator new(size, alignment, tag);
}
void operator delete(
    void* p, std::align_val_t alignment, const std::nothrow_t&) noexcept
{
    ::operator delete(p, alignment);
}
void operator delete[](
    void* p, std::align_val_t alignment, const std::nothrow_t&) noexcept
{
    ::operator delete(p, alignment);
}
