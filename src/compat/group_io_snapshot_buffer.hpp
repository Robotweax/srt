#pragma once

#include <algorithm>
#include <array>
#include <cstddef>
#include <span>
#include <type_traits>
#include <utility>
#include <vector>

namespace robotweax::srt::compat {

// Typical groups fit in a bounded local snapshot. Larger groups retain the
// existing heap-backed behavior without a new membership limit or cache.
template <class Value> class GroupIoSnapshotBuffer {
public:
    static constexpr std::size_t inline_capacity = 16;

    GroupIoSnapshotBuffer() = default;
    GroupIoSnapshotBuffer(const GroupIoSnapshotBuffer&) = delete;
    GroupIoSnapshotBuffer& operator=(const GroupIoSnapshotBuffer&) = delete;

    GroupIoSnapshotBuffer(GroupIoSnapshotBuffer&& other) noexcept
        : inline_(std::move(other.inline_))
        , overflow_(std::move(other.overflow_))
        , size_(std::exchange(other.size_, 0U))
        , deferred_capacity_(std::exchange(other.deferred_capacity_, 0U))
    {
    }

    GroupIoSnapshotBuffer& operator=(GroupIoSnapshotBuffer&& other) noexcept
    {
        if (this != &other) {
            inline_ = std::move(other.inline_);
            overflow_ = std::move(other.overflow_);
            size_ = std::exchange(other.size_, 0U);
            deferred_capacity_ = std::exchange(other.deferred_capacity_, 0U);
        }
        return *this;
    }

    void reserve(std::size_t capacity)
    {
        if (overflow_.capacity() != 0U) {
            overflow_.reserve(capacity);
        } else if (capacity > inline_capacity) {
            // Allocate before moving so reserve failure leaves the inline
            // snapshot intact. Once allocated, moving the entries cannot fail.
            static_assert(std::is_nothrow_move_constructible_v<Value>);
            overflow_.reserve(capacity);
            for (std::size_t index = 0; index < size_; ++index) {
                overflow_.push_back(std::move(inline_[index]));
            }
        }
    }

    // Results can be sparse even with many members. Keep the known upper
    // bound, but spill only when the inline result storage is exhausted.
    void reserve_deferred(std::size_t capacity) noexcept
    {
        deferred_capacity_ = capacity;
    }

    void push_back(Value value)
    {
        if (overflow_.capacity() == 0U && size_ == inline_capacity) {
            reserve(std::max(deferred_capacity_, size_ + 1U));
        }
        if (overflow_.capacity() != 0U) {
            overflow_.push_back(std::move(value));
        } else {
            inline_[size_] = std::move(value);
        }
        ++size_;
    }

    void truncate(std::size_t size) noexcept
    {
        size = std::min(size, size_);
        if (overflow_.capacity() != 0U) {
            overflow_.resize(size);
        } else {
            for (std::size_t index = size; index < size_; ++index) {
                inline_[index] = {};
            }
        }
        size_ = size;
    }

    [[nodiscard]] std::span<Value> view() noexcept
    {
        return {overflow_.capacity() != 0U ? overflow_.data() : inline_.data(),
            size_};
    }

    [[nodiscard]] std::span<const Value> view() const noexcept
    {
        return {overflow_.capacity() != 0U ? overflow_.data() : inline_.data(),
            size_};
    }

    [[nodiscard]] auto begin() noexcept
    {
        return view().begin();
    }
    [[nodiscard]] auto end() noexcept
    {
        return view().end();
    }
    [[nodiscard]] auto begin() const noexcept
    {
        return view().begin();
    }
    [[nodiscard]] auto end() const noexcept
    {
        return view().end();
    }
    [[nodiscard]] std::size_t size() const noexcept
    {
        return size_;
    }
    [[nodiscard]] bool empty() const noexcept
    {
        return size_ == 0U;
    }

private:
    std::array<Value, inline_capacity> inline_ {};
    std::vector<Value> overflow_;
    std::size_t size_ = 0;
    std::size_t deferred_capacity_ = 0;
};

} // namespace robotweax::srt::compat
