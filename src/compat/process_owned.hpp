#pragma once

#include "compat/process_state.hpp"

#include <cstdint>

namespace robotweax::srt::compat {

// Keep normal reverse-order static teardown in the process that constructed
// the value. A fork child must leave the entire inherited graph intact: even
// a no-op service destructor would still destroy its thread/lock members.
// Inline union storage avoids an extra allocation or an at-fork handler.
//
// Teardown retires the value and never destroys it. exit() runs static
// destructors while application threads may still be inside the library or
// enter it again; a destroyed lock under such a thread aborts the process.
// retire_at_exit() releases contents and joins workers like a destructor,
// and leaves the object valid and empty, so that such calls fail or find
// nothing. The storage is static, so nothing is leaked.
template <typename T> class ProcessOwned {
public:
    ProcessOwned()
        : owner_process_id_(current_process_id())
        , value_ {}
    {
    }
    ~ProcessOwned()
    {
        if (can_destroy_process_state(owner_process_id_)) {
            note_process_state_retiring();
            value_.retire_at_exit();
        }
    }
    ProcessOwned(const ProcessOwned&) = delete;
    ProcessOwned& operator=(const ProcessOwned&) = delete;

    [[nodiscard]] T& get() noexcept
    {
        return value_;
    }

private:
    const std::uint32_t owner_process_id_;
    union {
        T value_;
    };
};

} // namespace robotweax::srt::compat
