#pragma once

#include "compat/process_state.hpp"

#include <cstddef>
#include <cstdint>
#include <new>

namespace robotweax::srt::compat {

// The process may still have application threads using this state during
// static finalization. Keep the object and its locks alive in static storage.
// Only the retirement hook participates in reverse-order destruction.
template <typename T> class ProcessOwned {
public:
    [[nodiscard]] static T& get()
    {
        static T* const value = [] {
            alignas(T) static std::byte storage[sizeof(T)];
            T* instance = ::new (storage) T {};
            static Retirement retirement {current_process_id(), *instance};
            return instance;
        }();
        return *value;
    }

private:
    struct Retirement {
        std::uint32_t owner_process_id;
        T& value;

        ~Retirement()
        {
            if (can_destroy_process_state(owner_process_id)) {
                note_process_state_retiring();
                value.retire_at_exit();
            }
        }
    };
};

} // namespace robotweax::srt::compat
