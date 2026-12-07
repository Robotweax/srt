#pragma once

#include <semaphore>

namespace robotweax::srt::compat::registry_test {

struct Pause {
    std::binary_semaphore entered {0};
    std::binary_semaphore resume {0};

    void wait() noexcept
    {
        entered.release();
        resume.acquire();
    }
};

inline thread_local Pause* before_shard_drain = nullptr;
inline thread_local Pause* before_history_write = nullptr;

} // namespace robotweax::srt::compat::registry_test
