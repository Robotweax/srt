#pragma once

#include "srt/srt.h"
#include <chrono>
#include <thread>

inline bool wait_for_connected_state(SRTSOCKET socket)
{
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::seconds {5};
    while (std::chrono::steady_clock::now() < deadline) {
        const auto state = srt_getsockstate(socket);
        if (state != SRTS_CONNECTING)
            return state == SRTS_CONNECTED;
        std::this_thread::sleep_for(std::chrono::milliseconds {1});
    }
    return false;
}
