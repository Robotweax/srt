#pragma once

#include "robotweax/srt/udp.hpp"

#include <algorithm>
#include <array>
#include <chrono>

namespace robotweax::srt::compat {

// Remembers sources whose peer-authenticated setup made the listener wait for
// a proof and ended without a connection, and refuses their next attempts for
// a while. A listener keeps one pending
// setup, so a source that claims a pinned key and then never completes its
// proof could otherwise hold that slot again as soon as it is released.
//
// The first failure costs a short pause and each further one doubles it, so a
// peer that lost one packet retries quickly while a repeating source is kept
// away. IPv4 sources are keyed by address, IPv6 sources by their /64 prefix.
// The owner serializes access. The table never allocates; when it is full the
// entry that expires first is replaced.
class ListenerProofCooldown {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr std::size_t capacity = 128;
    static constexpr std::chrono::seconds first_pause {2};
    static constexpr std::chrono::seconds longest_pause {64};
    // A source that stays quiet this long after its pause starts again with
    // the first pause.
    static constexpr std::chrono::seconds memory {120};

    [[nodiscard]] bool blocked(
        IpEndpoint source, Clock::time_point now) noexcept
    {
        const Entry* entry = find(normalize(source));
        return entry != nullptr && now < entry->until;
    }

    // `ended` is the time the failed setup ended.
    void record_failure(IpEndpoint source, Clock::time_point ended) noexcept
    {
        source = normalize(source);
        Entry* selected = find(source);
        if (selected != nullptr && ended >= selected->until
            && ended - selected->until >= memory)
            selected->strikes = 0;
        if (selected == nullptr) {
            selected = &entries_[0];
            for (auto& entry : entries_) {
                if (!entry.used) {
                    selected = &entry;
                    break;
                }
                if (entry.until < selected->until)
                    selected = &entry;
            }
            *selected = Entry {.source = source, .used = true};
        }
        if (selected->strikes < maximum_strikes)
            ++selected->strikes;
        const auto pause = std::min<std::chrono::seconds>(
            longest_pause, first_pause * (1U << (selected->strikes - 1U)));
        selected->until = std::max(selected->until, ended + pause);
    }

    void record_success(IpEndpoint source) noexcept
    {
        if (Entry* entry = find(normalize(source)))
            *entry = Entry {};
    }

private:
    static constexpr unsigned maximum_strikes = 6;
    struct Entry {
        IpEndpoint source {};
        Clock::time_point until {};
        unsigned strikes = 0;
        bool used = false;
    };
    [[nodiscard]] static IpEndpoint normalize(IpEndpoint source) noexcept
    {
        source.port = 0;
        if (source.is_ipv4_mapped_ipv6()) {
            IpEndpoint normalized;
            std::copy_n(
                source.address.begin() + 12, 4, normalized.address.begin());
            return normalized;
        }
        if (source.family == IpAddressFamily::ipv6)
            std::fill(source.address.begin() + 8, source.address.end(),
                std::uint8_t {0});
        return source;
    }
    [[nodiscard]] Entry* find(const IpEndpoint& source) noexcept
    {
        for (auto& entry : entries_)
            if (entry.used && entry.source == source)
                return &entry;
        return nullptr;
    }
    std::array<Entry, capacity> entries_ {};
};

} // namespace robotweax::srt::compat
