// SPDX-License-Identifier: MIT
#pragma once
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
#include "compat/ag1_submission_gate.hpp"
#include <memory>

namespace robotweax::srt::compat {
class DatagramChannel;

// Immutable queued initial-RL bytes and owned incarnation authority. Construction
// happens outside D/S/G. Retry reuses this object rather than regenerating crypto.
class Ag1InitialRlJob {
public:
    Ag1InitialRlJob(Ag1InitialRlJob&&) = default;
    Ag1InitialRlJob& operator=(Ag1InitialRlJob&&) = delete;
    Ag1InitialRlJob(const Ag1InitialRlJob&) = delete;
    ~Ag1InitialRlJob()
    {
        if (gate_)
            lks::no_locks();
    }
    static std::optional<Ag1InitialRlJob> create(
        std::shared_ptr<Ag1SubmissionGate> gate,
        Ag1SubmissionGate::Member member,
        Ag1SubmissionGate::Clock::time_point deadline, IpEndpoint peer,
        std::span<const std::byte> bytes);

private:
    Ag1InitialRlJob() = default;
    friend class Ag1ChannelLease;
    std::shared_ptr<Ag1SubmissionGate> gate_;
    Ag1SubmissionGate::Member member_;
    Ag1SubmissionGate::Clock::time_point deadline_;
    IpEndpoint peer_;
    std::array<std::byte, 1500> bytes_ {};
    std::size_t size_ = 0;
};

class Ag1ChannelLease {
public:
    enum class Status {
        submitted,
        retry_later,
        stale,
        expired,
        fenced,
        channel_closed,
        invalid_destination,
        not_submitted
    };
    struct Result {
        Status status;
        std::uint64_t submit_attempt = 0;
        UdpIoResult io {};
    };
    // Call after bind/adoption is complete and before publishing the channel.
    // Published socket ownership must not be externally closed/replaced/released.
    static std::optional<Ag1ChannelLease> acquire(
        std::shared_ptr<DatagramChannel>);
    Ag1ChannelLease(Ag1ChannelLease&&) = default;
    ~Ag1ChannelLease()
    {
        if (channel_)
            lks::no_locks();
    }
    Ag1ChannelLease& operator=(Ag1ChannelLease&&) = delete;
    Ag1ChannelLease(const Ag1ChannelLease&) = delete;

    // Initial-RL only: caller holds no relay lock. This is NOT the media-egress
    // path (Q -> T -> D). No callback, allocation, log or second D acquisition.
    [[nodiscard]] Result submit(const Ag1InitialRlJob& job) const;

private:
    Ag1ChannelLease(
        std::shared_ptr<DatagramChannel> channel, std::uintptr_t native)
        : channel_(std::move(channel))
        , native_(native)
    {
    }
    // Strong ownership keeps the native descriptor alive. Declared outside any
    // lock guard; final lease/job release is required to run outside all locks.
    std::shared_ptr<DatagramChannel> channel_;
    std::uintptr_t native_;
};
} // namespace robotweax::srt::compat
#endif
