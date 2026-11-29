// SPDX-License-Identifier: MIT
#include "compat/ag1_channel_lease.hpp"
#include "compat/transport_runtime.hpp"
#ifdef ROBOTWEAX_SRT_EXPERIMENTAL_PEERAUTH
namespace robotweax::srt::compat {
std::optional<Ag1InitialRlJob> Ag1InitialRlJob::create(
    std::shared_ptr<Ag1SubmissionGate> gate, Ag1SubmissionGate::Member member,
    Ag1SubmissionGate::Clock::time_point deadline, IpEndpoint peer,
    std::span<const std::byte> bytes)
{
    if (!gate || member.generation == 0 || member.slot >= 2 || bytes.empty()
        || bytes.size() > 1500 || Ag1SubmissionGate::Clock::now() >= deadline)
        return std::nullopt;
    Ag1InitialRlJob job;
    job.gate_ = std::move(gate);
    job.member_ = member;
    job.deadline_ = deadline;
    job.peer_ = peer;
    job.size_ = bytes.size();
    std::copy(bytes.begin(), bytes.end(), job.bytes_.begin());
    return job;
}
std::optional<Ag1ChannelLease> Ag1ChannelLease::acquire(
    std::shared_ptr<DatagramChannel> channel)
{
    if (!channel)
        return std::nullopt;
    lks::initial_rl_d_entry();
    std::lock_guard d(channel->send_mutex_);
    if (channel->ag1_sends_retired_ || !channel->socket.valid())
        return std::nullopt;
    const auto native = channel->socket.native_handle();
    // Copy owner here rather than moving the function argument: on return the
    // lock is released before the function's last possible owner is destroyed.
    return Ag1ChannelLease(channel, native);
}
Ag1ChannelLease::Result Ag1ChannelLease::submit(
    const Ag1InitialRlJob& job) const
{
    if (!channel_)
        return {Status::channel_closed};
    if (!job.gate_)
        return {Status::stale};
    // D blocks only outside relay locks; gate deadline is checked AFTER D.
    lks::initial_rl_d_entry();
    std::lock_guard d(channel_->send_mutex_);
    if (channel_->ag1_sends_retired_ || !channel_->socket.valid()
        || channel_->socket.native_handle() != native_)
        return {Status::channel_closed};
    if (job.peer_.family != channel_->socket.family())
        return {Status::invalid_destination};
    auto acquired = job.gate_->acquire(job.member_, job.deadline_);
    if (!acquired.submission) {
        switch (acquired.result) {
        case Ag1SubmissionGate::Result::retry_later:
            return {Status::retry_later};
        case Ag1SubmissionGate::Result::expired:
            return {Status::expired};
        case Ag1SubmissionGate::Result::fenced:
            return {Status::fenced};
        default:
            return {Status::stale};
        }
    }
    const auto attempt = acquired.submission->begin_attempt();
    if (!attempt)
        return {Status::not_submitted};
    // This primitive deliberately bypasses send_datagram and its arbitrary hook.
    // D is already held; S remains held through the OS call and outcome record.
    const auto io = channel_->socket.send_to(
        std::span<const std::byte>(job.bytes_).first(job.size_), job.peer_);
    acquired.submission->complete_attempt(io);
    return {Status::submitted, *attempt, io};
}
} // namespace robotweax::srt::compat
#endif
