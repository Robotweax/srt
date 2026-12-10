#include "test.hpp"
#include "private_temp_directory.hpp"

#include "robotweax/srt/codec.hpp"
#include "compat/file_io.hpp"
#include "compat/file_destination.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <limits>
#include <memory>
#include <mutex>
#include <span>
#include <streambuf>
#include <string>
#include <vector>

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {

struct CapturedDatagrams {
    std::mutex mutex;
    std::vector<std::vector<std::byte>> values;
};

class FailingWriteBuffer final : public std::streambuf {
protected:
    std::streamsize xsputn(
        const char*, std::streamsize) override
    {
        return 0;
    }

    int_type overflow(int_type) override
    {
        return traits_type::eof();
    }
};

UdpIoResult capture_datagram(
    std::span<const std::byte> bytes,
    Ipv4Endpoint,
    void* context) noexcept
{
    auto& captured = *static_cast<CapturedDatagrams*>(context);
    try {
        std::lock_guard lock(captured.mutex);
        captured.values.emplace_back(bytes.begin(), bytes.end());
        return {.bytes_transferred = bytes.size()};
    } catch (...) {
        return {.error = Error::io_error};
    }
}

void deliver(
    CapturedDatagrams& captured,
    ConnectionRuntime& destination,
    Ipv4Endpoint source)
{
    std::vector<std::vector<std::byte>> datagrams;
    {
        std::lock_guard lock(captured.mutex);
        datagrams.swap(captured.values);
    }
    for (const auto& datagram : datagrams) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        destination.process_packet(decoded.packet, source);
    }
}

std::vector<std::vector<std::byte>> take_datagrams(
    CapturedDatagrams& captured)
{
    std::lock_guard lock(captured.mutex);
    std::vector<std::vector<std::byte>> values;
    values.swap(captured.values);
    return values;
}

std::uint64_t injected_now(void* context) noexcept
{
    return *static_cast<const std::uint64_t*>(context);
}

struct TemporaryFiles {
    TemporaryFiles()
        : source(directory.path() / "source")
        , destination(directory.path() / "destination")
        , source_api_path(source.string())
        , destination_api_path(destination.string())
    {
    }

    test::PrivateTemporaryDirectory directory;
    std::filesystem::path source;
    std::filesystem::path destination;
    std::string source_api_path;
    std::string destination_api_path;
};

} // namespace

namespace {

struct RetiringMember {
    SRTSOCKET handle = SocketRegistry::instance().create();
    std::shared_ptr<DatagramChannel> channel;
    std::shared_ptr<ConnectionRuntime> runtime;
    std::uint64_t now = 0;
    std::uint32_t timeout_ms;
    CapturedDatagrams output;

    explicit RetiringMember(std::uint32_t timeout = 20'000,
        std::shared_ptr<DatagramChannel> shared_channel = {})
        : channel(shared_channel != nullptr
                  ? std::move(shared_channel)
                  : std::make_shared<DatagramChannel>())
        , timeout_ms(timeout)
    {
        REQUIRE(handle != SRT_INVALID_SOCK);
        channel->set_send_hook_for_testing(capture_datagram, &output);
        runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {.channel = channel,
                .peer = Ipv4Endpoint::loopback(19000),
                .peer_socket_id = 900,
                .initial_sequence = SequenceNumber {100},
                .flow_window_packets = 16,
                .origin = ConnectionRuntime::Clock::now(),
                .peer_idle_timeout_milliseconds = timeout_ms,
                .now_function = injected_now,
                .now_context = &now});
        const auto record = SocketRegistry::instance().find(handle);
        REQUIRE(record != nullptr);
        record->state = SRTS_CONNECTED;
        record->channel = channel;
        record->runtime = runtime;
        record->public_options.linger_enabled = false;
        REQUIRE(channel->register_connection(
            static_cast<std::uint32_t>(handle), runtime));
    }

    ~RetiringMember()
    {
        SocketRegistry::instance().close(handle);
    }

    auto expire()
    {
        now = static_cast<std::uint64_t>(timeout_ms) * 1000U + 1U;
        (void)runtime->poll();
        REQUIRE(runtime->broken());
        const auto deadline = runtime->idle_retirement_deadline();
        REQUIRE(deadline.has_value());
        return *deadline;
    }
};

} // namespace

TEST(compat_udp_retirement_releases_runtime_and_discards_late_controls)
{
    auto& registry = SocketRegistry::instance();
    registry.clear();
    RetiringMember member;
    REQUIRE_EQ(
        member.channel->socket.bind(Ipv4Endpoint::loopback(0)), Error::none);
    const auto endpoint = member.channel->socket.local_endpoint();
    REQUIRE(endpoint);
    const auto deadline = member.expire();
    const auto weak_runtime = std::weak_ptr {member.runtime};
    const auto weak_channel = std::weak_ptr {member.channel};
    registry.close_failed(member.handle);
    REQUIRE_EQ(registry.state(member.handle), SRTS_CLOSED);
    REQUIRE(registry.find(member.handle) == nullptr);
    member.runtime.reset();
    REQUIRE(weak_runtime.expired());
    member.channel.reset();
    REQUIRE(!weak_channel.expired());
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 1U);
    (void)take_datagrams(member.output);

    // The native endpoint is still reserved and can consume the old peer's
    // final control. With the route erased, it cannot answer or revive it.
    auto channel = weak_channel.lock();
    UdpSocket competitor;
    REQUIRE(competitor.bind(endpoint.endpoint) != Error::none);
    std::array<std::byte, packet_header_size + 4U> bytes {};
    const auto encoded = encode_reliability_action(
        {.kind = ReliabilityActionKind::shutdown}, {}, PacketTimestamp {0},
        static_cast<std::uint32_t>(member.handle), bytes);
    REQUIRE(encoded);
    bool supplied = false;
    auto receive = [&](std::span<std::byte> target) noexcept -> UdpIoResult {
        if (supplied)
            return {.error = Error::would_block};
        supplied = true;
        std::copy_n(bytes.begin(), encoded.bytes_written, target.begin());
        return {.bytes_transferred = encoded.bytes_written,
            .peer = Ipv4Endpoint::loopback(19000)};
    };
    (void)channel->run_once_for_testing(receive);
    REQUIRE(take_datagrams(member.output).empty());
    REQUIRE_EQ(registry.state(member.handle), SRTS_CLOSED);
    channel.reset();
    (void)service_deferred_closes(deadline - std::chrono::microseconds {1});
    REQUIRE(!weak_channel.expired());
    (void)service_deferred_closes(deadline);
    REQUIRE(weak_channel.expired());
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 0U);
    REQUIRE_EQ(competitor.bind(endpoint.endpoint), Error::none);
    registry.clear();
}

TEST(compat_udp_retirement_preserves_shared_routes_and_cleanup_is_immediate)
{
    auto& registry = SocketRegistry::instance();
    registry.clear();
    RetiringMember failed;
    RetiringMember healthy {20'000, failed.channel};
    const auto deadline = failed.expire();
    registry.close_failed(failed.handle);
    failed.runtime.reset();
    (void)take_datagrams(healthy.output);
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 1U);
    std::array<std::byte, packet_header_size + 4U> bytes {};
    const auto encoded = encode_reliability_action(
        {.kind = ReliabilityActionKind::shutdown}, {}, PacketTimestamp {0},
        static_cast<std::uint32_t>(failed.handle), bytes);
    REQUIRE(encoded);
    bool supplied = false;
    auto receive = [&](std::span<std::byte> target) noexcept -> UdpIoResult {
        if (supplied)
            return {.error = Error::would_block};
        supplied = true;
        std::copy_n(bytes.begin(), encoded.bytes_written, target.begin());
        return {.bytes_transferred = encoded.bytes_written,
            .peer = Ipv4Endpoint::loopback(19000)};
    };
    (void)healthy.channel->run_once_for_testing(receive);
    REQUIRE(!healthy.runtime->peer_closed());
    REQUIRE(take_datagrams(healthy.output).empty());
    (void)service_deferred_closes(deadline);
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 0U);
    REQUIRE(!healthy.runtime->broken());
    const std::array payload {std::byte {'x'}};
    REQUIRE_EQ(
        healthy.runtime->queue_message(payload, 0, false, false, -1).status,
        MessageIoStatus::success);
    (void)healthy.runtime->poll();
    REQUIRE(!take_datagrams(healthy.output).empty());

    (void)healthy.expire();
    registry.close_failed(healthy.handle);
    healthy.runtime.reset();
    const auto weak_channel = std::weak_ptr {healthy.channel};
    failed.channel.reset();
    healthy.channel.reset();
    REQUIRE(!weak_channel.expired());
    registry.clear();
    REQUIRE(weak_channel.expired());
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 0U);
}

TEST(compat_udp_retirement_has_capacity_and_time_bounds)
{
    auto& registry = SocketRegistry::instance();
    registry.clear();
    std::vector<std::weak_ptr<DatagramChannel>> channels;
    for (unsigned i = 0; i < 257; ++i) {
        RetiringMember member {60'000};
        const auto before = ConnectionRuntime::Clock::now();
        const auto deadline = member.expire();
        const auto after = ConnectionRuntime::Clock::now();
        REQUIRE(deadline >= before + std::chrono::seconds {30});
        REQUIRE(deadline <= after + std::chrono::seconds {30});
        channels.emplace_back(member.channel);
        registry.close_failed(member.handle);
    }
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 256U);
    REQUIRE(!channels.front().expired());
    REQUIRE(channels.back().expired());
    registry.clear();
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 0U);
    REQUIRE(
        std::all_of(channels.begin(), channels.end(), [](const auto& channel) {
            return channel.expired();
        }));

    // Application close and a hard failure get no extra port lifetime.
    for (const bool hard_failure : {false, true}) {
        RetiringMember member;
        if (hard_failure)
            member.runtime->mark_broken(1);
        else
            (void)member.expire();
        const auto weak_channel = std::weak_ptr {member.channel};
        if (hard_failure)
            registry.close_failed(member.handle);
        else
            registry.close(member.handle);
        member.runtime.reset();
        member.channel.reset();
        REQUIRE(weak_channel.expired());
        REQUIRE_EQ(retired_datagram_channels_for_testing(), 0U);
    }
    registry.clear();
}

TEST(compat_udp_retirement_coalesces_shared_channel_deadlines)
{
    auto& registry = SocketRegistry::instance();
    registry.clear();
    RetiringMember first;
    RetiringMember second {25'000, first.channel};
    const auto first_deadline = first.expire();
    registry.close_failed(first.handle);
    const auto second_deadline = second.expire();
    registry.close_failed(second.handle);
    REQUIRE_EQ(retired_datagram_channels_for_testing(), 1U);
    const auto weak_channel = std::weak_ptr {first.channel};
    first.runtime.reset();
    second.runtime.reset();
    first.channel.reset();
    second.channel.reset();
    (void)service_deferred_closes(first_deadline);
    REQUIRE(!weak_channel.expired());
    (void)service_deferred_closes(second_deadline);
    REQUIRE(weak_channel.expired());
    registry.clear();
}

TEST(compat_file_api_transfers_a_fragment_and_updates_offsets)
{
    TemporaryFiles files;
    const std::array<char, 10> source_bytes{
        'a', 'b', 'c', 'd', 'e',
        'f', 'g', 'h', 'i', 'j'};
    {
        std::ofstream source(
            files.source, std::ios::binary);
        source.write(
            source_bytes.data(),
            static_cast<std::streamsize>(
                source_bytes.size()));
        REQUIRE(source.good());
    }

    const auto sender_channel =
        std::make_shared<DatagramChannel>();
    const auto receiver_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(
        capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint{
        .address = {192, 0, 2, 51},
        .port = 17'001,
    };
    const Ipv4Endpoint receiver_endpoint{
        .address = {192, 0, 2, 52},
        .port = 17'002,
    };

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 2),
        Error::none);
    std::uint64_t sender_now = 100'000;
    std::uint64_t receiver_now = 100'000;
    const auto origin = ConnectionRuntime::Clock::now();
    const auto sender = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration{
            .channel = sender_channel,
            .peer = receiver_endpoint,
            .peer_socket_id = 520,
            .initial_sequence =
                SequenceNumber{SequenceNumber::mask - 1U},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .now_function = injected_now,
            .now_context = &sender_now,
        });
    const auto receiver = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration{
            .channel = receiver_channel,
            .peer = sender_endpoint,
            .peer_socket_id = 510,
            .initial_sequence =
                SequenceNumber{SequenceNumber::mask - 1U},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .now_function = injected_now,
            .now_context = &receiver_now,
        });

    SocketRecord sender_record;
    sender_record.state = SRTS_CONNECTED;
    sender_record.public_options.transmission_type =
        SRTT_FILE;
    sender_record.public_options.message_api = false;
    sender_record.public_options.tsbpd_mode = false;
    sender_record.runtime = sender;
    SocketRecord receiver_record;
    receiver_record.state = SRTS_CONNECTED;
    receiver_record.public_options.transmission_type =
        SRTT_FILE;
    receiver_record.public_options.message_api = false;
    receiver_record.public_options.tsbpd_mode = false;
    receiver_record.runtime = receiver;

    std::int64_t send_offset = 2;
    REQUIRE_EQ(send_file(
                   &sender_record,
                   files.source_api_path.c_str(),
                   &send_offset, 5, 3),
        5);
    REQUIRE_EQ(send_offset, 7);
    REQUIRE(!sender->wait_for_send_drain(
        std::chrono::milliseconds{0}));

    // File mode acknowledges on the 10 ms control cadence rather than once per
    // received packet, so the receiver must be polled across at least one
    // acknowledgement interval for the sender to see the cumulative ACK and
    // drain. Advancing 2 ms per iteration crosses the interval well before any
    // retransmission timeout.
    for (std::size_t iteration = 0; iteration < 8; ++iteration) {
        sender_now += 2'000;
        receiver_now += 2'000;
        (void)sender->poll();
        deliver(sender_output, *receiver, sender_endpoint);
        (void)receiver->poll();
        deliver(receiver_output, *sender, receiver_endpoint);
    }
    REQUIRE(sender->wait_for_send_drain(
        std::chrono::milliseconds{0}));

    std::int64_t receive_offset = 1;
    REQUIRE_EQ(receive_file(
                   &receiver_record,
                   files.destination_api_path.c_str(),
                   &receive_offset, 5, 2),
        5);
    REQUIRE_EQ(receive_offset, 6);

    std::ifstream destination(
        files.destination, std::ios::binary);
    const std::vector<char> received{
        std::istreambuf_iterator<char>{destination},
        std::istreambuf_iterator<char>{}};
    REQUIRE_EQ(received.size(), 6U);
    REQUIRE(std::equal(
        received.begin() + 1,
        received.end(),
        source_bytes.begin() + 2));
}

TEST(compat_file_api_reports_argument_mode_and_file_errors)
{
    TemporaryFiles files;
    {
        std::ofstream source(
            files.source, std::ios::binary);
        source << "abc";
    }

    std::int64_t offset = 0;
    REQUIRE_EQ(send_file(
                   nullptr, files.source_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE_EQ(send_file(
                   nullptr, nullptr,
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVPARAM);

    const auto channel =
        std::make_shared<DatagramChannel>();
    const auto runtime =
        std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration{
                .channel = channel,
                .peer = {
                    .address = {192, 0, 2, 61},
                    .port = 18'001,
                },
                .peer_socket_id = 610,
                .initial_sequence = SequenceNumber{10},
                .flow_window_packets = 256,
                .origin = ConnectionRuntime::Clock::now(),
            });
    SocketRecord record;
    record.state = SRTS_CONNECTED;
    record.runtime = runtime;

    REQUIRE_EQ(send_file(
                   &record, files.source_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVALBUFFERAPI);

    record.public_options.message_api = false;
    record.public_options.tsbpd_mode = false;
    REQUIRE_EQ(send_file(
                   &record, files.source_api_path.c_str(),
                   &offset, 0, 1),
        0);
    REQUIRE_EQ(receive_file(
                   &record, files.destination_api_path.c_str(),
                   &offset, 0, 1),
        0);
    REQUIRE_EQ(send_file(
                   &record, files.source_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr),
        SRT_EINVALBUFFERAPI);

    record.public_options.transmission_type = SRTT_FILE;
    offset = 4;
    REQUIRE_EQ(send_file(
                   &record, files.source_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVRDOFF);

    const auto missing_directory =
        files.destination / "missing" / "output";
    const auto missing_directory_api_path =
        missing_directory.string();
    offset = 0;
    REQUIRE_EQ(receive_file(
                   &record,
                   missing_directory_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EWRPERM);
}

TEST(compat_public_file_api_preserves_receive_paths_on_invalid_socket)
{
    TemporaryFiles files;
    {
        std::ofstream source(
            files.source, std::ios::binary);
        source << "abc";
    }

    std::int64_t offset = 0;
    REQUIRE_EQ(srt_sendfile(
                   SRT_INVALID_SOCK,
                   files.source_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);

    const auto missing_source =
        files.source / "missing";
    const auto missing_source_api_path =
        missing_source.string();
    REQUIRE_EQ(srt_sendfile(
                   SRT_INVALID_SOCK,
                   missing_source_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ERDPERM);

    REQUIRE_EQ(srt_recvfile(
                   SRT_INVALID_SOCK,
                   files.destination_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVSOCK);
    REQUIRE(!std::filesystem::exists(files.destination));
}

TEST(compat_recvfile_write_failure_signals_peer_error_to_the_sender)
{
    TemporaryFiles files;
    {
        std::ofstream source(files.source, std::ios::binary);
        source << "xy";
    }

    const auto sender_channel =
        std::make_shared<DatagramChannel>();
    const auto receiver_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(
        capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    const Ipv4Endpoint sender_endpoint{
        .address = {192, 0, 2, 71},
        .port = 19'001,
    };
    const Ipv4Endpoint receiver_endpoint{
        .address = {192, 0, 2, 72},
        .port = 19'002,
    };

    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 2),
        Error::none);
    std::uint64_t sender_now = 100'000;
    std::uint64_t receiver_now = 100'000;
    const auto origin = ConnectionRuntime::Clock::now();
    const auto sender = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration{
            .channel = sender_channel,
            .peer = receiver_endpoint,
            .peer_socket_id = 720,
            .initial_sequence = SequenceNumber{1'000},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .now_function = injected_now,
            .now_context = &sender_now,
        });
    const auto receiver = std::make_shared<ConnectionRuntime>(
        ConnectionRuntime::Configuration{
            .channel = receiver_channel,
            .peer = sender_endpoint,
            .peer_socket_id = 710,
            .initial_sequence = SequenceNumber{1'000},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .now_function = injected_now,
            .now_context = &receiver_now,
        });

    SocketRecord sender_record;
    sender_record.state = SRTS_CONNECTED;
    sender_record.public_options.transmission_type = SRTT_FILE;
    sender_record.public_options.message_api = false;
    sender_record.public_options.tsbpd_mode = false;
    sender_record.runtime = sender;
    SocketRecord receiver_record;
    receiver_record.state = SRTS_CONNECTED;
    receiver_record.public_options.transmission_type = SRTT_FILE;
    receiver_record.public_options.message_api = false;
    receiver_record.public_options.tsbpd_mode = false;
    receiver_record.runtime = receiver;

    const std::array<std::byte, 2> payload{
        std::byte{'x'}, std::byte{'y'}};
    REQUIRE_EQ(sender->queue_stream(
                   payload, false, -1).status,
        MessageIoStatus::success);
    (void)sender->poll();
    deliver(sender_output, *receiver, sender_endpoint);

    FailingWriteBuffer failed_buffer;
    std::ostream failed_output{&failed_buffer};
    std::int64_t receive_offset = 0;
    REQUIRE_EQ(receive_file_stream(
                   &receiver_record, failed_output,
                   &receive_offset, 2, 2),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EWRPERM);
    REQUIRE_EQ(receive_offset, 0);

    bool found_peer_error = false;
    for (const auto& datagram :
        take_datagrams(receiver_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        if (decoded.packet.kind == PacketKind::control
            && decoded.packet.control.type
                == ControlType::peer_error) {
            found_peer_error = true;
            REQUIRE_EQ(
                decoded.packet.control.type_specific,
                static_cast<std::uint32_t>(SRT_EFILE));
            REQUIRE_EQ(decoded.packet.payload.size(),
                sizeof(std::uint32_t));
            REQUIRE(std::all_of(
                decoded.packet.payload.begin(),
                decoded.packet.payload.end(),
                [](std::byte value) {
                    return value == std::byte{0};
                }));
        }
        sender->process_packet(
            decoded.packet, receiver_endpoint);
    }
    REQUIRE(found_peer_error);

    std::int64_t send_offset = 0;
    REQUIRE_EQ(send_file(
                   &sender_record,
                   files.source_api_path.c_str(),
                   &send_offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EPEERERR);
    REQUIRE_EQ(send_offset, 0);
}

TEST(compat_async_linger_closes_after_drain_or_deadline)
{
    auto& registry = SocketRegistry::instance();
    const Ipv4Endpoint sender_endpoint{
        .address = {192, 0, 2, 81},
        .port = 20'001,
    };
    const Ipv4Endpoint receiver_endpoint{
        .address = {192, 0, 2, 82},
        .port = 20'002,
    };
    SocketOptions options;
    REQUIRE_EQ(options.set(
                   SocketOption::transmission_type,
                   static_cast<std::int64_t>(
                       TransmissionType::file)),
        Error::none);
    REQUIRE_EQ(options.set(
                   SocketOption::maximum_payload_size, 2),
        Error::none);
    const auto origin = ConnectionRuntime::Clock::now();

    const auto sender_channel =
        std::make_shared<DatagramChannel>();
    const auto receiver_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams sender_output;
    CapturedDatagrams receiver_output;
    sender_channel->set_send_hook_for_testing(
        capture_datagram, &sender_output);
    receiver_channel->set_send_hook_for_testing(
        capture_datagram, &receiver_output);
    std::uint64_t sender_now = 100'000;
    std::uint64_t receiver_now = 100'000;
    const auto sender =
        std::make_shared<ConnectionRuntime>(ConnectionRuntime::Configuration {
            .channel = sender_channel,
            .peer = receiver_endpoint,
            .peer_socket_id = 820,
            .initial_sequence = SequenceNumber {2'000},
            .flow_window_packets = 256,
            .options = options,
            .origin = origin,
            .now_function = injected_now,
            .now_context = &sender_now,
        });
    ConnectionRuntime receiver {{
        .channel = receiver_channel,
        .peer = sender_endpoint,
        .peer_socket_id = 810,
        .initial_sequence = SequenceNumber {2'000},
        .flow_window_packets = 256,
        .options = options,
        .origin = origin,
        .now_function = injected_now,
        .now_context = &receiver_now,
    }};

    const SRTSOCKET drained_handle = registry.create();
    REQUIRE(drained_handle != SRT_INVALID_SOCK);
    const auto drained_record =
        registry.find(drained_handle);
    REQUIRE(drained_record != nullptr);
    {
        std::lock_guard lock(drained_record->mutex);
        drained_record->state = SRTS_CONNECTED;
        drained_record->channel = sender_channel;
        drained_record->runtime = sender;
        drained_record->public_options.transmission_type =
            SRTT_FILE;
        drained_record->public_options.send_synchronous = false;
        drained_record->public_options.linger_enabled = true;
        drained_record->public_options.linger_seconds = 10;
        REQUIRE_EQ(drained_record->native_options.set_passphrase(
                       "synthetic-linger-secret"),
            Error::none);
    }
    REQUIRE(sender_channel->register_connection(
        static_cast<std::uint32_t>(drained_handle), sender));

    const std::array<std::byte, 2> payload{
        std::byte{'o'}, std::byte{'k'}};
    REQUIRE_EQ(sender->queue_stream(
                   payload, false, -1).status,
        MessageIoStatus::success);
    (void)sender->poll();
    deliver(sender_output, receiver, sender_endpoint);
    // File mode acknowledges on the 10 ms cadence, so advance one interval and
    // poll the receiver to produce the cumulative ACK that lets the lingering
    // sender drain and close.
    receiver_now += 11'000;
    (void)receiver.poll();

    registry.close(drained_handle);
    REQUIRE_EQ(registry.state(drained_handle), SRTS_CLOSING);
    REQUIRE(registry.find(drained_handle) == drained_record);
    constexpr char replacement_secret[] = "synthetic-late-secret";
    REQUIRE_EQ(
        srt_setsockflag(drained_handle, SRTO_PASSPHRASE, replacement_secret,
            static_cast<int>(sizeof(replacement_secret) - 1U)),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_ESCLOSED);
    {
        std::lock_guard lock(drained_record->mutex);
        REQUIRE(drained_record->native_options.passphrase().empty());
    }
    deliver(receiver_output, *sender, receiver_endpoint);
    (void)service_deferred_closes(
        std::chrono::steady_clock::now());
    REQUIRE_EQ(registry.state(drained_handle), SRTS_CLOSED);
    REQUIRE(registry.find(drained_handle) == nullptr);

    bool found_shutdown = false;
    for (const auto& datagram :
        take_datagrams(sender_output)) {
        const auto decoded = decode_packet(datagram);
        REQUIRE(decoded);
        found_shutdown = found_shutdown
            || (decoded.packet.kind == PacketKind::control
                && decoded.packet.control.type
                    == ControlType::shutdown);
    }
    REQUIRE(found_shutdown);

    const auto timeout_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams timeout_output;
    timeout_channel->set_send_hook_for_testing(
        capture_datagram, &timeout_output);
    const auto timeout_runtime =
        std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration{
                .channel = timeout_channel,
                .peer = receiver_endpoint,
                .peer_socket_id = 830,
                .initial_sequence = SequenceNumber{3'000},
                .flow_window_packets = 256,
                .options = options,
                .origin = origin,
            });
    const SRTSOCKET timeout_handle = registry.create();
    REQUIRE(timeout_handle != SRT_INVALID_SOCK);
    const auto timeout_record =
        registry.find(timeout_handle);
    REQUIRE(timeout_record != nullptr);
    {
        std::lock_guard lock(timeout_record->mutex);
        timeout_record->state = SRTS_CONNECTED;
        timeout_record->channel = timeout_channel;
        timeout_record->runtime = timeout_runtime;
        timeout_record->public_options.transmission_type =
            SRTT_FILE;
        timeout_record->public_options.send_synchronous = false;
        timeout_record->public_options.linger_enabled = true;
        timeout_record->public_options.linger_seconds = 10;
    }
    REQUIRE(timeout_channel->register_connection(
        static_cast<std::uint32_t>(timeout_handle),
        timeout_runtime));
    REQUIRE_EQ(timeout_runtime->queue_stream(
                   payload, false, -1).status,
        MessageIoStatus::success);

    registry.close(timeout_handle);
    REQUIRE_EQ(registry.state(timeout_handle), SRTS_CLOSING);
    REQUIRE_EQ(service_deferred_closes(
                   std::chrono::steady_clock::now()
                       + std::chrono::seconds{11}),
        1U);
    REQUIRE_EQ(registry.state(timeout_handle), SRTS_CLOSED);

    const auto cleanup_channel =
        std::make_shared<DatagramChannel>();
    CapturedDatagrams cleanup_output;
    cleanup_channel->set_send_hook_for_testing(
        capture_datagram, &cleanup_output);
    const auto cleanup_runtime =
        std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration{
                .channel = cleanup_channel,
                .peer = receiver_endpoint,
                .peer_socket_id = 840,
                .initial_sequence = SequenceNumber{4'000},
                .flow_window_packets = 256,
                .options = options,
                .origin = origin,
            });
    const SRTSOCKET cleanup_handle = registry.create();
    REQUIRE(cleanup_handle != SRT_INVALID_SOCK);
    const auto cleanup_record =
        registry.find(cleanup_handle);
    REQUIRE(cleanup_record != nullptr);
    {
        std::lock_guard lock(cleanup_record->mutex);
        cleanup_record->state = SRTS_CONNECTED;
        cleanup_record->channel = cleanup_channel;
        cleanup_record->runtime = cleanup_runtime;
        cleanup_record->public_options.transmission_type =
            SRTT_FILE;
        cleanup_record->public_options.send_synchronous = false;
        cleanup_record->public_options.linger_enabled = true;
        cleanup_record->public_options.linger_seconds = 10;
    }
    REQUIRE(cleanup_channel->register_connection(
        static_cast<std::uint32_t>(cleanup_handle),
        cleanup_runtime));
    REQUIRE_EQ(cleanup_runtime->queue_stream(
                   payload, false, -1).status,
        MessageIoStatus::success);
    registry.close(cleanup_handle);
    REQUIRE_EQ(registry.state(cleanup_handle), SRTS_CLOSING);

    registry.clear();
    {
        std::lock_guard lock(cleanup_record->mutex);
        REQUIRE_EQ(cleanup_record->state, SRTS_CLOSED);
    }
    REQUIRE_EQ(registry.state(cleanup_handle), SRTS_NONEXIST);
}

TEST(compat_async_linger_bounds_count_and_payload_storage_and_releases_terminal)
{
    auto& registry = SocketRegistry::instance();
    registry.clear();
    struct Limits {
        ~Limits()
        {
            SocketRegistry::instance().clear();
            (void)set_deferred_close_limits_for_testing(
                256, 256U * 1024U * 1024U);
        }
    } reset;
    auto close_pending = [&](RetiringMember& member) {
        const auto record = registry.find(member.handle);
        REQUIRE(record != nullptr);
        record->public_options.send_synchronous = false;
        record->public_options.linger_enabled = true;
        record->public_options.linger_seconds = 3600;
        const std::array payload {std::byte {'x'}};
        REQUIRE_EQ(
            member.runtime->queue_message(payload, 0, false, false, -1).status,
            MessageIoStatus::success);
        registry.close(member.handle);
    };
    REQUIRE(set_deferred_close_limits_for_testing(1, 256U * 1024U * 1024U));
    RetiringMember first;
    close_pending(first);
    REQUIRE_EQ(registry.state(first.handle), SRTS_CLOSING);
    const auto charge = first.runtime->retained_payload_capacity();
    REQUIRE_EQ(deferred_close_usage_for_testing()[1], charge);
    RetiringMember excess;
    close_pending(excess);
    REQUIRE_EQ(registry.state(excess.handle), SRTS_CLOSED);
    REQUIRE_EQ(deferred_close_usage_for_testing()[0], 1U);
    first.runtime->mark_broken(0);
    (void)service_deferred_closes(std::chrono::steady_clock::now());
    REQUIRE_EQ(registry.state(first.handle), SRTS_CLOSED);
    REQUIRE_EQ(deferred_close_usage_for_testing()[1], 0U);
    REQUIRE(set_deferred_close_limits_for_testing(256, charge - 1U));
    RetiringMember oversized;
    close_pending(oversized);
    REQUIRE_EQ(registry.state(oversized.handle), SRTS_CLOSED);
    REQUIRE_EQ(deferred_close_usage_for_testing()[0], 0U);
    REQUIRE_EQ(deferred_close_usage_for_testing()[1], 0U);
    REQUIRE(set_deferred_close_limits_for_testing(256, 2U * charge - 1U));
    RetiringMember kept;
    RetiringMember overflow;
    close_pending(kept);
    close_pending(overflow);
    REQUIRE_EQ(registry.state(kept.handle), SRTS_CLOSING);
    REQUIRE_EQ(registry.state(overflow.handle), SRTS_CLOSED);
    REQUIRE_EQ(deferred_close_usage_for_testing()[1], charge);
    registry.clear();
    REQUIRE_EQ(deferred_close_usage_for_testing()[1], 0U);
}

TEST(compat_runtime_cleanup_bounds_deferred_live_linger)
{
    using namespace std::chrono_literals;
    auto& registry = SocketRegistry::instance();
    registry.clear();

    const Ipv4Endpoint peer_endpoint {
        .address = {192, 0, 2, 92},
        .port = 20'092,
    };
    const auto has_shutdown = [](CapturedDatagrams& captured) {
        const auto datagrams = take_datagrams(captured);
        return std::any_of(
            datagrams.begin(), datagrams.end(), [](const auto& datagram) {
                const auto decoded = decode_packet(datagram);
                return decoded && decoded.packet.kind == PacketKind::control
                    && decoded.packet.control.type == ControlType::shutdown;
            });
    };

    // 1. Live TSBPD non-blocking close followed immediately by srt_cleanup()
    //    must wait for the peer TSBPD playout window before emitting SHUTDOWN,
    //    without waiting the full linger timeout once drain completes.
    {
        REQUIRE_EQ(srt_startup(), 0);
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = peer_endpoint,
                .peer_socket_id = 920U,
                .initial_sequence = SequenceNumber {700},
                .flow_window_packets = 256,
                .negotiated_options = {.send_tsbpd = true,
                    .peer_receive_delay_milliseconds = 150U},
                .origin = ConnectionRuntime::Clock::now(),
            });
        const SRTSOCKET handle = registry.create();
        REQUIRE(handle != SRT_INVALID_SOCK);
        const auto record = registry.find(handle);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            record->state = SRTS_CONNECTED;
            record->channel = channel;
            record->runtime = runtime;
            record->public_options.transmission_type = SRTT_LIVE;
            record->public_options.send_synchronous = false;
            record->public_options.linger_enabled = true;
            record->public_options.linger_seconds = 3;
        }
        REQUIRE(channel->register_connection(
            static_cast<std::uint32_t>(handle), runtime));
        const std::array payload {
            std::byte {'t'}, std::byte {'a'}, std::byte {'i'}, std::byte {'l'}};
        REQUIRE_EQ(runtime->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
        (void)runtime->poll();
        REQUIRE(!take_datagrams(output).empty());

        std::array<std::byte, 4> ack_payload {};
        REQUIRE(encode_acknowledgement_payload(
            {.kind = AcknowledgementKind::lite,
                .next_sequence = SequenceNumber {701}},
            ack_payload));
        runtime->process_packet(
            {.kind = PacketKind::control,
                .control = {.type = ControlType::acknowledgement},
                .payload = ack_payload},
            peer_endpoint);
        REQUIRE(runtime->wait_for_send_drain(0ms));

        REQUIRE_EQ(srt_close(handle), 0);
        REQUIRE_EQ(registry.state(handle), SRTS_CLOSING);
        REQUIRE(!has_shutdown(output));

        const auto before = std::chrono::steady_clock::now();
        REQUIRE_EQ(srt_cleanup(), 0);
        const auto elapsed = std::chrono::steady_clock::now() - before;
        REQUIRE(elapsed >= 120ms);
        REQUIRE(elapsed < 2000ms);
        REQUIRE(has_shutdown(output));
        {
            std::lock_guard lock(record->mutex);
            REQUIRE_EQ(record->state, SRTS_CLOSED);
        }
        REQUIRE_EQ(deferred_close_usage_for_testing()[0], 0U);
        REQUIRE_EQ(deferred_close_usage_for_testing()[1], 0U);
    }

    // 2. A stalled Live close gets only the shared cleanup budget. A stalled
    //    File close gives final cleanup no reason to wait.
    for (const auto type : {SRTT_LIVE, SRTT_FILE}) {
        REQUIRE_EQ(srt_startup(), 0);
        SocketOptions options;
        REQUIRE_EQ(options.set(SocketOption::transmission_type,
                       static_cast<std::int64_t>(type == SRTT_LIVE
                               ? TransmissionType::live
                               : TransmissionType::file)),
            Error::none);
        const auto channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams output;
        channel->set_send_hook_for_testing(capture_datagram, &output);
        const auto runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = channel,
                .peer = peer_endpoint,
                .peer_socket_id = 921U,
                .initial_sequence = SequenceNumber {800},
                .flow_window_packets = 256,
                .options = options,
                .origin = ConnectionRuntime::Clock::now(),
            });
        const SRTSOCKET handle = registry.create();
        REQUIRE(handle != SRT_INVALID_SOCK);
        const auto record = registry.find(handle);
        REQUIRE(record != nullptr);
        {
            std::lock_guard lock(record->mutex);
            record->state = SRTS_CONNECTED;
            record->channel = channel;
            record->runtime = runtime;
            record->public_options.transmission_type = type;
            record->public_options.send_synchronous = false;
            record->public_options.linger_enabled = true;
            record->public_options.linger_seconds = 3;
        }
        REQUIRE(channel->register_connection(
            static_cast<std::uint32_t>(handle), runtime));
        const std::array payload {std::byte {'a'}, std::byte {'b'}};
        const auto queued = type == SRTT_LIVE
            ? runtime->queue_message(payload, 0, true, false, -1)
            : runtime->queue_stream(payload, false, -1);
        REQUIRE_EQ(queued.status, MessageIoStatus::success);

        REQUIRE_EQ(srt_close(handle), 0);
        REQUIRE_EQ(registry.state(handle), SRTS_CLOSING);

        const auto before = std::chrono::steady_clock::now();
        REQUIRE_EQ(srt_cleanup(), 0);
        const auto elapsed = std::chrono::steady_clock::now() - before;
        if (type == SRTT_LIVE) {
            REQUIRE(elapsed >= 400ms);
            REQUIRE(elapsed < 2000ms);
        } else {
            REQUIRE(elapsed < 400ms);
        }
        REQUIRE(has_shutdown(output));
        {
            std::lock_guard lock(record->mutex);
            REQUIRE_EQ(record->state, SRTS_CLOSED);
        }
        REQUIRE_EQ(deferred_close_usage_for_testing()[0], 0U);
        REQUIRE_EQ(deferred_close_usage_for_testing()[1], 0U);
    }

    // 3. Closing an unclosed same-process peer during srt_cleanup() wakes a
    //    lingering sender immediately via peer SHUTDOWN without stalling for
    //    the full linger window.
    {
        REQUIRE_EQ(srt_startup(), 0);
        const auto sender_channel = std::make_shared<DatagramChannel>();
        CapturedDatagrams sender_output;
        sender_channel->set_send_hook_for_testing(
            capture_datagram, &sender_output);
        const auto sender_runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = sender_channel,
                .peer = peer_endpoint,
                .peer_socket_id = 922U,
                .initial_sequence = SequenceNumber {900},
                .flow_window_packets = 256,
                .origin = ConnectionRuntime::Clock::now(),
            });

        struct ShutdownBridge {
            std::weak_ptr<ConnectionRuntime> target;
            Ipv4Endpoint source {};
        } bridge {sender_runtime, peer_endpoint};
        const auto peer_channel = std::make_shared<DatagramChannel>();
        peer_channel->set_send_hook_for_testing(
            [](std::span<const std::byte> bytes, Ipv4Endpoint,
                void* context) noexcept -> UdpIoResult {
                const auto* current =
                    static_cast<const ShutdownBridge*>(context);
                if (const auto target = current->target.lock()) {
                    if (const auto decoded = decode_packet(bytes)) {
                        target->process_packet(decoded.packet, current->source);
                    }
                }
                return {.bytes_transferred = bytes.size()};
            },
            &bridge);
        const auto peer_runtime = std::make_shared<ConnectionRuntime>(
            ConnectionRuntime::Configuration {
                .channel = peer_channel,
                .peer = Ipv4Endpoint {{192, 0, 2, 91}, 20'091},
                .peer_socket_id = 923U,
                .initial_sequence = SequenceNumber {900},
                .flow_window_packets = 256,
                .origin = ConnectionRuntime::Clock::now(),
            });

        const SRTSOCKET sender_handle = registry.create();
        const SRTSOCKET peer_handle = registry.create();
        REQUIRE(sender_handle != SRT_INVALID_SOCK);
        REQUIRE(peer_handle != SRT_INVALID_SOCK);
        const auto sender_record = registry.find(sender_handle);
        const auto peer_record = registry.find(peer_handle);
        REQUIRE(sender_record != nullptr && peer_record != nullptr);
        {
            std::lock_guard lock(sender_record->mutex);
            sender_record->state = SRTS_CONNECTED;
            sender_record->channel = sender_channel;
            sender_record->runtime = sender_runtime;
            sender_record->public_options.transmission_type = SRTT_LIVE;
            sender_record->public_options.send_synchronous = false;
            sender_record->public_options.linger_enabled = true;
            sender_record->public_options.linger_seconds = 5;
        }
        {
            std::lock_guard lock(peer_record->mutex);
            peer_record->state = SRTS_CONNECTED;
            peer_record->channel = peer_channel;
            peer_record->runtime = peer_runtime;
            peer_record->public_options.transmission_type = SRTT_LIVE;
        }
        REQUIRE(sender_channel->register_connection(
            static_cast<std::uint32_t>(sender_handle), sender_runtime));
        REQUIRE(peer_channel->register_connection(
            static_cast<std::uint32_t>(peer_handle), peer_runtime));

        const std::array payload {std::byte {'w'}, std::byte {'k'}};
        REQUIRE_EQ(
            sender_runtime->queue_message(payload, 0, true, false, -1).status,
            MessageIoStatus::success);
        REQUIRE_EQ(srt_close(sender_handle), 0);
        REQUIRE_EQ(registry.state(sender_handle), SRTS_CLOSING);

        const auto before = std::chrono::steady_clock::now();
        REQUIRE_EQ(srt_cleanup(), 0);
        const auto elapsed = std::chrono::steady_clock::now() - before;
        REQUIRE(elapsed < 400ms);
        {
            std::lock_guard lock(sender_record->mutex);
            REQUIRE_EQ(sender_record->state, SRTS_CLOSED);
        }
        {
            std::lock_guard lock(peer_record->mutex);
            REQUIRE_EQ(peer_record->state, SRTS_CLOSED);
        }
        REQUIRE_EQ(deferred_close_usage_for_testing()[0], 0U);
        REQUIRE_EQ(deferred_close_usage_for_testing()[1], 0U);
    }
}

#ifndef _WIN32
TEST(compat_file_destination_preserves_character_device_output)
{
    FileDestination destination;
    REQUIRE(destination.open("/dev/null"));
    REQUIRE(destination.truncate());
    const std::array payload {std::byte {'o'}, std::byte {'k'}};
    REQUIRE(destination.write(payload));
    REQUIRE(destination.flush());
#ifdef __linux__
    FileDestination full;
    REQUIRE(full.open("/dev/full"));
    REQUIRE(full.truncate());
    const bool accepted = full.write(payload);
    REQUIRE(!accepted || !full.flush());
#endif
}
#endif

TEST(compat_file_destination_retains_open_identity_and_defers_truncation)
{
    TemporaryFiles files;
    {
        std::ofstream output(files.destination, std::ios::binary);
        output << "original-suffix";
    }
    const auto contents = [](const std::filesystem::path& path) {
        std::ifstream input(path, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(input), {});
    };
    FileDestination destination;
    REQUIRE(destination.open(files.destination_api_path.c_str()));
    REQUIRE_EQ(contents(files.destination), "original-suffix");
    std::filesystem::rename(files.destination, files.source);
    {
        std::ofstream output(files.destination, std::ios::binary);
        output << "replacement";
    }
    REQUIRE(destination.truncate());
    const std::array payload {std::byte {'o'}, std::byte {'k'}};
    REQUIRE(destination.write(payload));
    REQUIRE(destination.flush());
    REQUIRE_EQ(contents(files.source), "ok");
    REQUIRE_EQ(contents(files.destination), "replacement");
}

#ifndef _WIN32
TEST(compat_file_destination_rejects_symlinks_without_modifying_target)
{
    TemporaryFiles files;
    {
        std::ofstream output(files.source, std::ios::binary);
        output << "preserved";
    }
    std::filesystem::create_symlink(files.source, files.destination);
    FileDestination destination;
    REQUIRE(!destination.open(files.destination_api_path.c_str()));
    std::ifstream input(files.source, std::ios::binary);
    REQUIRE_EQ(
        std::string(std::istreambuf_iterator<char>(input), {}), "preserved");
}
#endif

TEST(compat_recvfile_preserves_existing_data_before_delivery_and_outside_range)
{
    TemporaryFiles files;
    auto write_existing = [&] {
        std::ofstream output(files.destination, std::ios::binary);
        output << "prefix-SUFFIX";
    };
    auto contents = [&] {
        std::ifstream input(files.destination, std::ios::binary);
        return std::string(std::istreambuf_iterator<char>(input), {});
    };
    write_existing();
    std::int64_t offset = 0;
    REQUIRE_EQ(receive_file(
                   nullptr, files.destination_api_path.c_str(), &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(contents(), "prefix-SUFFIX");
    RetiringMember member;
    const auto record = SocketRegistry::instance().find(member.handle);
    REQUIRE_EQ(receive_file(record.get(), files.destination_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVALBUFFERAPI);
    REQUIRE_EQ(contents(), "prefix-SUFFIX");
    record->public_options.transmission_type = SRTT_FILE;
    record->public_options.message_api = false;
    record->public_options.tsbpd_mode = false;
    offset = -1;
    REQUIRE_EQ(receive_file(record.get(), files.destination_api_path.c_str(),
                   &offset, 1, 1),
        SRT_ERROR);
    REQUIRE_EQ(srt_getlasterror(nullptr), SRT_EINVWROFF);
    REQUIRE_EQ(contents(), "prefix-SUFFIX");
    offset = std::numeric_limits<std::int64_t>::max();
    REQUIRE_EQ(receive_file(record.get(), files.destination_api_path.c_str(),
                   &offset, 2, 1),
        SRT_ERROR);
    REQUIRE_EQ(contents(), "prefix-SUFFIX");
    // DATA insertion is independent of the message/stream receive API option.
    const std::array payload {std::byte {'x'}, std::byte {'y'}};
    PacketView packet;
    packet.kind = PacketKind::data;
    packet.data.sequence = SequenceNumber {100};
    packet.data.message_number = 1;
    packet.data.boundary = MessageBoundary::solo;
    packet.payload = payload;
    member.runtime->process_packet(packet, Ipv4Endpoint::loopback(19000));
    offset = 7;
    REQUIRE_EQ(receive_file(record.get(), files.destination_api_path.c_str(),
                   &offset, 2, 2),
        2);
    REQUIRE_EQ(offset, 9);
    REQUIRE_EQ(contents(), "prefix-xyFFIX");
    // Zero-offset replacement still truncates the old suffix after delivery.
    packet.data.sequence = SequenceNumber {101};
    packet.data.message_number = 2;
    member.runtime->process_packet(packet, Ipv4Endpoint::loopback(19000));
    offset = 0;
    REQUIRE_EQ(receive_file(record.get(), files.destination_api_path.c_str(),
                   &offset, 2, 2),
        2);
    REQUIRE_EQ(offset, 2);
    REQUIRE_EQ(contents(), "xy");
    // A terminal peer before the next payload cannot truncate the old file.
    member.runtime->mark_broken(0);
    offset = 0;
    REQUIRE_EQ(receive_file(record.get(), files.destination_api_path.c_str(),
                   &offset, 2, 2),
        SRT_ERROR);
    REQUIRE_EQ(offset, 0);
    REQUIRE_EQ(contents(), "xy");
}

TEST(
    compat_recvfile_drains_buffered_stream_after_peer_shutdown_and_file_cc_options)
{
    TemporaryFiles files;
    RetiringMember member;
    const auto record = SocketRegistry::instance().find(member.handle);
    REQUIRE(record != nullptr);
    // Configure stream FileCC without SRTO_TRANSTYPE == SRTT_FILE.
    record->public_options.transmission_type = SRTT_LIVE;
    record->public_options.message_api = false;
    record->public_options.tsbpd_mode = false;
    REQUIRE_EQ(record->native_options.set(SocketOption::congestion_controller,
                   static_cast<std::int64_t>(CongestionController::file)),
        Error::none);

    const std::array payload {
        std::byte {'a'}, std::byte {'b'}, std::byte {'c'}, std::byte {'d'}};
    PacketView data;
    data.kind = PacketKind::data;
    data.data.sequence = SequenceNumber {100};
    data.data.message_number = 1;
    data.data.boundary = MessageBoundary::solo;
    data.payload = payload;
    member.runtime->process_packet(data, Ipv4Endpoint::loopback(19000));

    PacketView shutdown;
    shutdown.kind = PacketKind::control;
    shutdown.control.type = ControlType::shutdown;
    shutdown.control.destination_socket_id = record->protocol_socket_id;
    const std::array<std::byte, 4> padding {};
    shutdown.payload = padding;
    member.runtime->process_packet(shutdown, Ipv4Endpoint::loopback(19000));

    // State refresh transitions SocketRecord::state to SRTS_BROKEN while
    // retaining runtime so buffered stream bytes can still drain to EOF.
    REQUIRE_EQ(srt_getsockstate(member.handle), SRTS_BROKEN);

    std::int64_t offset = 0;
    REQUIRE_EQ(srt_recvfile(member.handle, files.destination_api_path.c_str(),
                   &offset, 8, 4),
        4);
    REQUIRE_EQ(offset, 4);
    std::ifstream input(files.destination, std::ios::binary);
    REQUIRE_EQ(std::string(std::istreambuf_iterator<char>(input), {}), "abcd");

    // Clean peer shutdown after draining buffered bytes yields 0 (EOF).
    REQUIRE_EQ(srt_recvfile(member.handle, files.destination_api_path.c_str(),
                   &offset, 4, 4),
        0);
    REQUIRE_EQ(offset, 4);
}
