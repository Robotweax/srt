#include "test.hpp"

#include "compat/listener_handshake_router.hpp"
#include "compat/listener_admission_budget.hpp"

using namespace robotweax::srt;
using namespace robotweax::srt::compat;

namespace {

[[nodiscard]] StatelessListenerHandshakeRouter make_router()
{
    constexpr std::array<std::byte, 16> cookie_secret{
        std::byte{0x00},
        std::byte{0x01},
        std::byte{0x02},
        std::byte{0x03},
        std::byte{0x04},
        std::byte{0x05},
        std::byte{0x06},
        std::byte{0x07},
        std::byte{0x08},
        std::byte{0x09},
        std::byte{0x0a},
        std::byte{0x0b},
        std::byte{0x0c},
        std::byte{0x0d},
        std::byte{0x0e},
        std::byte{0x0f},
    };
    return StatelessListenerHandshakeRouter{{
        .listener_socket_id = 900U,
        .maximum_transmission_unit = 1'400U,
        .flow_window = 8'192U,
        .encryption_field = 3U,
        .cookie_secret = cookie_secret,
    }};
}

[[nodiscard]] HandshakeMessage induction(std::uint32_t socket_id = 100U,
                                         bool legacy = false)
{
    HandshakeMessage message;
    message.packet.version = handshake_version_4;
    message.packet.encryption_field = legacy ? 0U : 2U;
    message.packet.extension_field = legacy ? udt_datagram_socket_type : 0U;
    message.packet.initial_sequence = SequenceNumber{1'234U};
    message.packet.maximum_transmission_unit = 1'500U;
    message.packet.flow_window = 25'600U;
    message.packet.request = HandshakeRequest::induction;
    message.packet.socket_id = socket_id;
    return message;
}

[[nodiscard]] HandshakeMessage conclusion_from(const HandshakeMessage& request,
                                               std::uint32_t cookie,
                                               bool legacy = false)
{
    HandshakeMessage result = request;
    result.packet.version = legacy ? handshake_version_4 : handshake_version_5;
    result.packet.encryption_field = legacy ? 0U : 3U;
    result.packet.extension_field = legacy ? udt_datagram_socket_type : 1U;
    result.packet.request = HandshakeRequest::conclusion;
    result.packet.syn_cookie = cookie;
    if (!legacy) {
        result.has_handshake_extension = true;
    }
    return result;
}

[[nodiscard]] HandshakeMessage stream_induction(std::uint32_t socket_id = 100U)
{
    auto message = induction(socket_id, true);
    message.packet.extension_field = udt_stream_socket_type;
    return message;
}

} // namespace

TEST(listener_cookie_siphash_matches_the_standard_vectors)
{
    std::array<std::byte, 16> key{};
    std::array<std::byte, 15> message{};
    for (std::size_t index = 0; index < key.size(); ++index) {
        key[index] = static_cast<std::byte>(index);
    }
    for (std::size_t index = 0; index < message.size(); ++index) {
        message[index] = static_cast<std::byte>(index);
    }

    REQUIRE_EQ(detail::listener_cookie_siphash24(std::span<const std::byte>{}, key),
               0x726f'db47'dd0e'0e31ULL);
    REQUIRE_EQ(detail::listener_cookie_siphash24(message, key),
               0xa129'ca61'49be'45e5ULL);
}

TEST(rendezvous_cookie_siphash_depends_on_secret_key_and_endpoints)
{
    std::array<std::byte, 16> first_key {};
    std::array<std::byte, 16> second_key {};
    for (std::size_t index = 0; index < first_key.size(); ++index) {
        first_key[index] = static_cast<std::byte>(index + 1U);
        second_key[index] = static_cast<std::byte>(index + 17U);
    }
    const auto local = IpEndpoint::loopback(40'001U);
    const auto peer = IpEndpoint::loopback(40'002U);

    const std::uint32_t first =
        detail::rendezvous_cookie_siphash24(1234U, local, peer, 99U, first_key);
    const std::uint32_t repeated =
        detail::rendezvous_cookie_siphash24(1234U, local, peer, 99U, first_key);
    const std::uint32_t rekeyed = detail::rendezvous_cookie_siphash24(
        1234U, local, peer, 99U, second_key);
    const std::uint32_t other_peer = detail::rendezvous_cookie_siphash24(
        1234U, local, IpEndpoint::loopback(40'003U), 99U, first_key);
    const std::uint32_t other_window = detail::rendezvous_cookie_siphash24(
        1234U, local, peer, 100U, first_key);

    REQUIRE(first != 0U);
    REQUIRE_EQ(first, repeated);
    REQUIRE(rekeyed != 0U);
    REQUIRE(first != rekeyed);
    REQUIRE(first != other_peer);
    REQUIRE(first != other_window);
}

TEST(listener_handshake_router_selects_hsv5_without_connection_state)
{
    constexpr std::uint64_t window = 42U;
    const auto peer = IpEndpoint::loopback(9'000U);
    const auto request = induction();
    const auto routed = make_router().route(request, peer, window);

    REQUIRE_EQ(routed.kind, ListenerHandshakeRouteKind::send_induction_response);
    REQUIRE_EQ(routed.protocol, ListenerHandshakeProtocol::hsv5);
    REQUIRE_EQ(routed.response.packet.version, handshake_version_5);
    REQUIRE_EQ(routed.response.packet.extension_field, handshake_srt_magic);
    REQUIRE_EQ(routed.response.packet.socket_id, 900U);
    REQUIRE_EQ(routed.response.packet.initial_sequence,
               request.packet.initial_sequence);
    REQUIRE_EQ(routed.response.packet.maximum_transmission_unit, 1'400U);
    REQUIRE_EQ(routed.response.packet.flow_window, 8'192U);
    REQUIRE(routed.validated_cookie != 0U);

    const auto accepted = make_router().route(
        conclusion_from(request, routed.validated_cookie), peer, window);
    REQUIRE_EQ(accepted.kind, ListenerHandshakeRouteKind::admit_conclusion);
    REQUIRE_EQ(accepted.protocol, ListenerHandshakeProtocol::hsv5);
    REQUIRE_EQ(accepted.validated_cookie, routed.validated_cookie);
    REQUIRE_EQ(accepted.reconstructed_induction.packet.version, handshake_version_4);
    REQUIRE_EQ(accepted.reconstructed_induction.packet.extension_field, 0U);
    REQUIRE_EQ(accepted.reconstructed_induction.packet.request,
               HandshakeRequest::induction);
    REQUIRE_EQ(accepted.reconstructed_induction.packet.syn_cookie, 0U);
}

TEST(listener_handshake_router_prefers_hsv5_for_ambiguous_udt_dgram_discovery)
{
    constexpr std::uint64_t window = 9U;
    const auto peer = IpEndpoint::ipv6_loopback(9'001U, 7U);
    const auto request = induction(101U, true);
    const auto routed = make_router().route(request, peer, window);

    REQUIRE_EQ(routed.kind, ListenerHandshakeRouteKind::send_induction_response);
    REQUIRE_EQ(routed.protocol, ListenerHandshakeProtocol::hsv5);
    REQUIRE_EQ(routed.response.packet.version, handshake_version_5);
    REQUIRE_EQ(routed.response.packet.encryption_field, 3U);
    REQUIRE_EQ(routed.response.packet.extension_field, handshake_srt_magic);
    REQUIRE_EQ(routed.response.packet.initial_sequence,
               request.packet.initial_sequence);
    REQUIRE_EQ(routed.response.packet.maximum_transmission_unit,
               1'400U);
    REQUIRE_EQ(routed.response.packet.flow_window, 8'192U);

    // The response stays HSv5, as required by deployed Listener behaviour.
    // Its cookie remains sufficient to authenticate a subsequent legacy
    // conclusion, but that conclusion is rejected without admission.
    const auto legacy_rejected = make_router().route(
        conclusion_from(request, routed.validated_cookie, true), peer, window);
    REQUIRE_EQ(legacy_rejected.kind,
        ListenerHandshakeRouteKind::send_induction_response);
    REQUIRE_EQ(
        legacy_rejected.protocol, ListenerHandshakeProtocol::unsupported_hsv4);
    REQUIRE_EQ(legacy_rejected.response.packet.version, handshake_version_5);
    REQUIRE_EQ(
        static_cast<std::int32_t>(legacy_rejected.response.packet.request),
        1'008);
    REQUIRE_EQ(
        legacy_rejected.response.packet.syn_cookie, routed.validated_cookie);

    const auto modern_accepted = make_router().route(
        conclusion_from(request, routed.validated_cookie), peer, window);
    REQUIRE_EQ(modern_accepted.kind,
               ListenerHandshakeRouteKind::admit_conclusion);
    REQUIRE_EQ(modern_accepted.protocol, ListenerHandshakeProtocol::hsv5);
}

TEST(listener_handshake_router_drops_unambiguous_udt_stream_without_state)
{
    constexpr std::uint64_t window = 10U;
    const auto peer = IpEndpoint::loopback(9'012U);
    const auto request = stream_induction(102U);
    const auto routed = make_router().route(request, peer, window);

    REQUIRE_EQ(routed.kind, ListenerHandshakeRouteKind::ignore);
    REQUIRE_EQ(routed.protocol, ListenerHandshakeProtocol::invalid);
}

TEST(listener_handshake_router_cookie_is_bounded_and_context_bound)
{
    constexpr std::uint64_t window = 100U;
    const auto peer = IpEndpoint::loopback(9'002U);
    const auto request = induction();
    const auto response = make_router().route(request, peer, window);
    const auto conclusion = conclusion_from(request, response.validated_cookie);

    REQUIRE_EQ(make_router().route(conclusion, peer, window + 1U).kind,
               ListenerHandshakeRouteKind::admit_conclusion);
    REQUIRE_EQ(make_router().route(conclusion, peer, window + 2U).kind,
               ListenerHandshakeRouteKind::ignore);
    REQUIRE_EQ(
        make_router().route(conclusion, IpEndpoint::loopback(9'003U), window).kind,
        ListenerHandshakeRouteKind::ignore);

    auto changed_socket = conclusion;
    ++changed_socket.packet.socket_id;
    REQUIRE_EQ(make_router().route(changed_socket, peer, window).kind,
               ListenerHandshakeRouteKind::ignore);

    auto changed_mtu = conclusion;
    changed_mtu.packet.maximum_transmission_unit = 1'400U;
    REQUIRE_EQ(make_router().route(changed_mtu, peer, window).kind,
               ListenerHandshakeRouteKind::ignore);
    auto changed_window = conclusion;
    changed_window.packet.flow_window = 8'192U;
    REQUIRE_EQ(make_router().route(changed_window, peer, window).kind,
               ListenerHandshakeRouteKind::ignore);
}

// Observed with gosrt 0.11.0 as caller: INDUCTION carries initial sequence 0
// and CONCLUSION carries the caller's real initial sequence. The cookie proves
// that the caller receives at its endpoint; the sequence is not part of that
// proof and is taken from CONCLUSION.
TEST(listener_handshake_router_admits_initial_sequence_first_sent_in_conclusion)
{
    constexpr std::uint64_t window = 100U;
    const auto peer = IpEndpoint::loopback(9'004U);
    auto request = induction();
    request.packet.initial_sequence = SequenceNumber {0U};
    const auto response = make_router().route(request, peer, window);
    REQUIRE_EQ(
        response.kind, ListenerHandshakeRouteKind::send_induction_response);

    auto conclusion = conclusion_from(request, response.validated_cookie);
    conclusion.packet.initial_sequence = SequenceNumber {1'705'690'765U};
    const auto admitted = make_router().route(conclusion, peer, window);
    REQUIRE_EQ(admitted.kind, ListenerHandshakeRouteKind::admit_conclusion);
    REQUIRE_EQ(admitted.reconstructed_induction.packet.initial_sequence,
        conclusion.packet.initial_sequence);

    // The endpoint and the caller socket ID stay bound.
    REQUIRE_EQ(make_router()
                   .route(conclusion, IpEndpoint::loopback(9'005U), window)
                   .kind,
        ListenerHandshakeRouteKind::ignore);
    auto other_socket = conclusion;
    ++other_socket.packet.socket_id;
    REQUIRE_EQ(make_router().route(other_socket, peer, window).kind,
        ListenerHandshakeRouteKind::ignore);
}

TEST(listener_handshake_router_separates_protocol_cookie_domains)
{
    constexpr std::uint64_t window = 7U;
    const auto peer = IpEndpoint::loopback(9'004U);
    const auto modern = induction();
    const auto modern_response = make_router().route(modern, peer, window);
    const auto legacy = induction(100U, true);
    REQUIRE_EQ(
        make_router()
            .route(conclusion_from(legacy,
                                   modern_response.validated_cookie,
                                   true),
                   peer,
                   window)
            .kind,
        ListenerHandshakeRouteKind::ignore);
}

TEST(listener_handshake_router_handles_interleaved_candidates_statelessly)
{
    constexpr std::uint64_t window = 11U;
    const auto first_peer = IpEndpoint::loopback(9'010U);
    const auto second_peer = IpEndpoint::loopback(9'011U);
    const auto first_request = induction(110U);
    const auto second_request = induction(111U);
    const auto first_response = make_router().route(first_request, first_peer, window);
    const auto second_response
        = make_router().route(second_request, second_peer, window);

    REQUIRE_EQ(
        make_router()
            .route(conclusion_from(first_request, first_response.validated_cookie),
                   first_peer,
                   window)
            .kind,
        ListenerHandshakeRouteKind::admit_conclusion);
    REQUIRE_EQ(
        make_router()
            .route(conclusion_from(second_request, second_response.validated_cookie),
                   second_peer,
                   window)
            .kind,
        ListenerHandshakeRouteKind::admit_conclusion);
}

TEST(listener_handshake_router_rejects_malformed_or_extended_discovery)
{
    const auto peer = IpEndpoint::loopback(9'005U);
    auto malformed = induction();
    malformed.packet.extension_field = 99U;
    REQUIRE_EQ(make_router().route(malformed, peer, 1U).kind,
               ListenerHandshakeRouteKind::ignore);

    malformed = induction();
    malformed.has_unknown_extension = true;
    REQUIRE_EQ(make_router().route(malformed, peer, 1U).kind,
               ListenerHandshakeRouteKind::ignore);

    malformed = induction(100U, true);
    malformed.packet.encryption_field = 1U;
    REQUIRE_EQ(make_router().route(malformed, peer, 1U).kind,
               ListenerHandshakeRouteKind::ignore);

    malformed = induction();
    malformed.packet.syn_cookie = 1U;
    REQUIRE_EQ(make_router().route(malformed, peer, 1U).kind,
               ListenerHandshakeRouteKind::ignore);

    malformed = induction();
    malformed.packet.maximum_transmission_unit = 75U;
    REQUIRE_EQ(make_router().route(malformed, peer, 1U).kind,
               ListenerHandshakeRouteKind::ignore);

    malformed = induction();
    malformed.packet.flow_window = 0U;
    REQUIRE_EQ(make_router().route(malformed, peer, 1U).kind,
               ListenerHandshakeRouteKind::ignore);
}

TEST(caller_induction_response_classifier_is_fail_closed)
{
    auto response = induction();
    response.packet.version = handshake_version_5;
    response.packet.extension_field = handshake_srt_magic;
    response.packet.syn_cookie = 1U;
    response.packet.socket_id = 200U;
    REQUIRE_EQ(classify_caller_induction_response(response),
               ListenerHandshakeProtocol::hsv5);

    response.has_unknown_extension = true;
    REQUIRE_EQ(classify_caller_induction_response(response),
               ListenerHandshakeProtocol::invalid);

    response = induction(200U, true);
    response.packet.syn_cookie = 1U;
    REQUIRE_EQ(classify_caller_induction_response(response),
        ListenerHandshakeProtocol::unsupported_hsv4);

    response.has_unknown_extension = true;
    REQUIRE_EQ(classify_caller_induction_response(response),
               ListenerHandshakeProtocol::invalid);

    response = induction(200U, true);
    response.packet.extension_field = 0U;
    response.packet.syn_cookie = 1U;
    REQUIRE_EQ(classify_caller_induction_response(response),
        ListenerHandshakeProtocol::unsupported_hsv4);

    response.has_unknown_extension = true;
    REQUIRE_EQ(classify_caller_induction_response(response),
               ListenerHandshakeProtocol::invalid);

    response.has_unknown_extension = false;
    response.packet.extension_field = udt_stream_socket_type;
    REQUIRE_EQ(classify_caller_induction_response(response),
        ListenerHandshakeProtocol::unsupported_hsv4);

    response.packet.extension_field = 0U;
    response.packet.encryption_field = 1U;
    REQUIRE_EQ(classify_caller_induction_response(response),
               ListenerHandshakeProtocol::invalid);

    response = induction();
    response.packet.version = handshake_version_5;
    response.packet.extension_field = 0U;
    response.packet.syn_cookie = 1U;
    REQUIRE_EQ(classify_caller_induction_response(response),
               ListenerHandshakeProtocol::invalid);
}

TEST(listener_crypto_budget_bounds_sources_and_refills)
{
    ListenerAdmissionBudget budget;
    const auto now = ListenerAdmissionBudget::Clock::time_point {};
    auto peer = IpEndpoint::loopback(1);
    for (unsigned i = 0; i < ListenerAdmissionBudget::source_burst; ++i) {
        peer.port = static_cast<std::uint16_t>(i + 1);
        REQUIRE(budget.admit(peer, now));
    }
    REQUIRE(!budget.admit(peer, now));
    REQUIRE(!budget.admit(peer, now - std::chrono::seconds {1}));
    auto mapped = IpEndpoint::ipv6_any();
    mapped.address[10] = mapped.address[11] = 255;
    mapped.address[12] = 127;
    mapped.address[15] = 1;
    REQUIRE(!budget.admit(mapped, now));
    const auto later = now + std::chrono::seconds {1};
    for (unsigned i = 0; i < ListenerAdmissionBudget::source_per_second; ++i)
        REQUIRE(budget.admit(peer, later));
    REQUIRE(!budget.admit(peer, later));
    peer.address[3] = 2;
    REQUIRE(budget.admit(peer, later));
}

TEST(listener_crypto_budget_bounds_distributed_and_repeated_work)
{
    ListenerAdmissionBudget budget;
    const auto now = ListenerAdmissionBudget::Clock::time_point {};
    auto peer = IpEndpoint::loopback();
    for (unsigned i = 0; i < ListenerAdmissionBudget::global_burst; ++i) {
        peer.address[3] = static_cast<std::uint8_t>(i);
        REQUIRE(budget.admit(peer, now));
    }
    peer.address[2] = 1;
    REQUIRE(!budget.admit(peer, now));
    // A full table cannot evict indebted sources to grant fresh bursts.
    REQUIRE(!budget.admit(peer, now + std::chrono::seconds {1}));
    REQUIRE(budget.admit(peer, now + std::chrono::seconds {2}));
    for (unsigned i = 1; i < ListenerAdmissionBudget::source_burst; ++i)
        REQUIRE(budget.admit(peer, now + std::chrono::seconds {2}));
    REQUIRE(!budget.admit(peer, now + std::chrono::seconds {2}));
}

TEST(listener_crypto_budget_groups_ipv6_addresses_by_64_prefix)
{
    ListenerAdmissionBudget budget;
    const auto now = ListenerAdmissionBudget::Clock::time_point {};
    auto same_prefix = IpEndpoint::ipv6_any(5000);
    same_prefix.address = {
        0x20,
        0x01,
        0x0d,
        0xb8,
        0x00,
        0x01,
        0x00,
        0x02,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x00,
        0x01,
    };
    for (unsigned i = 0; i < ListenerAdmissionBudget::source_burst; ++i) {
        same_prefix.address[15] = static_cast<std::uint8_t>(i + 1U);
        same_prefix.port = static_cast<std::uint16_t>(5000U + i);
        REQUIRE(budget.admit(same_prefix, now));
    }
    same_prefix.address[8] = 0xde;
    same_prefix.address[15] = 0xff;
    REQUIRE(!budget.admit(same_prefix, now));

    auto distinct_prefix = same_prefix;
    distinct_prefix.address[7] = 0x03;
    REQUIRE(budget.admit(distinct_prefix, now));
}
