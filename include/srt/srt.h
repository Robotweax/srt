/* SPDX-License-Identifier: MIT */

#ifndef ROBOTWEAX_SRT_COMPAT_SRT_H
#define ROBOTWEAX_SRT_COMPAT_SRT_H

#include "srt/logging_api.h"
#include "srt/version.h"

#include <stddef.h>
#include <stdint.h>

#if !defined(__cplusplus)
#  include <stdbool.h>
#endif

#if defined(_WIN32)
#  if !defined(NOMINMAX)
#    define NOMINMAX
#  endif
#  if !defined(WIN32_LEAN_AND_MEAN)
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <winsock2.h>
#  include <ws2tcpip.h>
#else
#  include <sys/socket.h>
#  include <netinet/in.h>
#endif

#define SRT_VERSION_FEAT_HSv5 0x010300

#ifndef SRT_API
#  if defined(_WIN32)
#    if defined(SRT_DYNAMIC)
#      if defined(SRT_EXPORTS)
#        define SRT_API __declspec(dllexport)
#      else
#        define SRT_API __declspec(dllimport)
#      endif
#    else
#      define SRT_API
#    endif
#  elif defined(__GNUC__) || defined(__clang__)
#    define SRT_API __attribute__((visibility("default")))
#  else
#    define SRT_API
#  endif
#endif

#if defined(__cplusplus)
extern "C" {
#endif

typedef int32_t SRTSOCKET;

#if defined(_WIN32)
typedef SOCKET SYSSOCKET;
static const SYSSOCKET SYSSOCKET_INVALID = INVALID_SOCKET;
#else
typedef int SYSSOCKET;
static const int SYSSOCKET_INVALID = -1;
#endif
typedef SYSSOCKET UDPSOCKET;

static const int32_t SRTGROUP_MASK = (1 << 30);
static const SRTSOCKET SRT_INVALID_SOCK = -1;
static const int SRT_ERROR = -1;

typedef enum SRT_SOCKSTATUS {
    SRTS_INIT = 1,
    SRTS_OPENED,
    SRTS_LISTENING,
    SRTS_CONNECTING,
    SRTS_CONNECTED,
    SRTS_BROKEN,
    SRTS_CLOSING,
    SRTS_CLOSED,
    SRTS_NONEXIST
} SRT_SOCKSTATUS;

/*
 * Numeric values are part of the public ABI.  Options whose protocol feature
 * is not implemented remain declared so callers can detect a defined
 * SRT_EINVOP result instead of relying on private Robotweax identifiers.
 */
typedef enum SRT_SOCKOPT {
    SRTO_MSS = 0,
    SRTO_SNDSYN = 1,
    SRTO_RCVSYN = 2,
    SRTO_ISN = 3,
    SRTO_FC = 4,
    SRTO_SNDBUF = 5,
    SRTO_RCVBUF = 6,
    SRTO_LINGER = 7,
    SRTO_UDP_SNDBUF = 8,
    SRTO_UDP_RCVBUF = 9,
    SRTO_RENDEZVOUS = 12,
    SRTO_SNDTIMEO = 13,
    SRTO_RCVTIMEO = 14,
    SRTO_REUSEADDR = 15,
    SRTO_MAXBW = 16,
    SRTO_STATE = 17,
    SRTO_EVENT = 18,
    SRTO_SNDDATA = 19,
    SRTO_RCVDATA = 20,
    SRTO_SENDER = 21,
    SRTO_TSBPDMODE = 22,
    SRTO_LATENCY = 23,
    SRTO_INPUTBW = 24,
    SRTO_OHEADBW = 25,
    SRTO_PASSPHRASE = 26,
    SRTO_PBKEYLEN = 27,
    SRTO_KMSTATE = 28,
    SRTO_IPTTL = 29,
    SRTO_IPTOS = 30,
    SRTO_TLPKTDROP = 31,
    SRTO_SNDDROPDELAY = 32,
    SRTO_NAKREPORT = 33,
    SRTO_VERSION = 34,
    SRTO_PEERVERSION = 35,
    SRTO_CONNTIMEO = 36,
    SRTO_DRIFTTRACER = 37,
    SRTO_MININPUTBW = 38,
    SRTO_SNDKMSTATE = 40,
    SRTO_RCVKMSTATE = 41,
    SRTO_LOSSMAXTTL = 42,
    SRTO_RCVLATENCY = 43,
    SRTO_PEERLATENCY = 44,
    SRTO_MINVERSION = 45,
    SRTO_STREAMID = 46,
    SRTO_CONGESTION = 47,
    SRTO_MESSAGEAPI = 48,
    SRTO_PAYLOADSIZE = 49,
    SRTO_TRANSTYPE = 50,
    SRTO_KMREFRESHRATE = 51,
    SRTO_KMPREANNOUNCE = 52,
    SRTO_ENFORCEDENCRYPTION = 53,
    SRTO_IPV6ONLY = 54,
    SRTO_PEERIDLETIMEO = 55,
    SRTO_BINDTODEVICE = 56,
    SRTO_GROUPCONNECT = 57,
    SRTO_GROUPMINSTABLETIMEO = 58,
    SRTO_GROUPTYPE = 59,
    SRTO_PACKETFILTER = 60,
    SRTO_RETRANSMITALGO = 61,
    /** Local library release as int32_t; read-only, not a peer/wire version.
     * Requires a valid socket or group. Unsupported by older implementations.
     * This extension does not change SRTO_E_SIZE or compatibility options.
     */
    SRTO_ROBOTWEAX_VERSION = 0x01000001,
    /** Loaded library's crypto backend as int32_t; read-only and local.
     * Returns ROBOTWEAX_SRT_CRYPTO_BACKEND_OPENSSL, _BCRYPT, or _MBEDTLS.
     * Requires a valid socket or group, even when encryption is disabled.
     */
    SRTO_ROBOTWEAX_CRYPTO_BACKEND = 0x01000002,
    /** Explicit opt-in to session-authenticated key management (bool, default false).
     * Set before connect/listen on both peers. Requires a passphrase and
     * enforced encryption. Caller/Listener only; no legacy fallback.
     * False preserves the standard SRT wire protocol and option defaults.
     */
    SRTO_ROBOTWEAX_SESSIONAUTH = 0x01000003,
    /** Proposed remote group ID (int32_t), read-only during listen callback.
     * SRT_INVALID_SOCK for an ordinary connection. Never an authorization token.
     */
    SRTO_ROBOTWEAX_PEERGROUP = 0x01000004,
    /** Application security domain (uint64_t, nonzero), set only during a
     * group listen callback after authorizing the proposed group. Required
     * when a callback admits group connections; subsequent joins must match.
     * Local-only metadata: never transmitted or selected by the peer.
     */
    SRTO_ROBOTWEAX_GROUPDOMAIN = 0x01000005,
    /** Default-off, bilateral group path-label negotiation (bool, PRE).
     * Required on Caller group and Listener; no Caller fallback. A Listener
     * may admit either form with SRTO_ROBOTWEAX_PATHID_POLICY=IF_OFFERED.
     */
    SRTO_ROBOTWEAX_PATHID_REQUIRED = 0x01000006,
    /** Caller member label: 0 clears, 1-32 opaque bytes, PRE.
     * Endpoint configuration only for groups; never an authorization token.
     */
    SRTO_ROBOTWEAX_PATHID = 0x01000007,
    /** Bilateral monitoring-only standby RTT (bool, default false).
     * Set before connect/listen on both peers. Backup Live Message groups,
     * Caller/Listener with TSBPD only; enabled unsupported peers fail setup.
     * A Listener may admit either form with SRTO_ROBOTWEAX_STANDBYRTT_POLICY.
     * Does not affect standard RTT, reliability, liveness or group selection.
     */
    SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED = 0x01000008,
    /** Incoming HSREQ snapshot (ROBOTWEAX_SRT_PEER_HANDSHAKE_V1), read-only.
     * Available only during listen callback; otherwise metadata is zero.
     * Local option changes do not alter the peer's raw advertisements.
     * Socket-only; group handles and setters fail with SRT_EINVOP.
     */
    SRTO_ROBOTWEAX_PEER_HANDSHAKE = 0x01000009,
    /** Identity advertisement policy (int32_t, PRE, default OFF).
     * Supported for Robotweax-to-Robotweax HSv5 Caller/Listener and Rendezvous.
     * OFF/NAME/NAME_AND_RELEASE. Socket-only; listener children inherit policy.
     * No authentication or capability meaning; see docs/implementation-identity.md.
     */
    SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT = 0x0100000a,
    /** Self-reported peer label (ROBOTWEAX_SRT_PEER_IDENTITY_V1), read-only.
     * Admission callback and connected sockets; unavailable fields are zero.
     * Socket-only. Missing metadata always means unknown implementation.
     */
    SRTO_ROBOTWEAX_PEER_IDENTITY = 0x0100000b,
    // Experimental ACP1 prototype. PRE bool, default false; available only in
    // builds with ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_ACP1=ON. Requires explicit
    // SESSIONAUTH, passphrase and enforced encryption. Caller/Listener or
    // Rendezvous, or Broadcast/Backup Caller/Listener or Rendezvous groups. Policy
    // must be set before opening; endpoint overrides must match that policy.
    SRTO_ROBOTWEAX_ACP1_REQUIRED = 0x0100000c,
    // Read-only bool: true only after strict ACP1 handshake completion. For a
    // required group, at least one connected member and every connected member
    // must be ACTIVE. Pending/broken/closed members do not count.
    SRTO_ROBOTWEAX_ACP1_ACTIVE = 0x0100000d,
    /** Path-label policy (int32_t, PRE, default OFF): OFF, REQUIRED or
     * IF_OFFERED. REQUIRED equals SRTO_ROBOTWEAX_PATHID_REQUIRED=true.
     * IF_OFFERED is Listener-only: a labeled group member is negotiated as
     * REQUIRED, an unlabeled peer as OFF. Accepted sockets report the result.
     */
    SRTO_ROBOTWEAX_PATHID_POLICY = 0x0100000e,
    /** Standby RTT policy (int32_t, PRE, default OFF): OFF, REQUIRED or
     * IF_OFFERED. REQUIRED equals SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED=true.
     * IF_OFFERED is Listener-only: an offering peer is negotiated as
     * REQUIRED, any other peer as OFF. Accepted sockets report the result.
     */
    SRTO_ROBOTWEAX_STANDBYRTT_POLICY = 0x0100000f,
    /** Multicast dispatch admission key (char[], 1..512 bytes, no NUL
     * required). Valid only inside a listen callback whose proposed group
     * type is ROBOTWEAX_SRT_GTYPE_MULTICAST; setting it admits the Caller
     * into the dispatch group recorded under that key on this listener or
     * bond. Returning from the callback without it rejects the join. */
    SRTO_ROBOTWEAX_MULTICAST = 0x01000010,
    /** Listener, pre-bind/listen: sockaddr_in or sockaddr_in6 naming the UDP
     * multicast group and port the dispatch sender transmits to. Setting it
     * enables dispatch admission on the listener. Readable. */
    SRTO_ROBOTWEAX_MCAST_GROUP = 0x01000011,
    /** Pre-bind/listen on either side: sockaddr selecting the local
     * interface for multicast; IPv4 by address, IPv6 by sin6_scope_id. The
     * legacy Listener announces a hint; the Caller's own value wins. The
     * independent profile uses only receiver-local selection or OS default. */
    SRTO_ROBOTWEAX_MCAST_IFACE = 0x01000012,
    /** Listener, pre-listen: int32_t hop limit for multicast payload,
     * 0..255, default 1 (link-local). */
    SRTO_ROBOTWEAX_MCAST_TTL = 0x01000013,
    /** Dispatch sender group, POST: int32_t 0..16. Once this many distinct
     * receivers have requested a repeat of the same packet within a couple
     * of round trips, the packet is repeated once to the multicast group
     * instead of once more per receiver; later requests in that window are
     * answered by that repeat. 0 (default) keeps every repeat unicast. */
    SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD = 0x01000014,
    /** Dispatch group, read-only: ROBOTWEAX_SRT_MCAST_STATS_V1 for the
     * multicast path. A sender reports what left on it; a receiver reports
     * decoded multicast route observations and source rejections. */
    SRTO_ROBOTWEAX_MCAST_STATS = 0x01000015,
    /** Sender-local FEC parity policy, int32_t, PRE: ROBOTWEAX_SRT_FECPOLICY_ALWAYS
     * (default, every ready repair packet is sent) or
     * ROBOTWEAX_SRT_FECPOLICY_ARQFIRST ("ARQ-first FEC": send FEC parity only
     * while a retransmission could not arrive within the latency window;
     * otherwise rely on ARQ). ARQFIRST is accepted only with SRTT_LIVE, TSBPD
     * on, no rendezvous or group, and an enabled fec filter with arq:always
     * and rows >= 2 (matrix geometry); the filter string, handshake and wire
     * format are unchanged, so the peer needs nothing. Only a negotiated
     * 120 ms latency is qualified by evidence. */
    SRTO_ROBOTWEAX_FECPOLICY = 0x01000016,
    /** Sender tail loss probe, bool, PRE, default false: after the sender
     * goes idle with packets in flight, resend the last packet so the
     * receiver can detect a lost tail (TCP TLP, RFC 8985). Accepted only
     * together with SRTO_ROBOTWEAX_FECPOLICY = ARQFIRST. */
    SRTO_ROBOTWEAX_TAILPROBE = 0x01000017,
    /** PRE-bind bool, default false. Require bilateral fixed-source multicast
     * negotiation. IPv4 multicast Listener or single-endpoint receiver group.
     * Listener also requires MCAST_SOURCE and MCAST_GROUP. No automatic fallback. */
    SRTO_ROBOTWEAX_MCAST_INDEPENDENT = 0x01000018,
    /** Listener PRE-bind sockaddr_in: concrete multicast transmit source;
     * port zero selects an ephemeral port at listen. Readback after listen
     * returns the bound source. Requires MCAST_INDEPENDENT. */
    SRTO_ROBOTWEAX_MCAST_SOURCE = 0x01000019,
    /** Listener-local PRE-bind bool, default false: group-owned original
     * multicast emission. Requires MCAST_INDEPENDENT and positive MAXBW;
     * MAXBW includes IP/UDP overhead and is frozen after listen. Solo Live
     * messages only, at most 64 receivers. Unavailable receivers are detached
     * from group sending; inspect group data. No automatic fallback. The
     * fixed-source wire format and receiver configuration are unchanged. */
    SRTO_ROBOTWEAX_MCAST_COORDINATED = 0x0100001a,
    /** Experimental peer authentication, compiled only with
     * ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH; every option returns
     * SRT_EINVOP otherwise. PRE options. POLICY is OFF or REQUIRED, KEY is a
     * write-only 32-byte P-256 scalar, TRUSTED is one to sixteen 64-byte
     * public keys. See docs/peer-authentication.md. */
    SRTO_ROBOTWEAX_PEERAUTH_POLICY = 0x0100001d,
    SRTO_ROBOTWEAX_PEERAUTH_KEY = 0x0100001e,
    SRTO_ROBOTWEAX_PEERAUTH_TRUSTED = 0x0100001f,
    /** Claimed 32-byte key identifier, read-only during the listen callback;
     * this is not an authenticated identity. */
    SRTO_ROBOTWEAX_PEERAUTH_OFFERED = 0x01000020,
    /** Read-only on a connected socket: the 64-byte public key the peer
     * authenticated with. */
    SRTO_ROBOTWEAX_PEERAUTH_PEER = 0x01000021,
    /** PRE int32_t, 1..64 (default 2). Maximum concurrent pending peer-auth
     * listener setups per source IP (/32 IPv4, /64 IPv6). Available only when
     * built with ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH; returns
     * SRT_EINVOP otherwise. */
    SRTO_ROBOTWEAX_PEERAUTH_MAX_SETUP_PER_IP = 0x01000023,
    /** PRE int32_t, 0 (default) or 1. With 1 an encrypted caller/listener
     * connection uses the handshake key in both directions, as reference
     * libsrt does, and announces no separate transmit key. Use it for peers
     * that keep one key state per connection. Groups and Rendezvous are
     * unsupported. See docs/encryption.md. */
    SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY = 0x01000022,
    /* PRE int32_t optional MPEG-TS null deletion; OFF/REQUIRED/IF_OFFERED.
     * IF_OFFERED is listener-only; groups and Rendezvous are unsupported.
     * A non-OFF policy lowers the SRTO_PAYLOADSIZE ceiling by one byte and
     * reduces a larger value already set. A policy mismatch between the two
     * ends fails setup with SRT_REJ_ROGUE. */
    SRTO_ROBOTWEAX_NPD_POLICY = 0x0100001b,
    /* Read-only cumulative ROBOTWEAX_SRT_NPD_STATS_V1; no clear-on-read. */
    SRTO_ROBOTWEAX_NPD_STATS = 0x0100001c,
    /** PRE_BIND int32_t, 0 (default, OS default fragmentation behavior) or 1
     * (force Don't-Fragment on the native UDP socket: IP_PMTUDISC_DO /
     * IPV6_PMTUDISC_DO on Linux; IP_DONTFRAG / IPV6_DONTFRAG on BSD/macOS;
     * IP_DONTFRAGMENT / IPV6_DONTFRAG on Windows). Returns SRT_EINVOP if
     * unsupported on the platform or address family. Groups are unsupported. */
    SRTO_ROBOTWEAX_DONTFRAG = 0x01000024,
    /** Read-only cumulative ROBOTWEAX_SRT_PMTU_STATS_V1 snapshot; no
     * clear-on-read. Reports whether Don't-Fragment is active on the bound
     * UDP socket and counts datagrams refused with EMSGSIZE (WSAEMSGSIZE). */
    SRTO_ROBOTWEAX_PMTU_STATS = 0x01000025,
    /** PRE int32_t: fixed default ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK (0)
     * or explicit ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS (1). Available only
     * when built with ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH; returns
     * SRT_EINVOP otherwise. Validated at setup time in either setting order;
     * never inferred from passphrase presence. */
    SRTO_ROBOTWEAX_PEERAUTH_MODE = 0x01000026,
    /** Read-only uint32_t inside srt_listen_callback: caller's unauthenticated
     * M1 0x7f16 Flags claim. Available only when built with
     * ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH; returns SRT_EINVOP otherwise
     * or outside the listen callback. */
    SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS = 0x01000027,
    /** PRE bool (default false): opt-out of 0x7f05 ACP1 runtime-control
     * authentication for v0.4.0 peer-auth migration only. Requires HYBRID_PSK
     * and non-group socket; on listeners settable only on provisional children
     * with a single pinned key and never inherited. Returns SRT_EINVOP when
     * built without ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH. */
    SRTO_ROBOTWEAX_PEERAUTH_COMPAT_NO_ACP1 = 0x01000028,
    /** PRE int32_t, 1000..30000 ms (default 30000): caller-side pre-ACK commit
     * deadline for GROUP_BOUND (0x04) Broadcast/Backup peer-auth members.
     * Started upon completing M1..M3 and initial 0x7f05(KMREQ/KMRSP); expires
     * fail-closed if no valid authenticated commit Full ACK arrives first.
     * Returns SRT_EINVOP without ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH. */
    SRTO_ROBOTWEAX_GROUP_COMMIT_TIMEOUT = 0x01000029,
#ifdef ENABLE_AEAD_API_PREVIEW
    SRTO_CRYPTOMODE = 62,
#endif
#ifdef ENABLE_MAXREXMITBW
    SRTO_MAXREXMITBW = 63,
    SRTO_E_SIZE = 64
#elif defined(ENABLE_AEAD_API_PREVIEW)
    SRTO_E_SIZE = 63
#else
    SRTO_E_SIZE = 62
#endif
} SRT_SOCKOPT;

/* Incoming HSREQ flags: preserve unknown bits when inspecting flags. */
#define ROBOTWEAX_SRT_HSFLAG_TSBPD_SEND 0x00000001u
#define ROBOTWEAX_SRT_HSFLAG_TSBPD_RECEIVE 0x00000002u
#define ROBOTWEAX_SRT_HSFLAG_CRYPT 0x00000004u
#define ROBOTWEAX_SRT_HSFLAG_TLPKTDROP 0x00000008u
#define ROBOTWEAX_SRT_HSFLAG_NAKREPORT 0x00000010u
#define ROBOTWEAX_SRT_HSFLAG_RETRANSMIT 0x00000020u
#define ROBOTWEAX_SRT_HSFLAG_STREAM 0x00000040u
#define ROBOTWEAX_SRT_HSFLAG_PACKET_FILTER 0x00000080u
#define ROBOTWEAX_SRT_PEER_HANDSHAKE_VERSION 1u

#define ROBOTWEAX_SRT_NPD_STATS_VERSION 1u

/* Read-only cumulative NPD snapshot. abi_version=1; active is 0 or 1.
 * deleted_units counts units removed from successfully queued messages;
 * restored_units counts units in uniquely accepted source packets.
 * malformed_payloads counts rejected NPD payloads. No clear-on-read.
 */
typedef struct ROBOTWEAX_SRT_NpdStatsV1_ {
    uint32_t abi_version;
    uint32_t active;
    uint64_t deleted_units;
    uint64_t restored_units;
    uint64_t malformed_payloads;
} ROBOTWEAX_SRT_NPD_STATS_V1;

#define ROBOTWEAX_SRT_PMTU_STATS_VERSION 1u

/* Read-only cumulative path-MTU / oversize-send snapshot. abi_version=1;
 * dontfrag_active is 1 when forced Don't-Fragment is active on the bound UDP
 * socket and 0 otherwise. oversize_send_drops counts UDP datagrams refused by
 * the stack with EMSGSIZE (WSAEMSGSIZE) and treated as sent-and-lost without
 * breaking the connection. last_refused_bytes and last_system_error record the
 * most recent refused datagram size (UDP payload bytes) and OS error code
 * (0 when none). No clear-on-read.
 */
typedef struct ROBOTWEAX_SRT_PmtuStatsV1_ {
    uint32_t abi_version;
    uint32_t dontfrag_active;
    uint64_t oversize_send_drops;
    uint32_t last_refused_bytes;
    uint32_t last_system_error;
} ROBOTWEAX_SRT_PMTU_STATS_V1;

/** Copied by srt_getsockflag/SRTO_ROBOTWEAX_PEER_HANDSHAKE; no initialization
 * required. Supply at least sizeof(V1); success writes exactly sizeof(V1).
 * abi_version is always 1. available is 1 only for a decoded incoming HSREQ
 * during listen callback; otherwise all metadata fields are zero.
 * Observations precede final validation and are not negotiated guarantees.
 * Copy to retain beyond callback exit. Closed handles follow EINVSOCK rules.
 */
typedef struct ROBOTWEAX_SRT_PeerHandshakeV1_ {
    uint32_t abi_version;
    uint32_t available;
    uint32_t srt_version; /* Advertised software version, 0x00XXYYZZ. */
    uint32_t flags; /* Complete raw HSREQ word, including unknown bits. */
    uint32_t receiver_delay_milliseconds; /* Peer receive delay for our DATA. */
    uint32_t sender_delay_milliseconds; /* Minimum delay for our receiver. */
} ROBOTWEAX_SRT_PEER_HANDSHAKE_V1;

/* Values of SRTO_ROBOTWEAX_FECPOLICY. */
#define ROBOTWEAX_SRT_FECPOLICY_ALWAYS 0
#define ROBOTWEAX_SRT_FECPOLICY_ARQFIRST 1

/* Values of SRTO_ROBOTWEAX_PATHID_POLICY and SRTO_ROBOTWEAX_STANDBYRTT_POLICY. */
#define ROBOTWEAX_SRT_EXTENSION_OFF 0
#define ROBOTWEAX_SRT_EXTENSION_REQUIRED 1
#define ROBOTWEAX_SRT_EXTENSION_IF_OFFERED 2

/* Values of SRTO_ROBOTWEAX_PEERAUTH_MODE. */
#define ROBOTWEAX_SRT_PEERAUTH_MODE_HYBRID_PSK 0
#define ROBOTWEAX_SRT_PEERAUTH_MODE_PASSWORDLESS 1

/* Wire Flags bits returned by SRTO_ROBOTWEAX_PEERAUTH_OFFERED_FLAGS. */
#define ROBOTWEAX_SRT_PEERAUTH_FLAG_ACP1_CONTROLS 0x01u
#define ROBOTWEAX_SRT_PEERAUTH_FLAG_PASSWORDLESS 0x02u
#define ROBOTWEAX_SRT_PEERAUTH_FLAG_GROUP_BOUND 0x04u

#define ROBOTWEAX_SRT_IDENTITY_OFF 0
#define ROBOTWEAX_SRT_IDENTITY_NAME 1
#define ROBOTWEAX_SRT_IDENTITY_NAME_AND_RELEASE 2
#define ROBOTWEAX_SRT_PEER_IDENTITY_VERSION 1u
#define ROBOTWEAX_SRT_PEER_IDENTITY_NAME 0x01u
#define ROBOTWEAX_SRT_PEER_IDENTITY_RELEASE 0x02u

/** Value copy: success writes exactly sizeof(V1), including zeroed reserved
 * fields. Strings are NUL-terminated ASCII; lengths exclude the terminator.
 * abi_version is always 1; available_fields=0 means unknown. Release can be
 * withheld while name is available. No initialization required. Retained until
 * close after connection; closed/invalid handles follow EINVSOCK rules.
 * Received names/releases are diagnostic claims, never authorization evidence.
 */
typedef struct ROBOTWEAX_SRT_PeerIdentityV1_ {
    uint32_t abi_version;
    uint32_t available_fields;
    uint32_t name_length;
    uint32_t release_length;
    char name[33];
    char release[65];
    uint8_t padding[2];
    uint32_t reserved[4];
} ROBOTWEAX_SRT_PEER_IDENTITY_V1;

/* Values returned by SRTO_ROBOTWEAX_CRYPTO_BACKEND (not cipher modes). */
#define ROBOTWEAX_SRT_CRYPTO_BACKEND_OPENSSL 1
#define ROBOTWEAX_SRT_CRYPTO_BACKEND_BCRYPT 2
#define ROBOTWEAX_SRT_CRYPTO_BACKEND_MBEDTLS 3

typedef enum SRT_TRANSTYPE {
    SRTT_LIVE = 0,
    SRTT_FILE = 1,
    SRTT_INVALID = 2,
    /* Robotweax-only preset for the negotiated fec-sensor-v1 profile. */
    SRTT_SENSOR = 3,
    /* Robotweax-only reliable, ordered control-v1 Message profile. */
    SRTT_CONTROL = 4
} SRT_TRANSTYPE;

typedef enum SRT_KM_STATE {
    SRT_KM_S_UNSECURED = 0,
    SRT_KM_S_SECURING = 1,
    SRT_KM_S_SECURED = 2,
    SRT_KM_S_NOSECRET = 3,
    SRT_KM_S_BADSECRET = 4,
    SRT_KM_S_BADCRYPTOMODE = 5,
    SRT_KM_S_E_SIZE = 6
} SRT_KM_STATE;

typedef enum SRT_EPOLL_OPT {
    SRT_EPOLL_OPT_NONE = 0x0,
    SRT_EPOLL_IN = 0x1,
    SRT_EPOLL_OUT = 0x4,
    SRT_EPOLL_ERR = 0x8,
    SRT_EPOLL_CONNECT = SRT_EPOLL_OUT,
    SRT_EPOLL_ACCEPT = SRT_EPOLL_IN,
    SRT_EPOLL_UPDATE = 0x10,
    SRT_EPOLL_ET = (-2147483647 - 1)
} SRT_EPOLL_OPT;

typedef int32_t SRT_EPOLL_T;

#define SRT_EPOLL_EVENTTYPES \
    (SRT_EPOLL_IN | SRT_EPOLL_OUT | SRT_EPOLL_UPDATE | SRT_EPOLL_ERR)
#define SRT_EPOLL_ETONLY SRT_EPOLL_UPDATE

typedef enum SRT_EPOLL_FLAGS {
    SRT_EPOLL_ENABLE_EMPTY = 1,
    SRT_EPOLL_ENABLE_OUTPUTCHECK = 2
} SRT_EPOLL_FLAGS;

typedef struct SRT_EPOLL_EVENT_STR {
    SRTSOCKET fd;
    int events;
#if defined(__cplusplus)
    SRT_EPOLL_EVENT_STR(SRTSOCKET socket, int event_flags)
        : fd(socket), events(event_flags) {}
    SRT_EPOLL_EVENT_STR() : fd(-1), events(0) {}
#endif
} SRT_EPOLL_EVENT;

static const int SRT_LIVE_DEF_PLSIZE = 1316;
static const int SRT_LIVE_MAX_PLSIZE = 1456;
static const int SRT_LIVE_DEF_LATENCY_MS = 120;

/*
 * Field order and native alignment are part of the libsrt 1.5.x ABI.
 * Append-only compatibility mirrors Haivision's CBytePerfMon layout.
 */
struct CBytePerfMon {
    int64_t msTimeStamp;
    int64_t pktSentTotal;
    int64_t pktRecvTotal;
    int pktSndLossTotal;
    int pktRcvLossTotal;
    int pktRetransTotal;
    int pktSentACKTotal;
    int pktRecvACKTotal;
    int pktSentNAKTotal;
    int pktRecvNAKTotal;
    int64_t usSndDurationTotal;
    int pktSndDropTotal;
    int pktRcvDropTotal;
    int pktRcvUndecryptTotal;
    uint64_t byteSentTotal;
    uint64_t byteRecvTotal;
    uint64_t byteRcvLossTotal;
    uint64_t byteRetransTotal;
    uint64_t byteSndDropTotal;
    uint64_t byteRcvDropTotal;
    uint64_t byteRcvUndecryptTotal;

    int64_t pktSent;
    int64_t pktRecv;
    int pktSndLoss;
    int pktRcvLoss;
    int pktRetrans;
    int pktRcvRetrans;
    int pktSentACK;
    int pktRecvACK;
    int pktSentNAK;
    int pktRecvNAK;
    double mbpsSendRate;
    double mbpsRecvRate;
    int64_t usSndDuration;
    int pktReorderDistance;
    double pktRcvAvgBelatedTime;
    int64_t pktRcvBelated;
    int pktSndDrop;
    int pktRcvDrop;
    int pktRcvUndecrypt;
    uint64_t byteSent;
    uint64_t byteRecv;
    uint64_t byteRcvLoss;
    uint64_t byteRetrans;
    uint64_t byteSndDrop;
    uint64_t byteRcvDrop;
    uint64_t byteRcvUndecrypt;

    double usPktSndPeriod;
    int pktFlowWindow;
    int pktCongestionWindow;
    int pktFlightSize;
    double msRTT;
    double mbpsBandwidth;
    int byteAvailSndBuf;
    int byteAvailRcvBuf;
    double mbpsMaxBW;
    int byteMSS;

    int pktSndBuf;
    int byteSndBuf;
    int msSndBuf;
    int msSndTsbPdDelay;
    int pktRcvBuf;
    int byteRcvBuf;
    int msRcvBuf;
    int msRcvTsbPdDelay;

    int pktSndFilterExtraTotal;
    int pktRcvFilterExtraTotal;
    int pktRcvFilterSupplyTotal;
    int pktRcvFilterLossTotal;
    int pktSndFilterExtra;
    int pktRcvFilterExtra;
    int pktRcvFilterSupply;
    int pktRcvFilterLoss;
    int pktReorderTolerance;

    int64_t pktSentUniqueTotal;
    int64_t pktRecvUniqueTotal;
    uint64_t byteSentUniqueTotal;
    uint64_t byteRecvUniqueTotal;
    int64_t pktSentUnique;
    int64_t pktRecvUnique;
    uint64_t byteSentUnique;
    uint64_t byteRecvUnique;
};

typedef struct CBytePerfMon SRT_TRACEBSTATS;

/* Optional Robotweax extension; SRT_TRACEBSTATS remains unchanged. */
#define ROBOTWEAX_SRT_RTTDATA_VERSION 1u
#define ROBOTWEAX_SRT_RTT_OBSERVED 1u
#define ROBOTWEAX_SRT_RTT_LOCAL_ACKACK 2u
#define ROBOTWEAX_SRT_RTT_PEER_ESTIMATE 4u
#define ROBOTWEAX_SRT_RTT_SOURCE_NONE 0u
#define ROBOTWEAX_SRT_RTT_SOURCE_LOCAL_ACKACK 1u
#define ROBOTWEAX_SRT_RTT_SOURCE_PEER_ESTIMATE 2u
#define ROBOTWEAX_SRT_RTT_AGE_UNAVAILABLE UINT64_MAX

typedef struct ROBOTWEAX_SRT_RttDataV1_ {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t last_update_source;
    uint32_t smoothed_microseconds;
    uint32_t variation_microseconds;
    uint64_t local_ackack_age_microseconds;
    uint64_t peer_estimate_age_microseconds;
    uint32_t reserved[2];
} ROBOTWEAX_SRT_RTTDATA_V1;

/* Separate monitoring snapshot; the existing RTT V1 ABI/source is unchanged. */
#define ROBOTWEAX_SRT_STANDBY_RTT_VERSION 1u
#define ROBOTWEAX_SRT_STANDBY_RTT_NEGOTIATED 1u
#define ROBOTWEAX_SRT_STANDBY_RTT_ADMITTED 2u
#define ROBOTWEAX_SRT_STANDBY_RTT_OBSERVED 4u
#define ROBOTWEAX_SRT_STANDBY_RTT_FRESH 8u
#define ROBOTWEAX_SRT_STANDBY_RTT_TERMINAL 16u
#define ROBOTWEAX_SRT_STANDBY_RTT_NONE 0u
#define ROBOTWEAX_SRT_STANDBY_RTT_PENDING 1u
#define ROBOTWEAX_SRT_STANDBY_RTT_MEASURED 2u
#define ROBOTWEAX_SRT_STANDBY_RTT_TIMEOUT 3u
#define ROBOTWEAX_SRT_STANDBY_RTT_SEND_SKIPPED 4u
#define ROBOTWEAX_SRT_STANDBY_RTT_PAUSED 5u
#define ROBOTWEAX_SRT_STANDBY_RTT_ID_EXHAUSTED 6u
#define ROBOTWEAX_SRT_STANDBY_RTT_CAPACITY 7u

typedef struct ROBOTWEAX_SRT_StandbyRttDataV1_ {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t flags;
    uint32_t outcome;
    uint64_t rtt_microseconds;
    uint64_t age_microseconds;
    uint64_t samples;
    uint32_t reserved[2];
} ROBOTWEAX_SRT_STANDBY_RTTDATA_V1;

/* Optional observation of the local Backup sender; existing ABI is unchanged. */
#define ROBOTWEAX_SRT_GROUP_SEND_STATE_VERSION 1u
#define ROBOTWEAX_SRT_GROUP_SEND_UNSELECTED 0u
#define ROBOTWEAX_SRT_GROUP_SEND_SELECTED 1u
#define ROBOTWEAX_SRT_GROUP_SEND_AGE_UNAVAILABLE UINT64_MAX

typedef struct ROBOTWEAX_SRT_GroupSendStateV1_ {
    uint32_t struct_size;
    uint32_t abi_version;
    uint32_t state;
    uint32_t reserved0;
    SRTSOCKET active_member;
    SRTSOCKET probe_member;
    uint64_t group_generation;
    uint64_t active_generation;
    uint64_t probe_generation;
    uint64_t authority_revision;
    uint64_t active_age_microseconds;
    uint64_t probe_age_microseconds;
    uint32_t reserved[2];
} ROBOTWEAX_SRT_GROUP_SEND_STATE_V1;

enum CodeMajor {
    MJ_UNKNOWN = -1,
    MJ_SUCCESS = 0,
    MJ_SETUP = 1,
    MJ_CONNECTION = 2,
    MJ_SYSTEMRES = 3,
    MJ_FILESYSTEM = 4,
    MJ_NOTSUP = 5,
    MJ_AGAIN = 6,
    MJ_PEERERROR = 7
};

enum CodeMinor {
    MN_NONE = 0,
    MN_TIMEOUT = 1,
    MN_REJECTED = 2,
    MN_NORES = 3,
    MN_SECURITY = 4,
    MN_CLOSED = 5,
    MN_CONNLOST = 1,
    MN_NOCONN = 2,
    MN_THREAD = 1,
    MN_MEMORY = 2,
    MN_OBJECT = 3,
    MN_SEEKGFAIL = 1,
    MN_READFAIL = 2,
    MN_SEEKPFAIL = 3,
    MN_WRITEFAIL = 4,
    MN_ISBOUND = 1,
    MN_ISCONNECTED = 2,
    MN_INVAL = 3,
    MN_SIDINVAL = 4,
    MN_ISUNBOUND = 5,
    MN_NOLISTEN = 6,
    MN_ISRENDEZVOUS = 7,
    MN_ISRENDUNBOUND = 8,
    MN_INVALMSGAPI = 9,
    MN_INVALBUFFERAPI = 10,
    MN_BUSY = 11,
    MN_XSIZE = 12,
    MN_EIDINVAL = 13,
    MN_EEMPTY = 14,
    MN_BUSYPORT = 15,
    MN_WRAVAIL = 1,
    MN_RDAVAIL = 2,
    MN_XMTIMEOUT = 3,
    MN_CONGESTION = 4
};

typedef enum SRT_ERRNO {
    SRT_EUNKNOWN = -1,
    SRT_SUCCESS = 0,

    SRT_ECONNSETUP = 1000,
    SRT_ENOSERVER = 1001,
    SRT_ECONNREJ = 1002,
    SRT_ESOCKFAIL = 1003,
    SRT_ESECFAIL = 1004,
    SRT_ESCLOSED = 1005,

    SRT_ECONNFAIL = 2000,
    SRT_ECONNLOST = 2001,
    SRT_ENOCONN = 2002,

    SRT_ERESOURCE = 3000,
    SRT_ETHREAD = 3001,
    SRT_ENOBUF = 3002,
    SRT_ESYSOBJ = 3003,

    SRT_EFILE = 4000,
    SRT_EINVRDOFF = 4001,
    SRT_ERDPERM = 4002,
    SRT_EINVWROFF = 4003,
    SRT_EWRPERM = 4004,

    SRT_EINVOP = 5000,
    SRT_EBOUNDSOCK = 5001,
    SRT_ECONNSOCK = 5002,
    SRT_EINVPARAM = 5003,
    SRT_EINVSOCK = 5004,
    SRT_EUNBOUNDSOCK = 5005,
    SRT_ENOLISTEN = 5006,
    SRT_ERDVNOSERV = 5007,
    SRT_ERDVUNBOUND = 5008,
    SRT_EINVALMSGAPI = 5009,
    SRT_EINVALBUFFERAPI = 5010,
    SRT_EDUPLISTEN = 5011,
    SRT_ELARGEMSG = 5012,
    SRT_EINVPOLLID = 5013,
    SRT_EPOLLEMPTY = 5014,
    SRT_EBINDCONFLICT = 5015,

    SRT_EASYNCFAIL = 6000,
    SRT_EASYNCSND = 6001,
    SRT_EASYNCRCV = 6002,
    SRT_ETIMEOUT = 6003,
    SRT_ECONGEST = 6004,

    SRT_EPEERERR = 7000
} SRT_ERRNO;

typedef enum SRT_REJECT_REASON {
    SRT_REJ_UNKNOWN = 0,
    SRT_REJ_SYSTEM,
    SRT_REJ_PEER,
    SRT_REJ_RESOURCE,
    SRT_REJ_ROGUE,
    SRT_REJ_BACKLOG,
    SRT_REJ_IPE,
    SRT_REJ_CLOSE,
    SRT_REJ_VERSION,
    SRT_REJ_RDVCOOKIE,
    SRT_REJ_BADSECRET,
    SRT_REJ_UNSECURE,
    SRT_REJ_MESSAGEAPI,
    SRT_REJ_CONGESTION,
    SRT_REJ_FILTER,
    SRT_REJ_GROUP,
    SRT_REJ_TIMEOUT,
#ifdef ENABLE_AEAD_API_PREVIEW
    SRT_REJ_CRYPTO,
#endif
    SRT_REJ_E_SIZE
} SRT_REJECT_REASON;

#define SRT_REJ__SIZE SRT_REJ_E_SIZE
#define SRT_REJC_VALUE(code) (1000 * ((code) / 1000))
#define SRT_REJC_INTERNAL 0
#define SRT_REJC_PREDEFINED 1000
#define SRT_REJC_USERDEFINED 2000

/* Logger functional-area values are part of the v1.5.7 source API. */
#define SRT_LOGFA_GENERAL 0
#define SRT_LOGFA_SOCKMGMT 1
#define SRT_LOGFA_CONN 2
#define SRT_LOGFA_XTIMER 3
#define SRT_LOGFA_TSBPD 4
#define SRT_LOGFA_RSRC 5
#define SRT_LOGFA_HAICRYPT 6
#define SRT_LOGFA_CONGEST 7
#define SRT_LOGFA_PFILTER 8
#define SRT_LOGFA_APPLOG 10
#define SRT_LOGFA_API_CTRL 11
#define SRT_LOGFA_QUE_CTRL 13
#define SRT_LOGFA_EPOLL_UPD 16
#define SRT_LOGFA_API_RECV 21
#define SRT_LOGFA_BUF_RECV 22
#define SRT_LOGFA_QUE_RECV 23
#define SRT_LOGFA_CHN_RECV 24
#define SRT_LOGFA_GRP_RECV 25
#define SRT_LOGFA_API_SEND 31
#define SRT_LOGFA_BUF_SEND 32
#define SRT_LOGFA_QUE_SEND 33
#define SRT_LOGFA_CHN_SEND 34
#define SRT_LOGFA_GRP_SEND 35
#define SRT_LOGFA_INTERNAL 41
#define SRT_LOGFA_QUE_MGMT 43
#define SRT_LOGFA_CHN_MGMT 44
#define SRT_LOGFA_GRP_MGMT 45
#define SRT_LOGFA_EPOLL_API 46
#define SRT_LOGFA_LASTNONE 63

/*
 * Socket-group declarations mirror the public Haivision SRT v1.5.7 ABI.
 * The declarations and layouts remain exactly compatible while Robotweax
 * implements the control and data planes in independently testable slices.
 */
typedef enum SRT_GROUP_TYPE {
    SRT_GTYPE_UNDEFINED = 0,
    SRT_GTYPE_BROADCAST,
    SRT_GTYPE_BACKUP,
    SRT_GTYPE_E_END,
    /*
     * Robotweax multicast dispatch group. The value is the wire type the
     * published SRT draft reserves for multicast; Haivision libsrt v1.5.7
     * does not expose or implement it and rejects it with SRT_REJ_GROUP.
     * It is declared after SRT_GTYPE_E_END so every reference value and
     * SRT_GTYPE_E_END itself stay byte-identical; declaring it inside the
     * enum (rather than as a macro) keeps 4 inside the enum's value range,
     * which a plain cast of an out-of-range integer would not.
     *
     * A dispatch group has one sender on the Listener side and any number
     * of Caller receivers. Control traffic uses each Caller's unicast
     * connection; payload is sent once to a UDP multicast group announced
     * in the handshake. Experimental: see docs/connection-groups.md.
     */
    ROBOTWEAX_SRT_GTYPE_MULTICAST = 4
} SRT_GROUP_TYPE;

static const uint32_t SRT_GFLAG_SYNCONMSG = 1;

typedef enum SRT_MemberStatus {
    SRT_GST_PENDING = 0,
    SRT_GST_IDLE,
    SRT_GST_RUNNING,
    SRT_GST_BROKEN
} SRT_MEMBERSTATUS;

typedef struct SRT_SocketGroupData_ {
    SRTSOCKET id;
    struct sockaddr_storage peeraddr;
    SRT_SOCKSTATUS sockstate;
    uint16_t weight;
    SRT_MEMBERSTATUS memberstate;
    int result;
    int token;
} SRT_SOCKGROUPDATA;

/** Versioned metadata record; identifier bytes are caller-supplied and untrusted. */
typedef struct ROBOTWEAX_SRT_GroupPathDataV1_ {
    int32_t member_id;
    uint32_t flags;
    uint32_t identifier_length;
    uint8_t identifier[32];
} ROBOTWEAX_SRT_GROUP_PATHDATA_V1;
#define ROBOTWEAX_SRT_PATHID_LOCAL_OFFER 1U
#define ROBOTWEAX_SRT_PATHID_NEGOTIATED 2U

/**
 * Multicast dispatch counters, cumulative since the group was created.
 * Sender: packets and payload bytes sent on the multicast path (originals
 * and repeats), the repeats among them, unicast repeats skipped because a
 * multicast repeat already covered them, and the live receiver count.
 * Receiver: datagrams the multicast socket received, those dropped before
 * decoding because they did not carry the dispatch group ID from the
 * announced sender, and member_count 1 while connected. Unused fields are 0.
 */
typedef struct ROBOTWEAX_SRT_McastStatsV1_ {
    uint32_t abi_version;
    uint32_t member_count;
    uint64_t mcast_pkt_sent;
    uint64_t mcast_byte_sent;
    uint64_t mcast_pkt_rexmit;
    uint64_t unicast_rexmit_skipped;
    uint64_t mcast_pkt_received;
    uint64_t mcast_pkt_filtered;
} ROBOTWEAX_SRT_MCAST_STATS_V1;
#define ROBOTWEAX_SRT_MCAST_STATS_VERSION 1U

typedef struct SRT_SocketOptionObject SRT_SOCKOPT_CONFIG;

typedef struct SRT_GroupMemberConfig_ {
    SRTSOCKET id;
    struct sockaddr_storage srcaddr;
    struct sockaddr_storage peeraddr;
    uint16_t weight;
    SRT_SOCKOPT_CONFIG* config;
    int errorcode;
    int token;
} SRT_SOCKGROUPCONFIG;

typedef struct SRT_MsgCtrl_ {
    int flags;
    int msgttl;
    int inorder;
    int boundary;
    int64_t srctime;
    int32_t pktseq;
    int32_t msgno;
    SRT_SOCKGROUPDATA* grpdata;
    size_t grpdata_size;
} SRT_MSGCTRL;

static const int32_t SRT_SEQNO_NONE = -1;
static const int32_t SRT_MSGNO_NONE = -1;
static const int32_t SRT_MSGNO_CONTROL = 0;
static const int SRT_MSGTTL_INF = -1;

#define SRT_DEFAULT_SENDFILE_BLOCK 364000
#define SRT_DEFAULT_RECVFILE_BLOCK 7280000

#define SRT_SYNC_CLOCK_STDCXX_STEADY 0
#define SRT_SYNC_CLOCK_GETTIME_MONOTONIC 1
#define SRT_SYNC_CLOCK_WINQPC 2
#define SRT_SYNC_CLOCK_MACH_ABSTIME 3
#define SRT_SYNC_CLOCK_POSIX_GETTIMEOFDAY 4
#define SRT_SYNC_CLOCK_AMD64_RDTSC 5
#define SRT_SYNC_CLOCK_IA32_RDTSC 6
#define SRT_SYNC_CLOCK_IA64_ITC 7

/**
 * @file
 * @brief Robotweax implementation of the selected SRT 1.5.7 C API.
 *
 * Unless documented otherwise, a failing function returns `SRT_ERROR` (or
 * `SRT_INVALID_SOCK` for handle-producing functions) and records a
 * thread-local error retrievable with srt_getlasterror(). A successful call
 * does not clear a previously recorded error. Stateful calls are safe from
 * independent application threads, but callbacks may run concurrently and
 * application-owned buffers must not be accessed concurrently by another
 * thread. Pointer arguments are borrowed only for the duration of a call
 * unless a callback-registration contract says otherwise.
 */

/** @name Process lifecycle
 * @{ */

/**
 * @brief Acquires one process-wide SRT runtime reference.
 * @return 0 on success, or `SRT_ERROR` on failure.
 * @note Balance every successful call with srt_cleanup(). The first call may
 * initialize worker state. After a multithreaded process forks, the child must
 * call `exec` or `_exit` before using stateful SRT APIs.
 */
SRT_API int srt_startup(void);

/**
 * @brief Releases one process-wide SRT runtime reference.
 * @return 0 on success, or `SRT_ERROR` on failure.
 * @note Close sockets, groups, and epoll instances before the final cleanup.
 * The final call wakes blocked operations and performs ordered teardown.
 */
SRT_API int srt_cleanup(void);

/** @} */

/** @name Socket creation, binding, and connection
 * @{ */

/**
 * @brief Creates an SRT socket using the source-compatible socket signature.
 * @param af Requested address family.
 * @param type Requested socket type.
 * @param protocol Requested protocol value.
 * @return A new socket handle, or `SRT_INVALID_SOCK` on failure.
 * @note The caller owns the handle and closes it with srt_close().
 */
SRT_API SRTSOCKET srt_socket(int af, int type, int protocol);

/**
 * @brief Creates an SRT socket with default settings.
 * @return A caller-owned socket handle, or `SRT_INVALID_SOCK` on failure.
 */
SRT_API SRTSOCKET srt_create_socket(void);

/**
 * @brief Binds an unbound socket to an IPv4 or IPv6 local address.
 * @param socket Socket in the initial state.
 * @param name Address borrowed for this call.
 * @param name_size Size of the concrete address structure in bytes.
 * @return 0 on success, or `SRT_ERROR` on failure.
 */
SRT_API int srt_bind(
    SRTSOCKET socket, const struct sockaddr* name, int name_size);

/**
 * @brief Adopts an already-bound, unconnected native UDP socket.
 * @param socket SRT socket in the initial state.
 * @param native_socket Valid native UDP descriptor/socket.
 * @return 0 on success, or `SRT_ERROR` on failure.
 * @warning Ownership transfers to SRT only on success. The final SRT owner
 * closes the native socket; on failure the caller remains responsible for it.
 * @warning On Linux, distinct native SO_REUSEPORT sockets may be adopted on
 * the same exact endpoint and device. Bind every group member before starting
 * traffic and keep the group fixed while connections exist. Ordinary srt_bind
 * sockets cannot share an endpoint with this native group.
 * @warning Multi-member native groups support listeners and accepted sockets
 * only. Caller and rendezvous connect attempts fail with SRT_EINVOP. A single
 * adopted socket retains caller support; outgoing setup prevents later group
 * adoption at that endpoint (SRT_EBINDCONFLICT).
 */
SRT_API int srt_bind_acquire(
    SRTSOCKET socket, UDPSOCKET native_socket);

/** @brief Source-compatible alias for srt_bind_acquire(). */
static inline int srt_bind_peerof(
    SRTSOCKET socket, UDPSOCKET native_socket)
{
    return srt_bind_acquire(socket, native_socket);
}

/**
 * @brief Starts accepting connections on a bound socket.
 * @param socket Bound socket.
 * @param backlog Maximum queued accepted connections.
 * @return 0 on success, or `SRT_ERROR` on failure.
 */
SRT_API int srt_listen(SRTSOCKET socket, int backlog);

/**
 * @brief Accepts one connection. `SRTO_RCVSYN` selects blocking or polling
 * behavior; this call does not apply `SRTO_RCVTIMEO`.
 * @param socket Listening socket.
 * @param[out] name Optional peer-address buffer.
 * @param[in,out] name_size Required when `name` is non-null; supplies capacity
 * and receives the concrete address size in bytes.
 * @return A caller-owned connected socket, or `SRT_INVALID_SOCK` on failure.
 */
SRT_API SRTSOCKET srt_accept(
    SRTSOCKET socket, struct sockaddr* name, int* name_size);

/**
 * @brief Accepts from an explicit bond domain of listeners.
 * @param[in] listeners Array borrowed for this call.
 * @param listener_count Number of elements in `listeners`.
 * @param timeout_milliseconds `-1` waits indefinitely, `0` polls, and a
 * positive value bounds the wait.
 * @return A caller-owned socket or mirror-group handle, or
 * `SRT_INVALID_SOCK` on failure/timeout.
 */
SRT_API SRTSOCKET srt_accept_bond(
    const SRTSOCKET listeners[], int listener_count,
    int64_t timeout_milliseconds);

/**
 * @brief Listener admission callback.
 *
 * The callback runs on a connection worker and may run concurrently with
 * application code. `peer_address` and `stream_id` are borrowed only during
 * the callback. `socket` is provisional and may be inspected or configured
 * only through connection-stage APIs. A provisional non-group child may
 * also select SRTO_TRANSTYPE here; this changes only its validated profile
 * bundle, not shared UDP binding options. Return 0 to admit and nonzero to reject.
 * The callback must return promptly and must not throw through the C ABI.
 */
typedef int srt_listen_callback_fn(
    void* opaque,
    SRTSOCKET socket,
    int handshake_version,
    const struct sockaddr* peer_address,
    const char* stream_id);

/**
 * @brief Registers or clears the admission callback on an unconnected socket.
 * @param listener Socket before listen/connect; this registration is inherited
 * by its listener role.
 * @param callback Callback, or null to clear it.
 * @param opaque Application context passed unchanged to `callback`.
 * @return 0 on success, or `SRT_ERROR` on failure.
 * @warning The application must keep `opaque` and callback code alive until
 * the registration is cleared or the listener is closed.
 */
SRT_API int srt_listen_callback(
    SRTSOCKET listener,
    srt_listen_callback_fn* callback,
    void* opaque);

/**
 * @brief Outgoing connection failure callback.
 *
 * The callback runs on a connection worker, possibly concurrently with the
 * registering thread. `peer_address` is borrowed only for the invocation.
 * Asynchronous setup failures and later connection loss supply an error code.
 * Use epoll or socket state to observe successful connection. `token` identifies a group
 * endpoint or is `-1` for an ordinary socket. Return promptly and do not throw
 * through the C ABI.
 */
typedef void srt_connect_callback_fn(
    void* opaque,
    SRTSOCKET socket,
    int error_code,
    const struct sockaddr* peer_address,
    int token);

/**
 * @brief Registers or clears a connection setup-failure and break callback.
 * @param caller Live socket or group handle.
 * @param callback Callback, or null to clear it.
 * @param opaque Application context passed unchanged to `callback`.
 * @return 0 on success, or `SRT_ERROR` on failure.
 * @warning Keep the callback and `opaque` alive until cleared, the socket or
 * group is closed. Members retain the registration captured at connect until
 * those members close.
 */
SRT_API int srt_connect_callback(
    SRTSOCKET caller,
    srt_connect_callback_fn* callback,
    void* opaque);

/**
 * @brief Connects a socket, or adds one endpoint to a group.
 * @param socket Unconnected socket or group handle.
 * @param name Remote IPv4/IPv6 address borrowed for this call.
 * @param name_size Concrete address size in bytes.
 * @return For a socket, 0 on success; for a group, the created member socket
 * ID; `SRT_ERROR` on failure.
 * @note Individual-socket blocking follows `SRTO_RCVSYN` and
 * `SRTO_CONNTIMEO`. A group's first member blocks until the group opens;
 * later member additions return asynchronously.
 */
SRT_API int srt_connect(
    SRTSOCKET socket, const struct sockaddr* name, int name_size);

/**
 * @brief Connects using a caller-selected 31-bit initial sequence number.
 * @param forced_initial_sequence `-1` selects the normal generated value;
 * otherwise the exact value must be in the 31-bit sequence domain.
 * @return The same result as srt_connect().
 * @warning Developer/test hook for deterministic experiments; production
 * integrations should normally call srt_connect().
 */
SRT_API int srt_connect_debug(
    SRTSOCKET socket, const struct sockaddr* name, int name_size,
    int forced_initial_sequence);

/**
 * @brief Binds a source address, then connects to a target.
 * @param source Required local address.
 * @param target Required remote address of the same family.
 * @param name_size Concrete address size used for both addresses.
 * @return The same socket/group result convention as srt_connect().
 * @note For an individual socket, if connect fails after bind succeeds, the
 * socket remains bound and open. Close and recreate it for a clean retry.
 */
SRT_API int srt_connect_bind(
    SRTSOCKET socket, const struct sockaddr* source,
    const struct sockaddr* target, int name_size);

/**
 * @brief Configures, binds, and connects one Rendezvous socket.
 * @param local_name Local IPv4/IPv6 address.
 * @param local_name_size Local address size in bytes.
 * @param remote_name Remote address of the same family.
 * @param remote_name_size Remote address size in bytes.
 * @return 0 on success, or `SRT_ERROR` on failure.
 */
SRT_API int srt_rendezvous(
    SRTSOCKET socket,
    const struct sockaddr* local_name,
    int local_name_size,
    const struct sockaddr* remote_name,
    int remote_name_size);

/**
 * @brief Closes a socket or group handle.
 * @return 0 while the stateful runtime is available, or `SRT_ERROR` after an
 * unsupported post-fork transition. Within an active runtime, close is
 * idempotent even for stale or unknown handles.
 * @note Enabled linger may block, or may complete asynchronously when
 * `SRTO_SNDSYN` is false. Do not use the handle after this call.
 */
SRT_API int srt_close(SRTSOCKET socket);

/**
 * @brief Retrieves the effective local address.
 * @param[out] name Destination address storage.
 * @param[in,out] name_size Supplies capacity and receives bytes written.
 */
SRT_API int srt_getsockname(
    SRTSOCKET socket, struct sockaddr* name, int* name_size);

/**
 * @brief Retrieves the connected peer address.
 * @param[out] name Destination address storage.
 * @param[in,out] name_size Supplies capacity and receives bytes written.
 */
SRT_API int srt_getpeername(
    SRTSOCKET socket, struct sockaddr* name, int* name_size);

/** @brief Returns the current socket/group state, or `SRTS_NONEXIST`. */
SRT_API SRT_SOCKSTATUS srt_getsockstate(SRTSOCKET socket);

/** @} */

/** @name Readiness polling
 * @{ */

/** @brief Creates a caller-owned epoll instance, or returns `SRT_ERROR`. */
SRT_API int srt_epoll_create(void);

/** @brief Removes every SRT socket from an epoll instance. */
SRT_API int srt_epoll_clear_usocks(int eid);

/**
 * @brief Adds an SRT socket with the supplied event mask.
 * @param events Borrowed event mask, or null for the compatible default mask.
 */
SRT_API int srt_epoll_add_usock(
    int eid, SRTSOCKET socket, const int* events);

/** @brief Adds a native system socket with the supplied/default event mask. */
SRT_API int srt_epoll_add_ssock(
    int eid, SYSSOCKET socket, const int* events);

/** @brief Removes an SRT socket from an epoll instance. */
SRT_API int srt_epoll_remove_usock(int eid, SRTSOCKET socket);

/** @brief Removes a native system socket from an epoll instance. */
SRT_API int srt_epoll_remove_ssock(int eid, SYSSOCKET socket);

/** @brief Replaces an SRT socket's subscribed event mask. */
SRT_API int srt_epoll_update_usock(
    int eid, SRTSOCKET socket, const int* events);

/** @brief Replaces a native system socket's subscribed event mask. */
SRT_API int srt_epoll_update_ssock(
    int eid, SYSSOCKET socket, const int* events);

/**
 * @brief Waits for separate read/write readiness sets.
 *
 * Every non-null descriptor array must have a corresponding non-null count.
 * On input each count is the array capacity; on output it is the number of
 * handles written. `timeout_milliseconds` is `-1` for an indefinite wait,
 * `0` for a poll, or a positive deadline. Returns the total ready count or
 * `SRT_ERROR`. This form does not consume `SRT_EPOLL_UPDATE`.
 */
SRT_API int srt_epoll_wait(
    int eid,
    SRTSOCKET* readfds, int* rnum,
    SRTSOCKET* writefds, int* wnum,
    int64_t timeout_milliseconds,
    SYSSOCKET* system_readfds, int* system_read_count,
    SYSSOCKET* system_writefds, int* system_write_count);

/**
 * @brief Waits for a unified SRT event array, including group UPDATE events.
 * @param[out] events Array of `event_count` entries.
 * @param event_count Output capacity; zero is allowed unless
 * `SRT_EPOLL_ENABLE_OUTPUTCHECK` is enabled.
 * @param timeout_milliseconds `-1` waits indefinitely, `0` polls.
 * @return Number of events written, 0 on timeout, or `SRT_ERROR`.
 */
SRT_API int srt_epoll_uwait(
    int eid, SRT_EPOLL_EVENT* events, int event_count,
    int64_t timeout_milliseconds);

/**
 * @brief Robotweax extension: ends one wait on an epoll instance early.
 *
 * May be called from any thread. A wait that has events to report returns them
 * as usual and leaves the wake pending. A wait with nothing to report returns
 * at once, exactly as an expired timeout would: 0 from `srt_epoll_uwait`,
 * `SRT_ERROR` with `SRT_ETIMEOUT` from `srt_epoll_wait`. That return consumes
 * the wake. If no wait is in progress the wake stays pending for the next one,
 * and repeated calls before it is consumed count once. Callers that must tell a
 * wake from a timeout keep their own state. Blocks no longer than the short
 * internal lock, allocates nothing and adds no descriptor.
 *
 * @return 0, or `SRT_ERROR` with `SRT_EINVPOLLID` for an unknown or released
 * instance.
 */
SRT_API int robotweax_srt_epoll_wake(int eid);
/** Defined when this header declares robotweax_srt_epoll_wake. */
#define ROBOTWEAX_SRT_EPOLL_WAKE_VERSION 1

/**
 * @brief Queries or updates epoll-instance flags.
 * @param flags `-1` queries without changing flags, 0 clears all flags, and
 * any other value adds the supplied flags.
 * @return Previous flags, or `SRT_ERROR`.
 */
SRT_API int32_t srt_epoll_set(int eid, int32_t flags);

/** @brief Releases an epoll instance and wakes its waiters. */
SRT_API int srt_epoll_release(int eid);

/** @} */

/** @name Logging
 * @{ */

/** @brief Sets the maximum emitted syslog-compatible severity. */
SRT_API void srt_setloglevel(int level);

/** @brief Enables one `SRT_LOGFA_*` functional area. */
SRT_API void srt_addlogfa(int functional_area);

/** @brief Disables one `SRT_LOGFA_*` functional area. */
SRT_API void srt_dellogfa(int functional_area);

/**
 * @brief Replaces the enabled functional-area set.
 * @param functional_areas Borrowed array; null selects an empty set.
 * @param functional_area_count Number of entries, bounded by the public area
 * domain.
 */
SRT_API void srt_resetlogfa(
    const int* functional_areas, size_t functional_area_count);

/**
 * @brief Replaces the process-wide log handler.
 * @param opaque Application context kept until the next replacement.
 * @param handler Handler, or null to restore stderr logging.
 * @warning The handler may run on any SRT/application logging thread. Keep
 * `opaque` alive while registered; see SRT_LOG_HANDLER_FN for string lifetime
 * and reentrancy rules.
 */
SRT_API void srt_setloghandler(
    void* opaque, SRT_LOG_HANDLER_FN* handler);

/** @brief Sets the process-wide bitwise `SRT_LOGF_*` formatting flags. */
SRT_API void srt_setlogflags(int flags);

/** @} */

/** @name Data and file I/O
 * @{ */

/**
 * @brief Sends Message-mode data or Stream-mode bytes.
 * @return Positive bytes accepted, or `SRT_ERROR`. Short positive Stream
 * writes are valid. Blocking follows `SRTO_SNDSYN`/`SRTO_SNDTIMEO`.
 * @note `buffer` is copied before return and is not retained.
 */
SRT_API int srt_send(SRTSOCKET socket, const char* buffer, int length);

/** @brief Sends with message TTL in milliseconds and in-order policy. */
SRT_API int srt_sendmsg(
    SRTSOCKET socket, const char* buffer, int length,
    int ttl, int inorder);

/**
 * @brief Sends using optional message/group metadata.
 * @param[in,out] control Optional initialized control. Input fields select
 * source time (microseconds in the srt_time_now() domain), TTL, and ordering;
 * `msgno` receives the assigned message number. Group sends also update
 * `srctime` and `pktseq` and may populate member results through `grpdata`.
 * @return Positive bytes accepted, or `SRT_ERROR`.
 */
SRT_API int srt_sendmsg2(
    SRTSOCKET socket, const char* buffer, int length,
    SRT_MSGCTRL* control);

/**
 * @brief Receives Message-mode data or Stream-mode bytes.
 * @return Positive bytes written, 0 for drained Stream EOF, or `SRT_ERROR`.
 * Short positive Stream reads are valid. Blocking follows
 * `SRTO_RCVSYN`/`SRTO_RCVTIMEO`.
 */
SRT_API int srt_recv(SRTSOCKET socket, char* buffer, int length);

/** @brief Equivalent to srt_recv() for the selected compatibility profile. */
SRT_API int srt_recvmsg(SRTSOCKET socket, char* buffer, int length);

/**
 * @brief Receives data and optional source-time/sequence/group metadata.
 * @param[in,out] control Optional initialized result. If `grpdata` is supplied,
 * `grpdata_size` is its input capacity and receives the snapshot size.
 * @return The same result convention as srt_recv().
 */
SRT_API int srt_recvmsg2(
    SRTSOCKET socket, char* buffer, int length,
    SRT_MSGCTRL* control);

/**
 * @brief Sends file bytes through Stream mode.
 * @param path NUL-terminated path borrowed for this call.
 * @param[in,out] offset File offset advanced only by transferred bytes.
 * @param size Bytes to send, or `-1` through end of file.
 * @param block Reusable application-buffer size in bytes.
 * @return Bytes transferred, or `SRT_ERROR`.
 * @warning Always blocking, independently of `SRTO_SNDSYN`.
 */
SRT_API int64_t srt_sendfile(
    SRTSOCKET socket, const char* path, int64_t* offset,
    int64_t size, int block);

/**
 * @brief Receives file bytes through Stream mode.
 * A positive offset overwrites only the received range, preserving other bytes.
 * Offset zero replaces the destination after the first payload arrives.
 * Invalid arguments and failure before payload delivery do not truncate an
 * existing destination. Later failures may leave a partially written file;
 * this helper is not transactional.
 * Regular/new files and POSIX character devices are supported; final symlinks and
 * Windows reparse points are rejected. The caller must authorize the parent
 * directories. One file handle is retained through the transfer, so renaming
 * the destination does not redirect subsequent truncation or writes.
 * @param path NUL-terminated destination path borrowed for this call.
 * @param[in,out] offset File offset advanced only by transferred bytes.
 * @param size Maximum bytes to receive.
 * @param block Reusable application-buffer size in bytes.
 * @return Bytes transferred, or `SRT_ERROR`.
 * @warning Always blocking, independently of `SRTO_RCVSYN`.
 */
SRT_API int64_t srt_recvfile(
    SRTSOCKET socket, const char* path, int64_t* offset,
    int64_t size, int block);

/** @} */

/** @name Statistics and socket options
 * @{ */

/**
 * @brief Reads a coherent statistics snapshot.
 * @param[out] statistics Caller-owned compatible statistics structure.
 * @param clear Nonzero clears interval counters after the snapshot; lifetime
 * totals remain intact.
 */
SRT_API int srt_bstats(
    SRTSOCKET socket, SRT_TRACEBSTATS* statistics, int clear);

/**
 * @brief Reads moving-average or instantaneous statistics.
 * @param instantaneous Nonzero selects instantaneous buffer measurements.
 */
SRT_API int srt_bistats(
    SRTSOCKET socket, SRT_TRACEBSTATS* statistics,
    int clear, int instantaneous);

/** @brief Copies one coherent RTT estimate and observation-history snapshot.
 * Initialize output.struct_size and abi_version (1). output_size and the
 * declared size must cover V1; only sizeof(V1) bytes are written. Invalid size,
 * version or null output fails with EINVPARAM without modifying output.
 * Connected and retained BROKEN sockets are readable; other states fail with
 * ENOCONN, closing with ECONNLOST, closed/invalid/group handles with EINVSOCK.
 * Ages use local monotonic elapsed microseconds; UINT64_MAX means absent.
 * OBSERVED means the estimator accepted an observation, not fresh accuracy.
 * Peer age measures local acceptance, not the peer's unknown measurement age.
 * Local and peer histories may both exist after smoothing/replacement. Reading
 * this getter or clearing statistics does not reset them. Keepalive does not
 * refresh them. A new connection starts with no history and default estimates.
 */
SRT_API int robotweax_srt_rtt_data_v1(
    SRTSOCKET socket, ROBOTWEAX_SRT_RTTDATA_V1* output, size_t output_size);

/** @brief Copies a separate coherent standby RTT monitoring snapshot.
 * Initialize struct_size and abi_version (1). Size/version/error rules and
 * connected/retained BROKEN handle lifetimes match robotweax_srt_rtt_data_v1.
 * Only sizeof(V1) bytes are written. AGE_UNAVAILABLE means no measurement.
 * NEGOTIATED without ADMITTED reports bounded capacity exhaustion; disabled
 * connections have neither flag. FRESH means local sample age <=3 seconds.
 * Terminal handles retain aging samples, without sending or answering probes.
 * This control is not authenticated by DATA encryption or session auth; a
 * correlated echo does not prove DATA health or establish send authority.
 */
SRT_API int robotweax_srt_standby_rtt_data_v1(SRTSOCKET socket,
    ROBOTWEAX_SRT_STANDBY_RTTDATA_V1* output, size_t output_size);

/** @brief Observes the local Backup group's selected sender and pending probe.
 * Initialize struct_size and abi_version (1); both declared and supplied size
 * must cover V1. Only sizeof(V1) bytes are written. Failure leaves output intact.
 * Invalid size/version/null output: EINVPARAM; invalid/closed/non-group socket:
 * EINVSOCK; other group types: EINVOP. An open, unconnected Backup is readable.
 * A selected sender is coordinator authority, not a current-health guarantee.
 * Socket ID plus generation identifies a connection. Probe DATA activity is not
 * authority. Revision advances modulo 2^64 on selection, replacement and clear,
 * including initial selection; resets only with a new group generation. Gaps
 * expose unsampled changes, not their intermediate identities or reasons.
 * Ages are local monotonic elapsed time since each observed state began,
 * UINT64_MAX when absent. Reading does not send, tick, reset or select anything.
 * No global or remote receiver authority is implied.
 */
SRT_API int robotweax_srt_group_send_state_v1(SRTSOCKET group,
    ROBOTWEAX_SRT_GROUP_SEND_STATE_V1* output, size_t output_size);

/**
 * @brief Reads current sender-buffer occupancy.
 * @param[out] blocks Optional queued packet count.
 * @param[out] bytes Optional queued payload-byte count.
 * @return Buffered timestamp span in milliseconds, or `SRT_ERROR`.
 */
SRT_API int srt_getsndbuffer(
    SRTSOCKET socket, size_t* blocks, size_t* bytes);

/**
 * @brief Gets an option using the source-compatible level signature.
 * @param[out] value Caller-owned output storage.
 * @param[in,out] value_size Supplies capacity and receives required/actual
 * bytes according to the option contract.
 */
SRT_API int srt_getsockopt(
    SRTSOCKET socket, int level, SRT_SOCKOPT option, void* value, int* value_size);

/** @brief Sets an option; input storage is copied and never retained. */
SRT_API int srt_setsockopt(
    SRTSOCKET socket, int level, SRT_SOCKOPT option,
    const void* value, int value_size);

/** @brief Gets an option without the compatibility-only level parameter. */
SRT_API int srt_getsockflag(
    SRTSOCKET socket, SRT_SOCKOPT option, void* value, int* value_size);

/** @brief Sets an option without the compatibility-only level parameter. */
SRT_API int srt_setsockflag(
    SRTSOCKET socket, SRT_SOCKOPT option, const void* value, int value_size);

/** @} */

/** @name Message control, errors, and clocks
 * @{ */

/** @brief Initializes `control` to srt_msgctrl_default; null is allowed. */
SRT_API void srt_msgctrl_init(SRT_MSGCTRL* control);

/** @brief Immutable default initializer for `SRT_MSGCTRL`. */
SRT_API extern const SRT_MSGCTRL srt_msgctrl_default;

/**
 * @brief Returns the current thread's last SRT error text.
 * @return Library-owned static storage; do not modify or free it.
 */
SRT_API const char* srt_getlasterror_str(void);

/**
 * @brief Returns the current thread's last SRT error code.
 * @param[out] system_error Optional underlying platform error code.
 */
SRT_API int srt_getlasterror(int* system_error);

/**
 * @brief Converts an SRT error code to stable library-owned text.
 * @param system_error Reserved for source compatibility.
 */
SRT_API const char* srt_strerror(int code, int system_error);

/** @brief Clears the calling thread's last-error record. */
SRT_API void srt_clearlasterror(void);

/** @brief Returns a socket's peer/application rejection reason. */
SRT_API int srt_getrejectreason(SRTSOCKET socket);

/**
 * @brief Sets an application-defined rejection reason on a provisional socket.
 * @param value At least `SRT_REJC_PREDEFINED`; application-defined reasons
 * normally use the `SRT_REJC_USERDEFINED` range.
 */
SRT_API int srt_setrejectreason(SRTSOCKET socket, int value);

/** @brief Library-owned predefined rejection-reason strings. */
SRT_API extern const char* const srt_rejectreason_msg[];

/** @brief Returns library-owned text for a rejection-reason identifier. */
SRT_API const char* srt_rejectreason_str(int id);

/** @brief Returns the packed `0x00XXYYZZ` library version. */
SRT_API uint32_t srt_getversion(void);

/** @brief Returns process-local monotonic time in microseconds. */
SRT_API int64_t srt_time_now(void);

/**
 * @brief Returns a socket's open instant in the srt_time_now() microsecond
 * domain, or `-1` for invalid, group, or closed handles.
 */
SRT_API int64_t srt_connection_time(SRTSOCKET socket);

/** @brief Returns the `SRT_SYNC_CLOCK_*` identifier used by srt_time_now(). */
SRT_API int srt_clock_type(void);

/** @} */

/** @name Connection groups
 * @{ */

/**
 * @brief Creates a Broadcast or Backup connection group.
 * @return Caller-owned group handle, or `SRT_INVALID_SOCK` on failure.
 */
SRT_API SRTSOCKET srt_create_group(SRT_GROUP_TYPE type);

/** @brief Returns a socket's current owning group, or `SRT_INVALID_SOCK`. */
SRT_API SRTSOCKET srt_groupof(SRTSOCKET socket);

/**
 * @brief Copies one coherent group-member snapshot.
 * @param[out] output Optional member array; null performs a size query.
 * @param[in,out] inout_length Supplies element capacity and receives required
 * or written element count.
 * @return Member count copied, 0 for a successful size query, or `SRT_ERROR`.
 */
SRT_API int srt_group_data(
    SRTSOCKET group, SRT_SOCKGROUPDATA* output, size_t* inout_length);

/** @brief Copies a coherent member-label snapshot using srt_group_data's
 * size-query/capacity convention. Labels persist on retained BROKEN members;
 * negotiation does not authenticate them or identify a DATA delivery path.
 */
SRT_API int robotweax_srt_group_path_data_v1(SRTSOCKET group,
    ROBOTWEAX_SRT_GROUP_PATHDATA_V1* output, size_t* inout_length);

/** @brief Allocates an empty bounded endpoint-option snapshot. */
SRT_API SRT_SOCKOPT_CONFIG* srt_create_config(void);

/** @brief Releases a configuration; null is allowed. */
SRT_API void srt_delete_config(SRT_SOCKOPT_CONFIG* config);

/**
 * @brief Copies one option into an endpoint configuration.
 * @note A configuration holds at most 32 entries and 256 bytes per value.
 */
SRT_API int srt_config_add(
    SRT_SOCKOPT_CONFIG* config, SRT_SOCKOPT option,
    const void* contents, int length);

/**
 * @brief Validates and copies source/destination addresses into an endpoint.
 * @param source Optional same-family local address; null selects wildcard.
 * @param destination Required remote IPv4/IPv6 address.
 * @param name_length Concrete address size in bytes.
 * @return Value object whose `errorcode` is `SRT_SUCCESS` when valid.
 * @note The returned `config` pointer is null; callers may attach a
 * caller-owned configuration that remains valid through srt_connect_group().
 */
SRT_API SRT_SOCKGROUPCONFIG srt_prepare_endpoint(
    const struct sockaddr* source,
    const struct sockaddr* destination,
    int name_length);

/**
 * @brief Starts one or more configured group-member connections.
 * @param group Broadcast or Backup group.
 * @param[in,out] endpoints Array updated with member IDs and per-endpoint
 * error codes. Address and option values are copied before return.
 * @param endpoint_count Number of endpoint records.
 * @return One started/connected member socket, or `SRT_ERROR` when no endpoint
 * can be started or completed.
 * @note Each non-null endpoint `config` remains owned by the caller.
 */
SRT_API int srt_connect_group(
    SRTSOCKET group, SRT_SOCKGROUPCONFIG endpoints[], int endpoint_count);

/**
 * @brief Robotweax extension: adopts one UDP socket per new group member.
 * @param group Group receiving the new members.
 * @param[in,out] endpoints Same options, weights, tokens, IDs and errors as
 * srt_connect_group(). Prepare with a null source: the native binding supplies
 * the local endpoint. Explicit source addresses or ports are rejected.
 * @param[in,out] native_sockets Array of endpoint_count already-bound,
 * unconnected UDP sockets, exclusively owned by the caller on entry. Each
 * successful adoption replaces its slot with `(UDPSOCKET)-1` immediately.
 * Unchanged slots remain caller-owned. Inspect every slot even on SRT_ERROR:
 * a later setup failure closes an adopted socket without returning ownership.
 * @param endpoint_count Number of records in both arrays.
 * @return Same started/connected-member result as srt_connect_group().
 * @note Adoption follows srt_bind_acquire(), including native option updates
 * and platform restrictions. Apply OS network/interface selection beforehand.
 * Distinct native sockets are required; do not pass descriptor aliases or
 * descriptors already owned by SRT. Never use or close a transferred socket.
 * This call preserves the existing endpoint ABI and makes no wire change.
 */
SRT_API int robotweax_srt_connect_group_acquire(SRTSOCKET group,
    SRT_SOCKGROUPCONFIG endpoints[], UDPSOCKET native_sockets[],
    int endpoint_count);

/* Public deferred listener admission API for authenticated GROUP_BOUND
 * Broadcast/Backup members (v1). Available when built with
 * ROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH; functions return
 * ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED otherwise. */
typedef struct ROBOTWEAX_SRT_GroupAdmissionWatchV1_
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1;
typedef struct ROBOTWEAX_SRT_GroupPreparedMemberV1_
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1;

enum {
    ROBOTWEAX_SRT_GROUP_ADMISSION_OK = 0,
    ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY = 1,
    ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED = 2,
    ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED = -1,
    ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED = -2,
    ROBOTWEAX_SRT_GROUP_ADMISSION_STALE = -3,
    ROBOTWEAX_SRT_GROUP_ADMISSION_INVALID = -4,
    ROBOTWEAX_SRT_GROUP_ADMISSION_RESOURCE = -5,
    ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED = -6,
};

enum {
    ROBOTWEAX_SRT_GROUP_MEMBER_END_NONE = 0,
    ROBOTWEAX_SRT_GROUP_MEMBER_END_ORDINARY = 1,
    ROBOTWEAX_SRT_GROUP_MEMBER_END_CRYPTO_LIMIT = 2,
};

typedef struct ROBOTWEAX_SRT_GroupAdmissionSelectionV1_ {
    uint64_t relay_ticket_id;
    uint64_t relay_ticket_deadline_ns;
    uint8_t defer;
    uint8_t reserved[7];
} ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1;

typedef struct ROBOTWEAX_SRT_GroupPreparedSnapshotV1_ {
    uint64_t relay_ticket_id;
    uint64_t attempt_id;
    uint64_t member_generation;
    uint64_t group_generation;
    uint64_t remaining_ttl_ns;
    SRTSOCKET member_socket;
    SRTSOCKET listener_group_socket;
    uint32_t caller_group_id;
    uint32_t listener_group_id;
    uint32_t group_type;
    uint16_t weight;
    uint8_t agreed_flags;
    uint8_t first_member;
    uint8_t verified_key_id[32];
    uint8_t verified_peer_public_key[64];
    uint8_t reserved[8];
} ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1;

typedef struct ROBOTWEAX_SRT_GroupMemberEndedV1_ {
    uint64_t relay_ticket_id;
    uint64_t member_generation;
    SRTSOCKET member_socket;
    SRTSOCKET listener_group_socket;
    int32_t reason;
    uint8_t reserved[4];
} ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1;

/**
 * @brief Returns monotonic steady-clock nanoseconds for group-admission
 * ticket deadlines.
 */
SRT_API uint64_t robotweax_srt_group_admission_now_ns_v1(void);

/**
 * @brief Opens a deferred group-admission watch on a listener socket before
 * listen.
 * @param listener Listener socket to observe.
 * @param[out] out Caller-owned watch handle on success.
 * @param[out] poll_fd Optional borrowed non-blocking readability descriptor.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_watch_open_v1(SRTSOCKET listener,
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1** out, int32_t* poll_fd);

/**
 * @brief Selects deferred group admission for a provisional listener child
 * inside `srt_listen_callback`.
 * @param child Provisional child socket passed to the listener callback.
 * @param selection Caller selection with ticket identifier and deadline.
 * @param selection_size Size in bytes of `*selection`.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_select_v1(SRTSOCKET child,
    const ROBOTWEAX_SRT_GROUP_ADMISSION_SELECTION_V1* selection,
    uint32_t selection_size);

/**
 * @brief Dequeues one prepared authenticated group member from a watch.
 * @param watch Open admission watch.
 * @param[out] out Caller-owned prepared-member handle on success.
 * @param[out] snapshot Snapshot describing the prepared member and verified
 * peer identity.
 * @param snapshot_size Size in bytes of `*snapshot`.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY` when none are queued,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_take_prepared_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch,
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1** out,
    ROBOTWEAX_SRT_GROUP_PREPARED_SNAPSHOT_V1* snapshot, uint32_t snapshot_size);

/**
 * @brief Commits a prepared authenticated group member into its listener group
 * and begins authenticated commit-ACK confirmation.
 * @param member Borrowed prepared-member handle.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_EXPIRED`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_commit_v1(
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member);

/**
 * @brief Cancels a prepared authenticated group member before commit and
 * retires its provisional socket.
 * @param member Borrowed prepared-member handle.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_ALREADY_COMMITTED`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_cancel_v1(
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member);

/**
 * @brief Releases a caller-owned prepared-member handle; null is allowed.
 * Cancels an uncommitted handle before freeing it.
 */
SRT_API void robotweax_srt_group_admission_release_v1(
    ROBOTWEAX_SRT_GROUP_PREPARED_MEMBER_V1* member);

/**
 * @brief Dequeues one ended-member notification for a previously committed
 * group member.
 * @param watch Open admission watch.
 * @param[out] out Ended-member notification record.
 * @param out_size Size in bytes of `*out`.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY` when none are queued,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_take_ended_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch,
    ROBOTWEAX_SRT_GROUP_MEMBER_ENDED_V1* out, uint32_t out_size);

/**
 * @brief Waits up to `timeout_ms` milliseconds for a prepared or ended event
 * on an admission watch.
 * @param watch Open admission watch.
 * @param timeout_ms Wait timeout in milliseconds; negative waits until closed
 * or ready.
 * @return `ROBOTWEAX_SRT_GROUP_ADMISSION_OK`,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_EMPTY` on timeout,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_CLOSED` when closed,
 * `ROBOTWEAX_SRT_GROUP_ADMISSION_UNSUPPORTED` when peer authentication is
 * compiled out, or a negative status code on failure.
 */
SRT_API int32_t robotweax_srt_group_admission_wait_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch, int32_t timeout_ms);

/**
 * @brief Closes a group-admission watch, waking any waiter and stopping
 * further event delivery; null is allowed.
 */
SRT_API void robotweax_srt_group_admission_watch_close_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch);

/**
 * @brief Releases a caller-owned group-admission watch handle; null is
 * allowed. Closes the watch if still open.
 */
SRT_API void robotweax_srt_group_admission_watch_release_v1(
    ROBOTWEAX_SRT_GROUP_ADMISSION_WATCH_V1* watch);

/** @} */

#if defined(__cplusplus)
}
#endif

#endif
