# Socket options

The installed `<srt/srt.h>` interface is the public socket-configuration
surface. Use `srt_setsockflag()` and `srt_getsockflag()` with the declared
`SRT_SOCKOPT` value and value representation. Pre-connection, pre-bind,
post-connection, and read-only constraints are part of each option's contract.

## Identify the loaded crypto backend

Since 0.2.4, `SRTO_ROBOTWEAX_CRYPTO_BACKEND` (`0x01000002`) returns an
`int32_t`: `ROBOTWEAX_SRT_CRYPTO_BACKEND_OPENSSL` (1),
`ROBOTWEAX_SRT_CRYPTO_BACKEND_BCRYPT` (2), or the development
`ROBOTWEAX_SRT_CRYPTO_BACKEND_MBEDTLS` (3). This read-only query identifies the
loaded library, not the application's headers, selected cipher or remote peer.
It works on valid sockets and groups before connecting, including unencrypted
sockets, and never enables encryption or initializes a connection.

```c
int32_t backend = 0;
int length = sizeof(backend);
const char* name = "unknown";
if (srt_getsockflag(socket, SRTO_ROBOTWEAX_CRYPTO_BACKEND,
        &backend, &length) == 0) {
    if (backend == ROBOTWEAX_SRT_CRYPTO_BACKEND_OPENSSL) name = "OpenSSL";
    else if (backend == ROBOTWEAX_SRT_CRYPTO_BACKEND_BCRYPT) name = "BCrypt";
#ifdef ROBOTWEAX_SRT_CRYPTO_BACKEND_MBEDTLS
    else if (backend == ROBOTWEAX_SRT_CRYPTO_BACKEND_MBEDTLS) name = "Mbed TLS";
#endif
}
```

Create a valid socket after `srt_startup()` if the application has none yet,
then close it when finished. Null pointers and buffers smaller than four bytes
are rejected without writing the result; success sets the length to four.
Setting this option is unsupported. Older Robotweax and other SRT libraries may
reject the query: report unknown, not OpenSSL, on failure or an unknown future
value. When compiling against older headers, guard the example with
`#ifdef ROBOTWEAX_SRT_CRYPTO_BACKEND_OPENSSL`. No exported symbol, structure
layout, upstream option value or `SRTO_E_SIZE` changes.

## Shared handshake key

Socket-only `SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY` (`0x01000022`, pre-connect
`int32_t`, default 0) selects the handshake key for both directions of an
encrypted caller/listener connection. It is meant for peers that keep one key
state per connection, repeats key and IV across the two directions and is
refused with AES-GCM. See
[Encryption](encryption.md#shared-handshake-key-for-peers-with-one-key-state)
for behavior, limits and qualification.

## Remote implementation identity

v0.3.7 supports opt-in identity for Robotweax-to-Robotweax HSv5 Caller/Listener
and Rendezvous connections. Configure disclosure with the socket-only
`SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT` (`0x0100000a`, pre-connect `int32_t`,
default 0/off) and query the read-only `SRTO_ROBOTWEAX_PEER_IDENTITY` (`0x0100000b`,
`ROBOTWEAX_SRT_PEER_IDENTITY_V1`). The bounded name/release snapshot is available
during admission and after connection. Absent/invalid metadata means unknown;
identity is self-reported and has no authentication or capability meaning.
See [remote implementation identity](implementation-identity.md) for policies,
wire format, lifetime, buffer errors and interoperability limits. Released
0.2.9 artifacts do not provide these options.

## Identify the local implementation

`<srt/srt.h>` exposes `ROBOTWEAX_SRT_VERSION_MAJOR`, `_MINOR`, `_PATCH`,
`_STRING` and `_VALUE` (each with the `ROBOTWEAX_SRT_VERSION` prefix).
These describe the headers' product release. They do not replace `SRT_VERSION_*`,
which describe SRT compatibility. The packed numeric format is
`major * 0x10000 + minor * 0x100 + patch`.

`SRTO_ROBOTWEAX_VERSION` (`0x01000001`) is a read-only extension returning an
`int32_t` containing the loaded library's product version. Query it using
`srt_getsockflag()` with a valid socket or group, even before connecting. An
`int` length must initially be at least `sizeof(int32_t)`; success sets it to
that size. Null pointers or short buffers are invalid. The option is local:
it is never negotiated or transmitted and says nothing about the peer.

```c
#if defined(ROBOTWEAX_SRT_VERSION_VALUE)
int32_t product_version = 0;
int length = sizeof(product_version);
if (srt_getsockflag(socket, SRTO_ROBOTWEAX_VERSION,
        &product_version, &length) == 0) {
    /* product_version identifies the loaded implementation, not the headers. */
}
#endif
```

Failure means identification was unsuccessful, not proof of Haivision: older
Robotweax releases lack this option, and invalid handles also fail. Handle the
error normally. `srt_getversion()`, `SRTO_VERSION`, `SRTO_PEERVERSION` and all
existing option numbers retain their compatibility semantics. This extension
adds no exported function or structure field. A high option number reduces
collision risk but is not an upstream namespace reservation.

```c
#include <srt/srt.h>

SRTSOCKET socket = srt_create_socket();
int64_t input_bandwidth = 2000000;
int32_t overhead_percent = 20;
int32_t receiver_latency_ms = 300;

if (srt_setsockflag(socket, SRTO_INPUTBW,
        &input_bandwidth, sizeof(input_bandwidth)) == SRT_ERROR
    || srt_setsockflag(socket, SRTO_OHEADBW,
        &overhead_percent, sizeof(overhead_percent)) == SRT_ERROR
    || srt_setsockflag(socket, SRTO_RCVLATENCY,
        &receiver_latency_ms, sizeof(receiver_latency_ms)) == SRT_ERROR) {
    /* Inspect srt_getlasterror() or srt_getlasterror_str(). */
}
```

Selected post-connection options—including input/minimum/maximum bandwidth,
overhead, drift tracing, sender drop delay, and maximum reorder tolerance—can
be reapplied without recreating the socket. See the option inventory below and
the exact machine-readable scope in
[`compat/srt-1.5.7-api.json`](../compat/srt-1.5.7-api.json).

## Native packet/options C boundary

```c
#include <robotweax_srt.h>

robotweax_srt_options* options = NULL;
if (robotweax_srt_options_create(&options) != ROBOTWEAX_SRT_OK)
    return 1;

robotweax_srt_options_set(options, ROBOTWEAX_SRT_OPT_INPUT_BANDWIDTH, 2000000);
robotweax_srt_options_set(options, ROBOTWEAX_SRT_OPT_OVERHEAD_PERCENT, 20);
robotweax_srt_options_set(
    options, ROBOTWEAX_SRT_OPT_MAXIMUM_REORDER_TOLERANCE, 10);
robotweax_srt_options_set(options, ROBOTWEAX_SRT_OPT_TRANSMISSION_TYPE, 1);

int64_t bandwidth = 0;
robotweax_srt_options_get(options, ROBOTWEAX_SRT_OPT_INPUT_BANDWIDTH, &bandwidth);
robotweax_srt_options_destroy(options);
```

The `<robotweax_srt.h>` option type is opaque. Its layout is not part of the
ABI, and destroying a null handle is safe. Invalid option identifiers and
invalid values have distinct error codes. This small native interface validates
Robotweax option values independently of an SRT socket; applications normally
configure live transport through `<srt/srt.h>`.

## Available options

- Input, minimum-input, and maximum bandwidth in bytes per second
- Bandwidth overhead percentage
- Receiver and peer latency
- Sender drop delay
- TSBPD and too-late packet drop
- Periodic NAK and retransmit flag support
- Maximum adaptive reorder tolerance in packets
- Send and receive buffer sizes in packets
- Native UDP send and receive buffer sizes in bytes
- Flow-control window in packets
- Maximum data payload size
- Passphrase (empty, or 10–80 bytes)
- AES key length (default/128, 192, or 256 bits)
- Key refresh rate and key pre-announcement period
- Enforced-encryption policy and live key-material states
- Rendezvous connection mode
- Message/buffer API selection and the live/file transmission type
- Independent `"live"`/`"file"` congestion-controller selection
- Compatible live/file linger configuration
- Packet-filter configuration through a bounded pre-connection string
- Opt-in sender-local ARQ-first FEC parity policy and tail loss probe
- Caller Stream ID through a bounded pre-connection string
- Compatible pre-connection sender-role hint
- Read-only local initial data sequence number
- Read-only peer SRT software version and incoming listener group type
- Minimum accepted peer SRT version and receiver drift-tracer control
- Native IP time-to-live/hop-limit and IPv4/IPv6 traffic class
- Linux network-interface binding with an explicit unsupported-platform result

## Per-connection profile selection on a shared listener

`SRTO_TRANSTYPE` normally remains a pre-bind option. During
`srt_listen_callback`, the provisional, connecting non-group child socket may
select its Live, File, Sensor or Control profile atomically. This allows one
UDP listener to admit different profiles based on the caller's Stream ID.
Choose the profile before setting profile-specific overrides; selecting a
profile resets its bundle defaults. Both peers must use compatible profiles.
Stream ID is a routing hint, not authentication or a peer-profile attestation.

This exception applies only to the active admission window on the child;
it does not change the listener or its shared UDP binding. MSS, buffers and
other pre-bind options remain immutable. Group admissions, connected sockets,
and sockets outside the callback window cannot use this exception. Invalid
or unsupported combinations fail without committing a partial profile update;
existing encryption and packet-filter constraints continue to apply.
Callbacks must return promptly. Do not retain the provisional handle as an
accepted connection: rejection, closure or handshake failure can invalidate it.
Only a successfully accepted connection may be used for application I/O.

`SRTO_ROBOTWEAX_SESSIONAUTH` and `SRTO_ENFORCEDENCRYPTION` are pre-connection
options, not pre-bind options, and may also be overridden on the provisional
child during the callback. Select the profile first. Enable enforced encryption
before enabling session authentication; disable session authentication before
requesting optional encryption. Passphrase, AES-GCM and bilateral authentication
requirements remain mandatory. The final child settings are checked before
crypto setup and do not change the listener's defaults. See
[per-child session authentication](session-authentication.md#per-child-selection-on-a-shared-listener)
for ordering, rejection and security details. This behavior is present in v0.3.0.

## AES-GCM extension option

`SRTO_CRYPTOMODE` is deliberately absent from the default SRT v1.5.7 public
profile. It is available only when Robotweax is configured with the historical
build flag
`-DENABLE_AEAD_API_PREVIEW=ON`, which also exports that compile definition to
consumers of the CMake target. The pre-connection `int32_t` values are `0`
for AUTO, `1` for AES-CTR, and `2` for AES-GCM. GCM accepts four coherent bundles: Live/Message, File/Stream,
Control/Message and Sensor/Message. See the [bundle table](aes-gcm-contract.md#valid-transport-bundles)
for congestion, timing, FEC and enforced-encryption constraints. Incompatible partial mutations fail with
`SRT_EINVPARAM`; `SRTO_TRANSTYPE` changes the complete bundle atomically in
either option-setting order. After connection, the getter returns the effective
mode (0 for plaintext, 1 for CTR, 2 for GCM).

The released, default-off extension accepts explicit GCM with the implemented
IPv4/IPv6 Live Message and File/Stream Caller/Listener and Rendezvous option
bundles. It also
accepts the built-in `fec` filter before or after GCM for Live/Message and
reserves both the four-byte filter header and 16-byte GCM tag. FEC with the
File/Stream bundle remains invalid and fails with `SRT_EINVPARAM` in either
option-setting order. Robotweax additionally accepts `SRTO_CRYPTOMODE` on a
Broadcast or Backup group before its first connection and copies the requested
mode into every initial, replacement, or late-joining member. The group getter
reports the configured member default; connected-member getters report their
effective negotiated modes.

IPv6 reserves
64 bytes of network/SRT overhead and the 16-byte GCM tag, yielding connected
plaintext ceilings of 1200 bytes at MSS 1280 and 1420 bytes at MSS 1500.
File/Stream at MSS 1500 uses 1440 bytes over IPv4 and 1420 over IPv6. At IPv4
MSS 1500, Live/Message FEC plus GCM has a 1436-byte plaintext ceiling and a
1452-byte protected FEC payload ceiling. AES-192/256 reference transfer,
cross-implementation File/Stream, cross-implementation Live Caller/Listener
rotation, and mixed-reference encrypted groups remain outside the released
interoperability claims. See [Compatibility status](compatibility.md).

The compatible `<srt/srt.h>` boundary exposes these as
`SRTO_PASSPHRASE`, `SRTO_PBKEYLEN`, `SRTO_KMREFRESHRATE`,
`SRTO_KMPREANNOUNCE`, `SRTO_ENFORCEDENCRYPTION`, and the three read-only
KM-state options. `SRTO_SNDBUF` and `SRTO_RCVBUF` are pre-bind `int32_t` byte
counts backed by the actual SRT packet rings. Their 8,192-slot defaults report
12,058,624 bytes. Set values are converted to 1,472-byte slots, with a minimum
of 32 slots; the receive ring is additionally capped by `SRTO_FC`. Successful
application reads schedule a full ACK immediately so a peer that stopped at a
zero advertised receive window can resume.
`SRTO_FC` remains the socket's local configured receive-window value after
HSv5 Caller/Listener or Rendezvous establishment. The runtime tracks the peer's
handshake-advertised window separately for outbound DATA and replaces only that
private sender limit when a current Small or Full ACK advertises a newer capacity.

For every compatible Boolean `SRTO_*` setter, Robotweax accepts either the
one-byte C/C++ `bool` representation or the documented four-byte `int32_t`
representation containing exactly 0 or 1. Getters continue to return the
declared one-byte Boolean value. Other sizes and integer values are rejected
with `SRT_EINVPARAM`; this keeps the permissive source ABI explicit without
silently treating arbitrary integers as true.

`SRTO_PEERVERSION` is a read-only `int32_t` observation. Before a successful
HSv5 exchange it is zero, including on the provisional socket while
`srt_listen_callback` is executing. After admission and connection completion,
each connected caller or accepted socket retains the peer's `0x00XXYYZZ` SRT
software version. On a connection group the getter derives the value from its
first member and returns zero while the group is empty.

`SRTO_ROBOTWEAX_PEER_HANDSHAKE` (`0x01000009`) is a read-only, socket-only
admission observation returned as `ROBOTWEAX_SRT_PEER_HANDSHAKE_V1` through
`srt_getsockflag` or `srt_getsockopt`. Supply a buffer of at least `sizeof` the
structure; success writes exactly that size and updates the output length.
No input initialization is required. The output `abi_version` is always
`ROBOTWEAX_SRT_PEER_HANDSHAKE_VERSION` (1).

During `srt_listen_callback`, `available == 1` means the incoming HSv5
CONCLUSION contained a decoded HSREQ. The snapshot contains the advertised
`srt_version` (`0x00XXYYZZ`), the complete 32-bit `flags` word (including unknown
bits), and both original latency fields:

- `receiver_delay_milliseconds`: the peer's receive delay for data we send
  (the peer's configured `SRTO_RCVLATENCY`).
- `sender_delay_milliseconds`: the minimum receive delay the peer requests
  for data it sends to us (the peer's configured `SRTO_PEERLATENCY`).

These are raw advertisements, even when the corresponding TSBPD flag is clear.
With TSBPD enabled in the relevant direction, our final receive delay is the
maximum of our configured receive delay and the peer's sender delay; the final
peer receive delay is the maximum of our configured peer delay and the peer's
receiver delay. The callback may change local options without changing this
snapshot. The callback's `handshake_version` remains the handshake protocol
revision (5), distinct from the advertised SRT software version.

The public C masks match the HSREQ word:

| Mask | Value | Meaning |
| --- | --- | --- |
| `ROBOTWEAX_SRT_HSFLAG_TSBPD_SEND` | `0x01` | Peer can send with TSBPD |
| `ROBOTWEAX_SRT_HSFLAG_TSBPD_RECEIVE` | `0x02` | Peer can receive with TSBPD |
| `ROBOTWEAX_SRT_HSFLAG_CRYPT` | `0x04` | Peer advertises encryption capability |
| `ROBOTWEAX_SRT_HSFLAG_TLPKTDROP` | `0x08` | Peer advertises too-late packet drop |
| `ROBOTWEAX_SRT_HSFLAG_NAKREPORT` | `0x10` | Peer advertises periodic NAK |
| `ROBOTWEAX_SRT_HSFLAG_RETRANSMIT` | `0x20` | Peer advertises retransmission marking |
| `ROBOTWEAX_SRT_HSFLAG_STREAM` | `0x40` | Peer requests stream/buffer mode |
| `ROBOTWEAX_SRT_HSFLAG_PACKET_FILTER` | `0x80` | Peer advertises packet-filter capability |

`available == 0` and all four metadata fields zero are returned on valid sockets
outside the callback, including listeners, callers, and accepted sockets after
admission, and inside a callback whose CONCLUSION has no HSREQ. An HSRSP in the
request position is unavailable as well. Missing or incoherent HSREQ still
fails normal handshake validation; this getter does not admit it or fabricate
default metadata. The 0.2 release line does not establish genuine HSv4 sessions
or invoke their admission callbacks. Advertised capability bits are observations
before final handshake validation, not proof of authentication or negotiation.

The snapshot is cleared on every callback exit, including application rejection,
exceptions, and callback-initiated close. Applications may retain their copied
structure. Rejected/closed handles follow the usual `SRT_EINVSOCK` lifetime;
group handles and setters return `SRT_EINVOP`. Null buffers/lengths and undersized
buffers return `SRT_EINVPARAM`. Existing `SRTO_PEERVERSION`, `SRTO_RCVLATENCY`,
`SRTO_PEERLATENCY`, the callback signature, and the SRT wire format are unchanged.

```c
static int admit_peer(void *opaque, SRTSOCKET socket, int handshake_version,
                      const struct sockaddr *peer, const char *stream_id)
{
    ROBOTWEAX_SRT_PEER_HANDSHAKE_V1 incoming;
    int size = sizeof incoming;
    (void)opaque; (void)handshake_version; (void)peer; (void)stream_id;
    if (srt_getsockflag(socket, SRTO_ROBOTWEAX_PEER_HANDSHAKE,
                        &incoming, &size) == SRT_ERROR || !incoming.available)
        return -1;
    /* Example policy: require SRT 1.4.0 and peer TSBPD sending capability. */
    if (incoming.srt_version < 0x00010400u ||
        !(incoming.flags & ROBOTWEAX_SRT_HSFLAG_TSBPD_SEND))
        return -1;
    /* Both delays are the peer's advertisements in milliseconds. */
    return 0;
}
/* Register on the listener before srt_listen: */
/* srt_listen_callback(listener, admit_peer, NULL); */
```

`SRTO_GROUPTYPE` is read-only and returns an `int32_t`. On a caller-created
or accepted group handle, it reports that group's `SRT_GTYPE_BROADCAST` or
`SRT_GTYPE_BACKUP` type, including while the group has no members. Group-handle
readback extends the [documented v1.5.7 socket-only contract](https://github.com/Haivision/srt/blob/v1.5.7/docs/API/API-socket-options.md#srto_grouptype).
On the provisional socket passed to `srt_listen_callback`, it reports the
incoming group declaration. Ordinary socket calls outside that callback
return `SRT_GTYPE_UNDEFINED`, preserving the separation between admission
metadata and eventual group membership. Both options reject writes.

`SRTO_MINVERSION` is a pre-connection `int32_t` encoded as `0x00XXYYZZ` and
defaults to SRT 1.0.0 (`0x00010000`). An explicitly advertised lower peer
version is rejected with `SRT_REJ_VERSION` in caller/listener and Rendezvous
handshakes. Independently, an integrated HSv5 HSREQ/HSRSP cannot coherently
claim a software version older than SRT 1.3.0; that malformed combination is
rejected with `SRT_REJ_ROGUE`, matching the selected compatibility target. An
omitted optional HSv5 response extension is not fabricated as version zero;
it therefore remains compatible with peers that legitimately omit the
response echo. Broadcast and Backup groups derive this policy for caller
members and listener-created mirrors. Robotweax Transport v0.1.0 also exposed the
real peer library version after its historical HSv4 setup; that behavior is not
part of the 0.2 production baseline. Version 0.2 preserves the
public 1.0.0 option default and the separate 1.3.0 HSv5 coherence floor; see
the [0.1-to-0.2 migration guide](migration-0.2.md).

`SRTO_DRIFTTRACER` is a post-connection Boolean, defaults to `true`, and gates
receiver-side TSBPD drift samples from forward unique DATA and KEEPALIVE
timestamps dynamically. Disabling it freezes drift correction without
discarding the negotiated TSBPD clock mapping; re-enabling it resumes
sampling. This is payload-agnostic—the transport never parses MPEG-TS PCR or
assumes 188/1316-byte framing.

In Live mode, positive `SRTO_MAXBW` selects the absolute pacing limit in
bytes per second, independently of the measured or configured input rate.
Only `SRTO_MAXBW=0` uses `SRTO_INPUTBW` (or automatic estimation) plus
`SRTO_OHEADBW`. Changing modes on an established connection takes effect
without resetting the input estimator. This follows the
[Haivision SRT 1.5.7 option contract](https://github.com/Haivision/srt/blob/899348d8318eb9a3c5a5b6ec43c4a1114288773a/docs/API/API-socket-options.md#srto_maxbw).

On an unfiltered Live connection without null-packet deletion, the automatic
estimate counts the SRT DATA header and any authentication tag for each queued
packet. This applies to standalone connections and to Backup and Broadcast
group members, including messages a member queues when it replays group
history after it joins or takes over. Group originals imported from an
external group transport keep payload-only accounting for now.
The estimate and the pacer both count SRT datagram
bytes, excluding IP and UDP headers. `SRTO_OHEADBW` still adds its percentage
after applying any minimum input bandwidth.

`SRTO_MININPUTBW` is a nonnegative post-connection `int64_t` floor for the
automatic input estimate. It takes effect only in relative
LiveCC mode when both `SRTO_MAXBW=0` and `SRTO_INPUTBW=0`; configured input
bandwidth, an absolute positive maximum, or the `SRTO_MAXBW=-1` one-gigabit
live ceiling retain their documented precedence. Groups derive and propagate
the value to current and future members.

`srt_connection_time` returns the socket-open instant in microseconds in the
same process-local monotonic epoch used by `srt_time_now` and source-time
metadata. The value is stable for the socket lifetime. Invalid, group, and
closed handles return `-1` with `SRT_EINVSOCK`; it is not a wall-clock value.

`SRTO_MSS` is a pre-bind `int32_t` and defaults to 1,500 bytes. Values from
76 through 1,500 are accepted. The value includes the IP, UDP, and SRT
headers, is advertised in the handshake, and both peers use the lower
advertised value. The transport subtracts 44 bytes for IPv4 or 64 bytes for
IPv6 when deriving its data-payload ceiling. Changing MSS also realigns the
compatible SRT buffer byte values to `MSS - 28`, matching the reference API's
packet-slot convention, and constrains `SRTO_PAYLOADSIZE`. MSS values above
1,500 remain unsupported until the fixed receive-datagram storage is extended
for jumbo packets. A remote UDP datagram that exceeds that storage is detected
and discarded as one indivisible message; its truncated prefix is never passed
to SRT packet decoding and does not break other sockets sharing the channel.

`SRTO_UDP_SNDBUF` and `SRTO_UDP_RCVBUF` are also pre-bind `int32_t` byte
counts. Positive values below the configured MSS are clamped to MSS.
The requested values are applied to `SO_SNDBUF` and `SO_RCVBUF` before
explicit listener binding or implicit caller binding; accepted sockets inherit
the listener values. Existing SRT option getters retain their configured byte
values (including the MSS minimum), independently of the kernel readback.

On Linux, macOS/BSD and Windows, every successful native buffer setting is
checked with `getsockopt`. The raw kernel value and the normalized effective
setting are distinct: Linux returns twice the setting for bookkeeping, so its
normalized value is half the raw value. Neither value guarantees that the
same number of application payload bytes fits in the queue; packet overhead
also consumes kernel buffer space.

An `ENOBUFS`/`WSAENOBUFS` capacity rejection triggers a bounded search between
the current buffer and the user's rejected request, with at most 32 native
set attempts including the original request. For a stable monotonic limit,
this finds the largest accepted argument below the request. Rounded values
do not prematurely stop the search; actual readback remains authoritative.
The existing buffer is retained if no growth succeeds. A rejected request to
shrink an existing buffer does not silently keep a larger size as success.
Other errors, invalid/failed readbacks, or a fallback that reduces the
original effective size remain errors. This policy applies to both created
and acquired UDP sockets. It does not query a presumed universal OS maximum,
change sysctls or request elevated privileges.

Explicit bind/acquire and ordinary caller setup defer socket-management logs
until internal locks have been released. The entries identify `send` or
`receive` and include `requested`, `effective`, raw `kernel` bytes, `attempts`
and `fallback`. Reduced settings and fallbacks use warning level; fully
satisfied requests use debug level. For example, a Linux request of 8388608
bytes limited to 212992 may report `requested=8388608 effective=212992
kernel=425984 bytes; attempts=1 fallback=no`. Applications can enable the
existing `SRT_LOGFA_SOCKMGMT` logger to collect these diagnostics. A shared
UDP channel is configured once, so this is channel setup information rather
than a separate allocation for each accepted SRT connection.

These limits apply to UDP kernel buffers (`SRTO_UDP_SNDBUF`/`SRTO_UDP_RCVBUF`).
SRT's own send/receive buffers (`SRTO_SNDBUF`/`SRTO_RCVBUF`), flow control and
TSBPD are separate and are not resized by this policy. Size buffers and
validate packet loss under realistic traffic; a successful bind alone does
not qualify throughput.

`SRTO_REUSEADDR` is a pre-bind boolean and defaults to `true`. Independent
IPv4 or IPv6 SRT sockets that bind the same exact address and port with
matching native UDP buffer settings share one UDP channel and its
destination-socket-ID
dispatcher. Setting reuse to `false`, using incompatible UDP settings, or
requesting a wildcard binding that conflicts with an existing in-process
binding fails with `SRT_EBINDCONFLICT`. A shared channel permits multiple
connections and survives until its last SRT owner closes; only one listener may
own the address at a time.
`SRTO_IPV6ONLY` is a pre-bind `int32_t` with the documented range `-1..1`.
The default `-1` retains the operating-system default for implicit binding and
for specific IPv6 addresses. An explicit bind to the IPv6 wildcard `::`
requires 0 for an IPv4/IPv6 dual-stack socket or 1 for an IPv6-only socket.
The binding registry includes that effective mode in overlap, sharing, and
`SRT_EBINDCONFLICT` decisions. Acquired IPv6 UDP sockets report their actual
native `IPV6_V6ONLY` value, and bound sockets report the effective native mode
instead of the original `-1` preset.
`SRTO_IPTTL` and `SRTO_IPTOS` are pre-bind `int32_t` options. TTL accepts
1–255 and defaults to 64; TOS accepts 0–255 and defaults to `0xB8`. Robotweax
maps them to `IP_TTL`/`IP_TOS` for IPv4 and, where available,
`IPV6_UNICAST_HOPS`/`IPV6_TCLASS` for IPv6. Before binding, getters return
the configured preset; afterwards they inspect the actual native UDP socket.
Explicit and implicit binds, acquired sockets, accepted sockets, and
connection-group members use the same configuration path. Exact shared binds
may reuse a UDP channel only when these values also match.

Winsock does not expose `IPV6_TCLASS` as a settable IPv6 socket option.
Robotweax therefore leaves the unmodified `0xB8` preset unapplied so ordinary
Windows IPv6 binding and acquisition remain usable. An explicitly configured
IPv6 `SRTO_IPTOS` value fails when the IPv6 family becomes known with
`SRT_EINVOP`; it is never silently reported as applied. A bound getter returns
the untouched preset in the default case. Windows IPv4 TOS and IPv4/IPv6 TTL
remain native. A future Windows QoS-flow backend can close this platform gap
without changing the public option ABI.
`SRTO_BINDTODEVICE` is deliberately platform-specific. On Linux it maps to
`SO_BINDTODEVICE`, accepts an empty name or at most 15 interface-name bytes,
and preserves native permission/device errors at bind time. Its getter follows
the v1.5.7 fixed 16-byte buffer contract and inspects the native socket after
binding. On macOS and Windows, and on every group handle, get/set fail with
`SRT_EINVOP`; Robotweax does not claim a portable effect that the operating
system cannot provide. Per-member group endpoint configuration may still set
the option for Linux member sockets.

**Release boundary:** The per-endpoint `SRTO_GROUPMINSTABLETIMEO` override
described below is available from 0.3.1. Published v0.3.0 supports only the
group-wide minimum and rejects this endpoint override with `SRT_EINVPARAM`.
See the [0.3.1 release notes](release-notes-0.3.1.md).

The `SRT_SOCKOPT_CONFIG` matrix supports `SRTO_GROUPMINSTABLETIMEO`
per-endpoint overrides for caller Backup members (60–5000 ms, `int32_t`).
Endpoints without an override inherit the group minimum; Broadcast endpoints
reject the override. It additionally accepts
`SRTO_PASSPHRASE`, `SRTO_PBKEYLEN`, `SRTO_ENFORCEDENCRYPTION`,
`SRTO_PACKETFILTER`, `SRTO_PAYLOADSIZE`, `SRTO_ROBOTWEAX_SESSIONAUTH` and
`SRTO_ROBOTWEAX_PATHID`, plus `SRTO_CRYPTOMODE` and `SRTO_MAXREXMITBW`
in their enabled build profiles. These are ABI-neutral endpoint extensions. Applications may set
`SRTO_PASSPHRASE`, `SRTO_PBKEYLEN` and `SRTO_ENFORCEDENCRYPTION`, together with
`SRTO_KMREFRESHRATE`, `SRTO_KMPREANNOUNCE`, and `SRTO_PEERIDLETIMEO`, on an
unopened group handle. Every future member receives one bounded copy before
connect; later changes fail with `SRT_ECONNSOCK`, and the passphrase remains
write-only. Crypto state, timestamps, ACKs, and rotation remain independent per
member.
`SRTO_RENDEZVOUS` is a pre-connection boolean: rendezvous
connect requires an explicitly bound socket, and listen/accept is invalid in
that mode. `SRTO_TRANSTYPE=SRTT_FILE` is a pre-bind bundle that selects
FileCC, maximum payload, buffer-mode extraction, and disables the live-only
TSBPD/TLPKTDROP/periodic-NAK behavior. The Robotweax extension
`SRTO_TRANSTYPE=SRTT_SENSOR` (`3`) is a pre-bind shortcut for the versioned
`fec-sensor-v1,cols:4,rows:1,arq:never` filter and its Live/Message sensor
bundle. Set it on both caller and listener before bind/connect. It negotiates
the same filter as `SRTO_PACKETFILTER` with that exact string, so the two
configuration styles interoperate; `SRTO_TRANSTYPE` reads back `SRTT_SENSOR`
for either style. Switching to `SRTT_LIVE` or `SRTT_FILE` clears the sensor
filter and selects that type's normal bundle. `SRTT_INVALID` remains `2`.
`SRTO_TRANSTYPE=SRTT_CONTROL` (`4`) selects Robotweax's versioned,
reliable ordered-message profile with FileCC, no TSBPD, and a distinct
`control-v1` handshake identity. Both endpoints must opt in. See
[Reliable control-message profile](control-profile.md).
`SRTO_MESSAGEAPI` may select message
extraction before connection; the STREAM handshake flag is derived from that
same value. `SRTO_LINGER` accepts `struct linger`: live mode defaults to
`{0, 0}` and file mode to `{1, 180}`. Synchronous close waits for send-buffer
drain within that deadline. With linger enabled, a Live TSBPD sender also
allows time for peer playout within the same deadline. With `SRTO_SNDSYN=false`,
close returns in `SRTS_CLOSING` and a shared lifecycle worker waits for the
same conditions. `SRTO_LOSSMAXTTL` is a nonnegative, runtime-mutable `int32_t`.
Its default of zero reports new gaps immediately. A positive value enables
packet-count-based Fresh-Loss aging and bounds the adaptive receive reorder
tolerance; it does not initialize the current tolerance to the bound.
Increasing the bound preserves the current estimator, while reducing it clamps
the current value. Accepted sockets inherit the listener's value.
Default-off [compiled packet-filter builds](experimental-filters.md) additionally
accept exact locally compiled versioned names, with explicit bilateral selection.
The initial binding is cleartext individual Live Message Caller/Listener only.

`SRTO_PACKETFILTER` accepts up to 512 bytes using
`fec,cols:N[,rows:N][,layout:even|staircase][,arq:never|onreq|always]`.
A zero-length string clears the configured FEC filter.
Enabling it reserves the four-byte FEC control header from the maximum live
payload and participates in HSv5 negotiation. Row, Column, and recursively
composed Matrix paths are supported for Caller/Listener and Rendezvous in the
documented Live/Message combinations. File/Stream plus FEC, arbitrary filter
plugins, and unbounded geometry are not supported. See
[Packet filters and FEC](packet-filter.md).

`SRTO_CONGESTION` is a pre-connection, write-only string option. The default build accepts
`"live"` or `"file"` without the terminating NUL byte. A zero-length string
selects `"live"`. Opt-in
[experimental controller builds](experimental-controllers.md) also accept
locally compiled names and require explicit bilateral confirmation. Directly
setting it changes only the congestion controller; `SRTO_TRANSTYPE` remains
the recommended way to select the complete live/file option bundle. FileCC is
advertised with the optional HSv5 type-6 CONFIG extension. An absent request
means LiveCC, and unequal peers reject the connection with
`SRT_REJ_CONGESTION`. A successful responder is not required to echo an
accepted CONFIG extension; if it supplies one, the value must match. FileCC
supports NAK and flight-tail RTO recovery, dynamic bandwidth limits, and
Caller/Listener or Rendezvous within the combinations documented in
[File/Stream mode](file-mode.md). Large-BDP and long-duration deployment
behavior must be validated for the intended network.

On a standard Live connection, `SRTO_TSBPDMODE=false` disables local
receive-side playout delay. A caller with the option disabled omits both TSBPD
flags in its handshake request. A listener can honor the caller's requested
playout delay even when its own receive-side delay is disabled.

`SRTO_SENDER` is a pre-connection boolean and defaults to `false`. It remains a
compatible directional hint for role-sensitive packet-filter peers and is not
a handshake-generation selector. It supports round-trip get/set behavior until
connection establishment; later sets fail with `SRT_ECONNSOCK`. In v0.1.0 it
also selected the independent post-connect HSv4 data role; positive HSv4 setup
is absent from 0.2, but the public option remains supported for its modern
directional uses.

`SRTO_GROUPCONNECT` is a pre-connection boolean on listener sockets and
defaults to `false`. Robotweax accepts both the one-byte C++ `bool` form and
the compatible four-byte 0/1 integer form; other values are rejected. A getter
with at least four bytes of storage returns the complete `int32_t` value and
sets the output length to four. A one-byte getter retains the compact `bool`
representation. When enabled before `srt_listen`, compatible Broadcast and Backup membership
requests create listener-scoped mirror groups. As in libsrt 1.5.7,
pre-connection listener options and `srt_listen_callback` must be set before
`srt_listen`; attempts to change them while listening fail with
`SRT_ECONNSOCK`. A callback registered before listening may adjust options on
each provisional accepted connection, for example to select a passphrase for
that caller. Calling `srt_accept_bond` over multiple listeners explicitly
places them in one bond domain, allowing members received through different
listeners to join the same mirror. The first connected member makes the group
available through `srt_accept` or `srt_accept_bond`; subsequent members join
the same mirror without an additional accept result. A listener callback may
change the option on its provisional connection before the conclusion is
interpreted. Unsupported types, inconsistent group metadata, and allocation
or admission failures are rejected transactionally with the group rejection
reason.

Broadcast and Backup group handles own `SRTO_SNDSYN`, `SRTO_RCVSYN`, `SRTO_SNDTIMEO`,
and `SRTO_RCVTIMEO`. These values control the logical group operation; they do
not mutate the independently scheduled member transports. A mirror group
created by a listener inherits the listener's four logical I/O values before
its first member is published. The synchronization booleans accept both the
one-byte C `bool` representation and the compatible four-byte integer
representation. Broadcast and Main/Backup payload I/O are implemented.
Group-wide security and peer-idle defaults apply to subsequently created
members. See [Connection Groups](connection-groups.md) for inheritance and
failover boundaries.

`SRTO_STREAMID` is a pre-connection string with an empty default and a maximum
length of 512 bytes. The Caller sends a non-empty value in the HSv5 type-5
extension. The Listener reads it from the connected socket returned by
`srt_accept`; it is not inherited from the listening socket. A registered
`srt_listen_callback` receives the same value as a NUL-terminated argument
before final connection admission, and the provisional socket exposes it
through `srt_getsockflag`. The callback may change connection-stage options for
that accepted socket without changing the listening socket. Getters require
space for the value plus a terminating NUL and report the exact value length.
Although the protocol initiator can also send this extension in Rendezvous,
the resulting winner depends on the cookie-selected initiator role, so the
option is intentionally documented as unsuitable for deterministic Rendezvous
routing.

`SRTO_ISN` is a read-only `int32_t` containing the socket's 31-bit initial
data sequence number. A socket's generated ISN is unpredictable: it comes from
a keystream keyed by the cryptographic provider, not from the socket ID. It is
stable throughout the socket lifetime. In a classic caller/listener
connection, the accepted socket exposes the negotiated caller ISN; in
rendezvous mode, each socket exposes its local directional ISN.
Attempts to set the option fail with `SRT_EINVOP`.

`SRTO_EVENT`, `SRTO_SNDDATA`, and `SRTO_RCVDATA` are read-only `int32_t`
options for individual sockets. `SRTO_EVENT` returns the currently active
combination of `SRT_EPOLL_IN`, `SRT_EPOLL_OUT`, and `SRT_EPOLL_ERR` from the
same readiness snapshot used by the public epoll API, including TSBPD delivery
deadlines and terminal states. `SRTO_SNDDATA` reports the number of packets
still retained in the unacknowledged send ring. `SRTO_RCVDATA` reports occupied
receive-ring packets, including data buffered ahead of its TSBPD playout time;
it therefore describes buffer occupancy rather than immediate application
readability. Before a runtime exists, both packet counts are zero. Setting any
of the three options, or retrieving them from a connection-group handle, fails
with `SRT_EINVOP`.

## Optional retransmission bandwidth limit

Since 0.2.8 builds can enable `-DENABLE_MAXREXMITBW=ON`. This extension is
default-off; default packages do not enable it. It exposes
`SRTO_MAXREXMITBW=63` and sets `SRTO_E_SIZE=64`, independently of the AES-GCM
build switch. Both the library and consumers must use matching feature flags;
exported CMake targets and pkg-config metadata propagate the enabled flag.

The option accepts `int64_t` values in bytes/second and is readable/writable
before or after connection establishment. Default `-1` disables this additional
limit; `0` prohibits DATA retransmissions; positive values limit retransmission
traffic while preserving normal DATA and control/FEC traffic. Values below `-1`
and incorrect setter widths fail without changing the value. This local sender
policy does not require peer negotiation or change the wire format.

Packet cost is the exact retained protected DATA payload (including a GCM tag,
when present) plus the 16-byte SRT header. IP and UDP headers are excluded,
following the documented option contract rather than upstream's fixed IPv4
network-overhead accounting. Existing overall pacing/flow/congestion limits
continue to apply. Live and File connections use the same retransmission gate.

Each socket/member has its own token bucket. Capacity is the greater of 1500
bytes and 100 ms of the configured rate. This allows bounded bursts; it is not
a strict limit for every short interval. Changing the limit clears accumulated
credit and fractional state; setting the same value retains them. Positive
limits initially wait for enough credit for the exact candidate packet. Low
rates retain a one-packet capacity, and raising the rate recomputes capacity
without preserving an enlarged historical burst interval.

Tokens are debited once, after UDP successfully accepts a complete datagram.
Local would-block retries reuse immutable wire bytes and do not debit on failure.
A limit change applies to queued retries too: a retry without sufficient credit is
canceled and its pending loss work restored, allowing other traffic to progress.
This includes immediate suppression after switching to zero. ACK/TTL/TLPKTDROP retirement still cancels stale retries.
Returning to a positive or unlimited limit wakes the sender. Budget waits use a
calculated packet-availability deadline; zero relies on ordinary protocol work
and option changes, rather than immediate retransmission polling.

Group setters update extant members and the late-join template. Listener and
accepted-group templates carry the limit; member configuration can override it.
The configured value is a per-member budget, not an aggregate group budget.
Disabling retransmission can prevent successful loss recovery, especially for
File transfers; this is an explicit application policy, not a packet-drop mode.

## Optional group path labels

Release 0.2.9 adds `SRTO_ROBOTWEAX_PATHID_REQUIRED` (`0x01000006`,
boolean, default false) and `SRTO_ROBOTWEAX_PATHID` (`0x01000007`, 1–32 opaque
bytes per caller endpoint). Both are pre-setup options; group-wide labels are
rejected. See the canonical [group path identifier contract](group-path-identifiers.md)
for two-sided configuration, unsupported combinations and the versioned getter.
These options were introduced in 0.2.9 and are absent from v0.2.8 artifacts.
`SRTO_ROBOTWEAX_PATHID_POLICY` (`0x0100000e`, int32, default OFF) is the same
setting with a third, listener-only value `IF_OFFERED` that admits labeled and
unlabeled peers on one listener; it was introduced in 0.3.0.


## Optional standby RTT monitoring

`SRTO_ROBOTWEAX_STANDBYRTT_REQUIRED` (`0x01000008`, bool, default false) is a
pre-setup option for bilateral Robotweax Backup Live Message Caller/Listener
groups with TSBPD. It requires an enabled listener group admission and fails
unsupported or one-sided activation explicitly. It adds bounded monitoring
traffic without changing ordinary RTT, liveness, reliability or send authority.
See the [standby RTT contract](standby-rtt-foundation.md) for configuration,
resource limits, unauthenticated-control scope and the separate versioned getter.
It was introduced in 0.2.9 and is absent from v0.2.8 artifacts.
`SRTO_ROBOTWEAX_STANDBYRTT_POLICY` (`0x0100000f`, int32, default OFF) is the
same setting with a third, listener-only value `IF_OFFERED` that admits peers
with or without standby RTT on one listener; it was introduced in 0.3.0.

`SRTO_ROBOTWEAX_MCAST_GROUP` (`0x01000011`, `sockaddr_in`/`sockaddr_in6`,
PRE-BIND, listener) names the UDP multicast group and port a multicast
dispatch sender transmits to and enables dispatch admission on that listener.
The address must be multicast with a nonzero port and the same family as the
listener binding. `SRTO_ROBOTWEAX_MCAST_IFACE` (`0x01000012`, `sockaddr`, PRE,
both sides) selects the local multicast interface, by address for IPv4 and by
`sin6_scope_id` for IPv6; the listener announces it as a hint and a receiver's
own value takes precedence. `SRTO_ROBOTWEAX_MCAST_TTL` (`0x01000013`, int32
0..255, default 1, PRE, listener) is the multicast hop limit. In the
independent-source profile (`SRTO_ROBOTWEAX_MCAST_INDEPENDENT`) these three
options are frozen at bind like the profile's other pre-bind options: a later
change fails with `SRT_EBOUNDSOCK` on a bound socket and with `SRT_ECONNSOCK`
on a listening or connected one.
`SRTO_ROBOTWEAX_MULTICAST` (`0x01000010`, char[1..512], listen callback only)
is the per-join admission key a callback sets, together with
`SRTO_ROBOTWEAX_GROUPDOMAIN`, to admit a `ROBOTWEAX_SRT_GTYPE_MULTICAST`
proposal; it is readable inside the callback and rejected anywhere else.
`SRTO_ROBOTWEAX_MCAST_REXMIT_THRESHOLD` (`0x01000014`, int32 0..16, default 0,
POST, dispatch sender group only) is the number of distinct receivers that
must ask for a repeat of one packet within a couple of round trips before the
sender repeats it once on the multicast path instead of once more per
receiver. Suppression starts only after local UDP acceptance; repeated NAKs
use unicast. After a multicast attempt, window expiry restores unicast until
the bounded tally entry is evicted. A value of 0 keeps every repeat unicast.
On a coordinated sender group (`SRTO_ROBOTWEAX_MCAST_COORDINATED`) the option
reads 0 and only 0 can be set; any other value fails with `SRT_EINVOP`.
`SRTO_ROBOTWEAX_MCAST_STATS`
(`0x01000015`, read-only, `ROBOTWEAX_SRT_MCAST_STATS_V1`, dispatch groups
only) reports the multicast-path counters described in
[Connection groups](connection-groups.md#multicast-dispatch-groups).
These six are experimental and available from 0.3.2. See
[multicast dispatch groups](connection-groups.md#multicast-dispatch-groups).

`SRTO_ROBOTWEAX_MCAST_INDEPENDENT` (`0x01000018`, bool, default false,
PRE-BIND) selects required fixed-source negotiation on the multicast Listener
and receiver group. Both sides must select it. The Listener also sets
`SRTO_ROBOTWEAX_MCAST_SOURCE` (`0x01000019`, `sockaddr_in`, PRE-BIND), a
concrete local source address and UDP port; port zero chooses an ephemeral
source port at listen. The endpoint must not be the control socket's own bind,
nor share its port with a wildcard control bind (`SRT_EINVPARAM` at listen);
see [independent IPv4 source](connection-groups.md#independent-ipv4-source-opt-in).
Readback after listen returns the actual bound endpoint,
also readable on the sender group. Before the option is set, readback fails
with `SRT_EINVPARAM`, like the other multicast address options; between the
set and listen it returns the configured value; after the Listener is closed
the option is no longer readable (`SRT_EINVSOCK`). Receivers cannot set this
Listener source.
Set all multicast network options before binding in this profile. Unicast bind
and peer selection continue through the existing APIs, and control/repair
remain on that channel. The initial opt-in profile supports IPv4 with a single
Listener; it provides no automatic fallback. See
[independent IPv4 source](connection-groups.md#independent-ipv4-source-opt-in).

`SRTO_ROBOTWEAX_MCAST_COORDINATED` (`0x0100001a`, bool, default false,
Listener-local PRE-BIND) selects group-owned original emission with the existing
fixed-source wire format. It requires independent-source configuration and
positive `SRTO_MAXBW`, interpreted as multicast wire bytes per second. Transport
POST changes are refused after listen/enrollment; application I/O flags remain
mutable. Only solo Live messages and up to 64 members are supported. Source
capacity determines send readiness; unavailable members can be detached with
`SRT_GST_BROKEN` / `SRT_ECONNLOST` group data while their control sockets remain
connected. See [coordinated IPv4 sender](connection-groups.md#coordinated-ipv4-sender-opt-in)
for admission, key readiness, late joins, error and resource limits.

## ARQ-first FEC and the tail loss probe (opt-in, sender-local)

Available from 0.3.2 as regular opt-in options; both defaults remain unchanged.

`SRTO_ROBOTWEAX_FECPOLICY` (`0x01000016`, int32, PRE, default
`ROBOTWEAX_SRT_FECPOLICY_ALWAYS` = 0) selects how a sender with a negotiated
FEC filter emits its parity. `ALWAYS` is today's behaviour: every ready
repair packet is sent. `ROBOTWEAX_SRT_FECPOLICY_ARQFIRST` (1), "ARQ-first
FEC", sends FEC parity only while a retransmission could not arrive within the
latency window; otherwise it relies on ARQ. Parity is withheld while
`2 + 2·srtt + 4·rttvar + 20 + 5 ms < negotiated peer receive delay`.
The sender uses its own RTT estimate and sends full parity when the condition
is not met or while no RTT sample exists. A withheld repair packet is consumed, not delayed; the receiver
already tolerates a missing repair, so the filter string, handshake and wire
format are unchanged and the peer needs nothing.

`SRTO_ROBOTWEAX_TAILPROBE` (`0x01000017`, bool, PRE, default false) enables
the sender tail loss probe (the established term from TCP TLP,
[RFC 8985](https://www.rfc-editor.org/rfc/rfc8985.html)): after the sender
goes idle with packets in flight, it resends the last packet so the receiver
can detect a lost tail. The probe is armed only while ARQ-first FEC currently
withholds parity. It is due when no original has been submitted for
`max(2·srtt, 10 ms)`, capped at 120 ms, fires only while the send buffer still
holds unacknowledged packets, costs one source-sized datagram carrying the
ordinary retransmitted flag and original timestamp, and is limited to three
due times per idle period; only a new original restarts the period, while
ACKs, NAKs, retransmissions and probes leave it alone.

Cold start: the first probe interval uses the smoothed RTT at submission of
the last original. Each subsequent interval uses the RTT when the previous
due time is evaluated. A new RTT sample does not reschedule an existing due
time. Before any measured RTT, the first interval is the full 120 ms cap,
even if a shorter RTT is measured shortly afterwards. This can prevent timely
tail recovery on a short stream. With no measured RTT feedback, parity remains
enabled and the probe is disarmed; a partial first FEC matrix may still lose
its final packets.

Acceptance, enforced when the option is set and re-checked at connection
setup: `ARQFIRST` requires `SRTT_LIVE`, TSBPD on, the live congestion
controller, no rendezvous, no group socket or member, and an enabled `fec`
filter with `arq:always` and `rows >= 2` (a matrix geometry, for example
`fec,cols:8,rows:8,layout:even,arq:always`). The sensor profile
(`fec-sensor-v1`), `rwx-` experimental filters, file and control modes reject
it. `SRTO_ROBOTWEAX_TAILPROBE=true` is accepted only while the policy is
`ARQFIRST`, and the policy cannot return to `ALWAYS` while the probe is on.
Set the filter first, then the policy, then the probe; a later change that
would leave this bundle fails with `SRT_EINVPARAM` and changes nothing, and
a negotiated filter that no longer satisfies it fails connection setup. Both
options are sender-local and never negotiated. Two Robotweax statistics
counters, `parity_withheld` and `tail_probes_sent`, record the withheld
repair packets and the queued probes; `SRT_TRACEBSTATS` is unchanged.

Validation includes unit tests, demo loopback smoke tests and real-UDP tail-loss
tests with Matrix 8×8, measured RTT and a 400 ms receive delay, including CTR/GCM.
Missing-feedback cases explicitly retain the cold-start limitation. See
[ARQ-first FEC and tail loss probes](arq-first-fec.md#validation-scope) for
the exact workload and commands. No general traffic-reduction percentage or
universal delivery deadline is claimed.

## Group admission callback migration (since 0.2.8)

A listen callback admitting a group member must authorize it and set a nonzero
`uint64_t` `SRTO_ROBOTWEAX_GROUPDOMAIN` on the provisional socket before
returning success. Returning zero alone rejects the group member, unlike the
Haivision callback contract. Use `SRTO_ROBOTWEAX_PEERGROUP` only as proposed
peer metadata, never as proof of authorization. Later members must match the
application's admission domain. Ordinary non-group callbacks are unaffected;
listeners without a callback use the documented automatic group admission.
See [group admission](connection-groups.md) for the complete domain contract.

## Option inventory

Generated from the corrected `compat/srt-1.5.7-api.json` inventory. Defaults
are unconnected Live-profile defaults unless a profile map is shown. Units and
interactions are defined in the option prose above and manifest scope fields;
latencies/timeouts are milliseconds, bandwidths bytes/second, buffers bytes,
FC/reorder limits packets. An omitted numeric maximum means the value type's
limit, subject to the documented cross-option constraints; it does not mean
an unbounded resource allocation.

PRE-BIND means before explicit or implicit binding; PRE means before
connect/listen; POST permits changes after establishment. Read-only observations
are not configurable defaults. Boolean setters accept bool or int32 0/1;
getters normally return bool (GROUPCONNECT also supports int32 readback).

Group derivation: logical I/O belongs to the group. Other supported writable
options form the member template before first open; only supported runtime
options propagate afterwards. Most getters derive from the first extant
member, or the unopened template when empty. This does not make every socket
option meaningful for groups: see [group option and endpoint constraints](connection-groups.md)
and the endpoint allow-list above. GROUPCONNECT is listener admission;
GROUPMINSTABLETIMEO cannot be set on ordinary/listener sockets; caller Backup
endpoints may override it through `srt_config_add` before connection.

| Option | Value type | Default | Range / size | Set stage | Access | Group behavior |
| --- | --- | --- | --- | --- | --- | --- |
| `SRTO_MSS` | `int32_t` | 1500 | 76 … 1500 | PRE-BIND | R/W | See group derivation above |
| `SRTO_SNDSYN` | `bool` | true | false / true | POST | R/W | Logical group I/O |
| `SRTO_RCVSYN` | `bool` | true | false / true | POST | R/W | Logical group I/O |
| `SRTO_ISN` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | See group derivation above |
| `SRTO_FC` | `int32_t` | 25600 | 32 … type maximum | PRE | R/W | See group derivation above |
| `SRTO_SNDBUF` | `int32_t` | 12058624 | positive bytes; rounded to ≥32 packet slots | PRE-BIND | R/W | See group derivation above |
| `SRTO_RCVBUF` | `int32_t` | 12058624 | positive bytes; ≥32 slots, capped by FC | PRE-BIND | R/W | See group derivation above |
| `SRTO_LINGER` | `linger` | {"live": {"enabled": false, "seconds": 0}, "file": {"enabled": true, "seconds": 180}} | seconds ≥ 0 | POST | R/W | See group derivation above |
| `SRTO_UDP_SNDBUF` | `int32_t` | 65536 | 1 … type maximum | PRE-BIND | R/W | See group derivation above |
| `SRTO_UDP_RCVBUF` | `int32_t` | 12288000 | 1 … type maximum | PRE-BIND | R/W | See group derivation above |
| `SRTO_RENDEZVOUS` | `bool` | false | false / true | PRE | R/W | Group setter rejected |
| `SRTO_SNDTIMEO` | `int32_t` | -1 | -1 … type maximum | POST | R/W | Logical group I/O |
| `SRTO_RCVTIMEO` | `int32_t` | -1 | -1 … type maximum | POST | R/W | Logical group I/O |
| `SRTO_REUSEADDR` | `bool` | true | false / true | PRE-BIND | R/W | See group derivation above |
| `SRTO_MAXBW` | `int64_t` | -1 | -1 … type maximum | POST | R/W | See group derivation above |
| `SRTO_STATE` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | Group observation |
| `SRTO_EVENT` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | Socket only |
| `SRTO_SNDDATA` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | Socket only |
| `SRTO_RCVDATA` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | Socket only |
| `SRTO_SENDER` | `bool` | false | false / true | PRE | R/W | See group derivation above |
| `SRTO_TSBPDMODE` | `bool` | true | false / true | PRE | R/W | See group derivation above |
| `SRTO_LATENCY` | `int32_t` | 120 | 0 … 65535 | PRE | R/W | See group derivation above |
| `SRTO_INPUTBW` | `int64_t` | 0 | 0 … type maximum | POST | R/W | See group derivation above |
| `SRTO_OHEADBW` | `int32_t` | 25 | 5 … 100 | POST | R/W | See group derivation above |
| `SRTO_PASSPHRASE` | `byte_string` | empty | empty or 10–80 bytes | PRE | W | See group derivation above |
| `SRTO_PBKEYLEN` | `int32_t` | 0 | 0, 16, 24, 32 | PRE | R/W | See group derivation above |
| `SRTO_KMSTATE` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | See group derivation above |
| `SRTO_IPTTL` | `int32_t` | 64 | 1 … 255 | PRE-BIND | R/W | See group derivation above |
| `SRTO_IPTOS` | `int32_t` | 184 | 0 … 255 | PRE-BIND | R/W | See group derivation above |
| `SRTO_TLPKTDROP` | `bool` | true | false / true | PRE | R/W | See group derivation above |
| `SRTO_SNDDROPDELAY` | `int32_t` | 0 | -1 … type maximum | POST | R/W | See group derivation above |
| `SRTO_NAKREPORT` | `bool` | true | false / true | PRE | R/W | See group derivation above |
| `SRTO_VERSION` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | See group derivation above |
| `SRTO_PEERVERSION` | `int32_t` | 0 | Observation / see contract | read-only | R | See group derivation above |
| `SRTO_CONNTIMEO` | `int32_t` | 3000 | 0 … type maximum | PRE | R/W | See group derivation above |
| `SRTO_DRIFTTRACER` | `bool` | true | false / true | POST | R/W | See group derivation above |
| `SRTO_MININPUTBW` | `int64_t` | 0 | 0 … type maximum | POST | R/W | See group derivation above |
| `SRTO_SNDKMSTATE` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | See group derivation above |
| `SRTO_RCVKMSTATE` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | See group derivation above |
| `SRTO_LOSSMAXTTL` | `int32_t` | 0 | 0 … type maximum | POST | R/W | See group derivation above |
| `SRTO_RCVLATENCY` | `int32_t` | 120 | 0 … 65535 | PRE | R/W | See group derivation above |
| `SRTO_PEERLATENCY` | `int32_t` | 0 | 0 … 65535 | PRE | R/W | See group derivation above |
| `SRTO_MINVERSION` | `int32_t` | 65536 | 0 … 16777215 | PRE | R/W | See group derivation above |
| `SRTO_STREAMID` | `string` | empty | ≤ 512 bytes | PRE | R/W | See group derivation above |
| `SRTO_CONGESTION` | `string` | live | live, file | PRE | W | See group derivation above |
| `SRTO_MESSAGEAPI` | `bool` | true | false / true | PRE | R/W | See group derivation above |
| `SRTO_PAYLOADSIZE` | `int32_t` | 1316 | 0 … 1456 | PRE | R/W | See group derivation above |
| `SRTO_TRANSTYPE` | `int32_t` | 0 | 0, 1, 3, 4 | PRE-BIND | R/W | See group derivation above |
| `SRTO_KMREFRESHRATE` | `int32_t` | 0 | 0 … type maximum | PRE | R/W | See group derivation above |
| `SRTO_KMPREANNOUNCE` | `int32_t` | 0 | 0 … type maximum | PRE | R/W | See group derivation above |
| `SRTO_ENFORCEDENCRYPTION` | `bool` | true | false / true | PRE | R/W | See group derivation above |
| `SRTO_IPV6ONLY` | `int32_t` | -1 | -1 … 1 | PRE-BIND | R/W | See group derivation above |
| `SRTO_PEERIDLETIMEO` | `int32_t` | 5000 | 0 … type maximum | PRE | R/W | See group derivation above |
| `SRTO_BINDTODEVICE` | `string` | empty | ≤ 15 bytes | PRE-BIND | R/W | Socket only |
| `SRTO_GROUPCONNECT` | `int32_t` / bool | false | 0 / 1 | PRE | R/W | Listener admission; group setter rejected |
| `SRTO_GROUPMINSTABLETIMEO` | `int32_t` | 60 | 60 … 5000 | PRE | R/W | Backup group before open; caller member override via endpoint config |
| `SRTO_GROUPTYPE` | `int32_t` | Observed / see contract | Observation / see contract | read-only | R | Group observation |
| `SRTO_PACKETFILTER` | `string` | empty | ≤ 512 bytes | PRE | R/W | See group derivation above |
| `SRTO_RETRANSMITALGO` | `int32_t` | 1 | 0 … 1 | PRE | R/W | See group derivation above |
| `SRTO_CRYPTOMODE (opt-in)` | `int32_t` | 0 | 0, 1, 2 | PRE | R/W | See group derivation above |
| `SRTO_MAXREXMITBW (opt-in)` | `int64_t` | -1 | -1 … type maximum | POST | R/W | See group derivation above |

PAYLOADSIZE 0 selects `min(1316, effective payload limit)`; MSS, address family,
GCM and FEC/session-auth overhead can lower the effective limit. The API FC
minimum is 32, distinct from the wire handshake's minimum of 2. KMREFRESHRATE
and KMPREANNOUNCE use 0 as the default sentinel (effective 16,777,216 and
4,096 packets); initialization and half-refresh constraints still apply.
PASSPHRASE accepts empty or 10–80 bytes, never a truncated secret. The
TRANSTYPE callback exception is described above. Optional CRYPTOMODE and
MAXREXMITBW require their respective build flags; they remain excluded from
the default Haivision API profile.

### Robotweax extension inventory

These options occupy a separate namespace and do not alter the upstream
`SRTO_E_SIZE`. Metadata is local unless the row explicitly says bilateral.

| Option (suffix after `SRTO_ROBOTWEAX_`) | ID | Type / default | Range / access / stage | Group behavior |
| --- | --- | --- | --- | --- |
| VERSION | 0x01000001 | int32 / loaded version | Read-only, valid handle | Local group query |
| CRYPTO_BACKEND | 0x01000002 | int32 / configured backend | Read-only: 1 OpenSSL, 2 BCrypt, 3 development Mbed TLS | Local group query |
| SESSIONAUTH | 0x01000003 | bool / false | R/W, PRE; bilateral Caller/Listener, passphrase + enforced encryption | Member template; endpoint override accepted |
| PEERGROUP | 0x01000004 | int32 / SRT_INVALID_SOCK for non-group | Read-only provisional listen-callback metadata | Proposed remote ID; not authorization |
| GROUPDOMAIN | 0x01000005 | uint64 / unset (0) | Readable (0 outside callback); nonzero set only during group listen callback | Required application-authorized admission domain; local only |
| PATHID_REQUIRED | 0x01000006 | bool / false | R/W, PRE; bilateral | Caller group and listener; no automatic fallback |
| PATHID | 0x01000007 | bytes / empty | R/W, PRE; 0 clears, 1–32 bytes | Caller endpoint configuration; group-wide label rejected |
| STANDBYRTT_REQUIRED | 0x01000008 | bool / false | R/W, PRE; bilateral Backup Live/Message with TSBPD | Group/listener template; endpoint configuration rejected |
| PATHID_POLICY | 0x0100000e | int32 / OFF | R/W, PRE; OFF, REQUIRED (= PATHID_REQUIRED), IF_OFFERED listener-only | Caller group OFF/REQUIRED; accepted sockets report the negotiated result |
| STANDBYRTT_POLICY | 0x0100000f | int32 / OFF | R/W, PRE; OFF, REQUIRED (= STANDBYRTT_REQUIRED), IF_OFFERED listener-only | Backup group OFF/REQUIRED; accepted sockets report the negotiated result |
| FECPOLICY | 0x01000016 | int32 / ALWAYS (0) | R/W, PRE; ARQFIRST (1) only with live TSBPD, no rendezvous, `fec` filter `arq:always` and `rows >= 2`; sender-local, not negotiated | Group sockets and members reject ARQFIRST |
| TAILPROBE | 0x01000017 | bool / false | R/W, PRE; only together with FECPOLICY = ARQFIRST; sender-local | Group sockets and members reject true |
| DONTFRAG | 0x01000024 | int32 / 0 | R/W, PRE-BIND; 0 (OS default) or 1 (force Don't-Fragment: `IP_PMTUDISC_DO` / `IPV6_PMTUDISC_DO` on Linux, `IP_DONTFRAG` / `IPV6_DONTFRAG` on BSD/macOS, `IP_DONTFRAGMENT` / `IPV6_DONTFRAG` on Windows); fails `SRT_EINVOP` if unsupported | Rejected on group handles (`SRT_EINVOP`) |
| PMTU_STATS | 0x01000025 | `ROBOTWEAX_SRT_PMTU_STATS_V1` | Read-only cumulative snapshot (`abi_version=1`, `dontfrag_active`, `oversize_send_drops`, `last_refused_bytes`, `last_system_error`). Compare the native error with `EMSGSIZE` on POSIX or `WSAEMSGSIZE` on Windows. No clear-on-read | Rejected on group handles (`SRT_EINVOP`) |

On macOS before 15, `IPV6_DONTFRAG` protects native IPv6 traffic only.
On a socket that can send to IPv4-mapped addresses, `DONTFRAG` readback and
`PMTU_STATS.dontfrag_active` report 0 unless both families enforce the policy.
