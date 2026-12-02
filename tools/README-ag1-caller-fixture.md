# Private AG1 caller fixture

`robotweax_srt_ag1_caller_fixture` is a synthetic, command-line caller for the private live AG1 Backup profile. It stands in for a contributing phone when testing a listener or relay: it runs CREATE as slot 0 and JOIN as slot 1, each on its own socket, and sends marked contribution DATA on both.

It is a test fixture. It is never installed, it uses source-private entry points, and it must only be used with synthetic keys.

## Building

The tool is built only in a static build with the private live gate on, on macOS or Linux:

```sh
cmake -S . -B build -G Ninja -DBUILD_SHARED_LIBS=OFF \
  -DROBOTWEAX_SRT_BUILD_TESTS=ON \
  -DROBOTWEAX_SRT_ENABLE_EXPERIMENTAL_PEERAUTH=ON \
  -DROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_P1=ON \
  -DROBOTWEAX_SRT_ENABLE_PRIVATE_AG1_LIVE=ON
cmake --build build --target robotweax_srt_ag1_caller_fixture
```

A relay that links the installed shared library needs a second, static build for this tool. Both builds must come from the same commit.

`--no-resend` exists only when the build also sets `-DROBOTWEAX_SRT_ENABLE_AG1_R6_FIXTURES=ON`.

## Secrets come from files

The caller key, the trusted listener key and the passphrase are read from files. They are not accepted on the command line and are never written to the output.

| File | Content |
| --- | --- |
| `--key-file` | The caller's P-256 private scalar: 64 hex digits |
| `--pin-file` | The listener's public key the caller trusts: 128 hex digits (X then Y) |
| `--passphrase-file` | The shared passphrase on one line |

Whitespace and line breaks in the hex files are ignored.

## Running

```sh
robotweax_srt_ag1_caller_fixture \
  --relay 127.0.0.1:9000 --stream-id my-channel \
  --key-file caller.key --pin-file listener.pin --passphrase-file passphrase \
  --context-hex <64 hex digits> \
  --caller-group 0x40000011 --listener-group 0x40000022 \
  --messages 50 --interval-ms 20 --join-delay-ms 500 --join-attempts 5
```

| Option | Meaning |
| --- | --- |
| `--relay HOST:PORT` | IPv4 address and port of the listener |
| `--stream-id TEXT` | Stream identifier the listener's admission callback selects on |
| `--context-hex HEX` | The 32-byte Group context |
| `--caller-group ID`, `--listener-group ID` | Group identifiers in the binding. Both must have the Group bit `0x40000000` set |
| `--mode create-join\|create\|join` | Which members to run. Default `create-join` |
| `--slot 0\|1` | Slot number for JOIN. Default `1` |
| `--incarnation-hex HEX` | The 16-byte incarnation to join. Required for `--mode join`; otherwise the tool uses the one its CREATE member received |
| `--messages N`, `--interval-ms N`, `--start-delay-ms N` | Marked messages per member, their spacing, and a delay before the first |
| `--marker TEXT` | Label carried in every payload. Default `marker` |
| `--join-delay-ms N` | Wait after CREATE is connected before the first JOIN attempt |
| `--join-attempts N`, `--join-retry-ms N` | JOIN is refused until the CREATE member is committed, so allow retries |
| `--latency-ms N`, `--connect-timeout-ms N`, `--linger-ms N` | Socket latency, connect timeout, and how long to stay connected after the last message |
| `--no-resend` | Fixture builds only: the member never retransmits DATA |

Each message payload is the text `AG1-FIXTURE marker=<marker> slot=<slot> index=<n>`.

## Output

One JSON object per line on standard output.

- **`member`**, one per connection attempt:
  - `proof`: the caller verified the listener's proof. `null` only if the attempt failed and the tool could not watch the member's own outgoing packets.
  - `initial_km`: both initial key controls completed.
  - `state`: `connected_unconfirmed` (keys acknowledged, admission not confirmed to the caller), `connected`, or `failed`.
  - `incarnation`: the incarnation identifier as hex. This is an identifier, not key material.
  - `error` and `reject_reason`: the library's last error and rejection reason for a failed attempt.
- **`data`**, one per message: `index`, `ok` and `sent_ns` (process steady clock).
- **`summary`**, one per member at the end: messages sent, send errors, and the socket's sent and retransmitted packet counts.

`connected_unconfirmed` does not mean the listener committed the member. The caller learns nothing about the commit; DATA sent before it is discarded by the listener.

Exit status is 0 when every requested member reached `connected_unconfirmed` and no send failed, 1 when a member failed or a send failed, and 2 for a usage or file error.

## Behaviour to expect from a relay

- The admission callback can be called again for a repeated M1. Count admissions at the prepared event or at commit, not per callback.
- A JOIN attempt made before the CREATE member is committed fails. Use `--join-delay-ms` and `--join-attempts`.
- Both members carry the same Backup stream position, so a Group reader sees each sequence once, not one copy per member.
