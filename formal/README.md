# Formal Protocol Verification (ProVerif)

This directory contains executable [ProVerif 2.05](https://proverif.inria.fr/)
symbolic protocol models for Robotweax SRT's experimental authenticated
runtime-control profile (`ACP1`, Caller/Listener `v3` and `v5` and Rendezvous `v4` and `v6`), mutual peer authentication
(`PEERAUTH`, `0x7f16`), and authenticated Backup-group member (`AG1`, `0x7f17`)
profiles, together with negative regression mutants that check non-vacuity.

## Models and Proved Properties

1. **`acp1_session_auth.pv`** (`ACP1`, Caller/Listener `v3` and `v5`):
   - Confidentiality of initial and rotated `AES-GCM` stream traffic keys (`SEK`)
     and payloads against attackers without the shared passphrase.
   - Mutual injective agreement between Caller and Listener on the full
     handshake tuple `(version, caller_socket_id, listener_socket_id,
     caller_nonce, listener_nonce, KM_0, two_peer_transcript, group_context)`
     (`CRYPTO-01`, `CRYPTO-02`).
   - Authenticity and directional separation of `0x7f05` runtime controls
     (`K_caller` vs `K_listener`), preventing reflection and unauthenticated
     control injection.
   - Injective freshness and session binding of runtime `KMREQ` key rotations
     (`#112`).
   - A `0x7f04` `KMRSP` the Caller accepts answers a rotation that this
     Listener accepted (non-injective).
   - Authenticity of `FEC` parity in each direction, bound to its counter and
     complete header; the role byte keeps a peer's own parity from being
     reflected to it (non-injective).
2. **`acp1_rendezvous.pv`** (`ACP1`, Rendezvous `v4` and `v6`, `6` queries):
   - Confidentiality of DATA in both directions.
   - Mutual injective agreement between Initiator and Responder on
     `(version, both socket IDs, both cookies, both nonces, KM_0,
     two_peer_transcript, group_context)`; the Responder is confirmed only by
     the Initiator's final `AGREEMENT` proof.
   - Authenticity and directional separation of `0x7f05` runtime controls in
     both directions.
3. **`peer_authentication_ag1.pv`** (`5` correspondence and secrecy queries):
   - Models `PEERAUTH` (`"RWSRT-PEERAUTH-1"`) and `AG1` (`"RWSRT-AG1-PEERAUTH-1"`)
     executing concurrently over one network under identical pinned P-256 ECDSA
     identities (`Alice`, `Bob`, `Listener`) and one shared passphrase.
   - Proves active-attacker confidentiality of caller-to-listener media
     encrypted under the caller's `SEK` in both profiles. The separate
     `peer_authentication_pfs.pv` model checks both media directions after
     `phase 1` compromise. Also proves caller-to-listener injective agreement on
     full 3-flight transcripts, AG1 group bindings, and listener `SEK` via
     deferred listener passphrase confirmation (`0x7f03`/`0x7f04`
     `KMREQ`/`KMRSP`), cross-profile domain separation (`CRYPTO-11`), and
     same-principal `verified_key_id` enforcement on AG1 `JOIN` (`CRYPTO-03`).
4. **`peer_authentication_m1_flags.pv`** (`3` agreement and allowlist queries):
   - Runs all three allowlisted M1 `Flags` modes `{0x00, 0x01, 0x03}`
     (`legacy_v040`, `hybrid_psk`, and explicit zero-IKM `passwordless`)
     concurrently under identical pinned P-256 ECDSA identities and shared
     passphrase.
   - Proves exact `Flags` and transcript agreement across `M1..M3` (flag/mode
     downgrade immunity) and rejection of disallowed `Flags = 0x02`
     (`PASSWORDLESS` without `ACP1_CONTROLS`).
5. **`peer_authentication_acp1.pv`** (`5` secrecy, agreement, and control-authenticity queries):
   - Models M1 default `HYBRID_PSK + ACP1_CONTROLS` (`Flags = 0x01`, `0x7f05`
     with directional `key(7)`/`key(8)`).
   - Proves confidentiality of both initial and rotated `AES-GCM` traffic keys
     wrapped under `key(5)`, injective transcript and listener `SEK` agreement
     through `0x7f05(0x7f03/0x7f04)`, and bidirectional `0x7f05` runtime control
     authenticity with directional separation between `key(7)` (Caller ->
     Listener) and `key(8)` (Listener -> Caller).
6. **`peer_authentication_passwordless.pv`** (`5` secrecy, agreement, and control-authenticity queries):
   - Models M1 explicit `PASSWORDLESS + ACP1_CONTROLS` (`Flags = 0x03`, zero-IKM
     `HKDF-Extract` skipping `PBKDF2`, `0x7f05` with directional
     `key(7)`/`key(8)`).
   - Proves confidentiality of initial and rotated `AES-GCM` traffic keys
     without a shared passphrase, injective transcript and listener `SEK`
     agreement through `0x7f05(0x7f03/0x7f04)`, and bidirectional `0x7f05`
     control authenticity with `key(7)`/`key(8)` directional separation.
7. **`peer_authentication_pfs.pv`** (`4` two-phase forward-secrecy queries):
   - Models sessions established in `phase 0` followed by total compromise in
     `phase 1` of **both** peers' long-term ECDSA signing scalars **and** the
     shared passphrase (`out(io, (sk_caller, sk_listener, shared_passphrase))`).
   - Proves `not attacker_p1(...)` for both caller-to-listener and
     listener-to-caller `AES-GCM` media in `PEERAUTH` and `AG1`.
8. **`peer_authentication_passwordless_pfs.pv`** (`2` two-phase forward-secrecy queries):
   - Models M1 `PASSWORDLESS` (`Flags = 0x03`, zero-IKM) sessions established in
     `phase 0` followed by compromise of both long-term ECDSA signing keys in
     `phase 1` (`out(io, (sk_caller, sk_listener))`).
   - Proves `not attacker_p1(...)` for both caller-to-listener and
     listener-to-caller `AES-GCM` media.
9. **`peer_authentication_weaksecret.pv`** (`1` observational-equivalence query):
   - Declares `weaksecret weak_passphrase.` and proves in a single-session
     execution per profile that an active network adversary without a pinned
     ECDSA private key obtains **zero** offline dictionary / passphrase-guessing
     oracle from `M1`, `M2`, or rejected `M3` attempts in either `PEERAUTH` or
     `AG1`.
10. **`peer_authentication_m2_group_join.pv`** (`4` allowlist, transcript-agreement, and same-principal `JOIN` queries):
   - Runs unicast (`0x01`, `0x03`) and M2 public `GROUP_BOUND` (`0x05`, `0x07`)
     modes concurrently under identical pinned P-256 ECDSA identities (`Alice`,
     `Bob`, `Listener`) and shared passphrase.
   - Proves allowlist enforcement (`{0x00, 0x01, 0x03, 0x05, 0x07}`, banning
     `0x02`, `0x04`, `0x06`), exact injective `Flags`/transcript agreement
     across `M1..M3` (unicast ↔ `GROUP_BOUND` cross-mode separation), and
     same-principal `verified_key_id` enforcement on public `GROUP_BOUND` `JOIN`
     in both `0x05` and `0x07`.
11. **`peer_authentication_m2_group_bound.pv`** (`5` secrecy, commit-ACK, and control-authenticity queries):
   - Models M2 public `GROUP_BOUND` hybrid mode `Flags = 0x05`
     (`group_hybrid_psk`) with `0x7f05` runtime controls and deferred admission.
   - Proves confidentiality of `0x05` `AES-GCM` group media, injective agreement
     on `(Flags, group, th_C, committed_floor)` gated by the listener's
     `key(8)`-authenticated `0x7f05` commit-ACK, and bidirectional `0x7f05`
     control authenticity (`key(7)` vs `key(8)`).
12. **`peer_authentication_m2_group_passwordless.pv`** (`5` secrecy, commit-ACK, and control-authenticity queries):
   - Models M2 public `GROUP_BOUND` passwordless mode `Flags = 0x07`
     (`group_passwordless`, zero-IKM `HKDF-Extract`) with `0x7f05` runtime
     controls and deferred admission.
   - Proves confidentiality of `0x07` `AES-GCM` group media without a shared
     passphrase, injective agreement on `(Flags, group, th_C, committed_floor)`
     gated by the listener's `key(8)`-authenticated `0x7f05` commit-ACK, and
     bidirectional `0x7f05` control authenticity (`key(7)` vs `key(8)`).
13. **`peer_authentication_m2_group_pfs.pv`** (`4` two-phase forward-secrecy queries):
   - Models M2 `GROUP_BOUND` (`Flags = 0x05` and `Flags = 0x07`) sessions
     established in `phase 0` followed by `phase 1` compromise of both peers'
     long-term ECDSA signing keys and the shared passphrase.
   - Proves `not attacker_p1(...)` for both caller-to-listener and
     listener-to-caller `AES-GCM` group media in both modes.

## Non-Vacuity Regression Mutants

1. **`mutants/acp1_unauthenticated_transcript_mutant.pv`** (`CRYPTO-01`):
   - Reproduces the pre-fix `CRYPTO-01` construction where `handshake_proof` MACs
     only `KM_0` without the two-peer handshake transcript. `tools/run_proverif.py`
     verifies that ProVerif derives a concrete active MITM counterexample
     (`RESULT ... is false.`), confirming the positive model's queries are
     reachable and non-vacuous.
2. **`mutants/acp1_rendezvous_unauthenticated_transcript_mutant.pv`**:
   - The Rendezvous model with both handshake proofs covering only `KM_0`.
     ProVerif must refute both agreement queries.
3. **`mutants/ag1_join_missing_key_id_mutant.pv`** (`CRYPTO-03`):
   - Reproduces the pre-fix `GroupRegistry::reserve_live_member` check that
     verified `incarnation` on `JOIN` without checking `verified_key_id`.
   - `tools/run_proverif.py` asserts that ProVerif derives `Bob`'s concrete
     Slot-1 hijack trace (`RESULT ... is false.`), confirming non-vacuity.
4. **`mutants/m1_flag_strip_mutant.pv`**:
   - Omits the `0x7f16` `Flags` byte from the signed transcript hashes `th_L`
     and `th_C`, letting an on-path MITM strip `0x01 -> 0x00` on `M1` while the
     caller believes `0x01` was established (`RESULT ... is false.`).
5. **`mutants/m1_flag_02_admission_mutant.pv`**:
   - Omits the allowlist ban on `Flags = 0x02` (`PASSWORDLESS` without
     `ACP1_CONTROLS`), letting a listener admit `flag_02`
     (`RESULT ... is false.`).
6. **`mutants/m1_shared_control_key_mutant.pv`**:
   - Reuses `key(7)` for both control directions instead of separate
     `key(7)`/`key(8)`, allowing an attacker to reflect a Caller's own `0x7f05`
     control packet back to the Caller (`RESULT ... is false.`).
7. **`mutants/m2_group_join_missing_key_id_mutant.pv`**:
   - Omits `verified_key_id` equality on public `GROUP_BOUND` `JOIN`, letting
     `Bob` join `Alice`'s committed group (`RESULT ... is false.`).
8. **`mutants/m2_group_flag_04_admission_mutant.pv`**:
   - Omits the allowlist ban on `Flags = 0x04` and `0x06` (`GROUP_BOUND`
     without `ACP1_CONTROLS`), letting a listener admit `flag_04`
     (`RESULT ... is false.`).
9. **`mutants/m2_unauthenticated_commit_ack_mutant.pv`**:
   - Omits `key(8)` `0x7f05` authentication on the commit-ACK, letting an
     active attacker forge commit confirmation for a `Prepared` (uncommitted)
     member (`RESULT ... is false.`).

10. **`mutants/m2_premature_ackack_mutant.pv`** checks the reverse direction.
    The caller sends an authenticated ACKACK before applying the floor. The
    listener can then confirm commit before the caller commits.

## Scope and Assurance Boundary

Both public group models check that listener confirmation implies prior
caller commit for the same identities, flags, group, transcript and floor.
They model one numbered Full ACK and its authenticated ACKACK. The member
keys bind the group through the transcript. The fresh number represents one
eligible ACK, abstracting away retries, modular arithmetic and replay windows.
The runtime tests in `tests/test_m2_group_bound_handshake.cpp` exercise lost
ACKs and ACKACK-only retry termination. The Gate 1 tests in
`tests/test_m2_gate1_crypto_replay.cpp` cover floor validation, replay
retirement, idle probe scheduling, freshness, removal and send-lock contention.

The models follow the order of checks in the code. In `PEERAUTH` and `AG1` the
Caller computes the ECDH secret and checks the Listener's confirmation tag
before it verifies the pinned signature on `M2`
(`Exchange::prepare_confirmation`); the Listener verifies the pinned signature
on `M3` before it evaluates the passphrase-dependent tag
(`Exchange::accept_confirmation`).

The two ACP1 models do not keep counters as state. The replay rules (the
64-packet windows for controls and `FEC`, the echoed `KMRSP` counter) are
therefore outside the claims, and the `KMRSP` and `FEC` queries are
non-injective. `acp1_rendezvous.pv` does not model role resolution: a peer may
take either role against any nonzero cookie different from its own, which
allows more behaviour than the cookie comparison in the code. It also leaves
out the bounded allowance for ignored `CONCLUSION` packets and retries, so it
makes no claim about availability; the documented way an on-path observer can
force a setup failure is not a property these queries express. Similarly, to
stay within ProVerif's tractable `weaksecret` observational-equivalence
fragment, `peer_authentication_weaksecret.pv` models one session per profile
(`PEERAUTH` and `AG1`) without `!` replication and coalesces the caller's
back-to-back `(M3, KMREQ_C)` flight into one output after `M2` verification.

Symbolic verification idealizes P-256 group operations, ECDSA, `SHA-256`,
`HMAC-SHA256`, `PBKDF2`, AES key wrap, and `AES-GCM` under the Dolev-Yao model.
It does not inspect C++20 memory safety, wire parser bounds, sliding-window
bit-shifts, AEAD `2^24` key-lifetime counters, socket lifecycle locking, or
side-channel resistance; those properties are qualified separately by
deterministic unit/KAT suites, negative wire-tampering and
`KeyLifetimeMutant` suites, `LibFuzzer`, and `ASan`/`UBSan` CI. Neither
ProVerif verification nor AI-assisted source audit is an external third-party
human cryptographic audit.

## Running Locally

The dependency builder requires Python with the `tarfile.data_filter` backport
(3.10.12+, 3.11.4+, or a distribution providing the same feature).

Requires an OCaml compiler (`brew install ocaml` on macOS or
`sudo apt-get install -y ocaml` on Ubuntu):

```sh
python3 tools/build_proverif.py --output build-proverif
python3 tools/run_proverif.py \
  --proverif build-proverif/bin/proverif \
  --model formal/acp1_session_auth.pv \
  --model formal/acp1_rendezvous.pv \
  --model formal/peer_authentication_ag1.pv \
  --model formal/peer_authentication_m1_flags.pv \
  --model formal/peer_authentication_acp1.pv \
  --model formal/peer_authentication_passwordless.pv \
  --model formal/peer_authentication_pfs.pv \
  --model formal/peer_authentication_passwordless_pfs.pv \
  --model formal/peer_authentication_weaksecret.pv \
  --model formal/peer_authentication_m2_group_join.pv \
  --model formal/peer_authentication_m2_group_bound.pv \
  --model formal/peer_authentication_m2_group_passwordless.pv \
  --model formal/peer_authentication_m2_group_pfs.pv \
  --mutant formal/mutants/acp1_unauthenticated_transcript_mutant.pv \
  --mutant formal/mutants/acp1_rendezvous_unauthenticated_transcript_mutant.pv \
  --mutant formal/mutants/ag1_join_missing_key_id_mutant.pv \
  --mutant formal/mutants/m1_flag_strip_mutant.pv \
  --mutant formal/mutants/m1_flag_02_admission_mutant.pv \
  --mutant formal/mutants/m1_shared_control_key_mutant.pv \
  --mutant formal/mutants/m2_group_join_missing_key_id_mutant.pv \
  --mutant formal/mutants/m2_group_flag_04_admission_mutant.pv \
  --mutant formal/mutants/m2_unauthenticated_commit_ack_mutant.pv \
  --mutant formal/mutants/m2_premature_ackack_mutant.pv \
  --output build-proverif/results.json
```
