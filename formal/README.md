# Formal Protocol Verification (ProVerif)

This directory contains executable [ProVerif 2.05](https://proverif.inria.fr/)
symbolic protocol models for Robotweax SRT's experimental authenticated
runtime-control profile (`ACP1`, `v3`–`v6`) alongside a negative regression
mutant that checks non-vacuity.

## Scope and Assurance Boundary

- **What ProVerif proves**: Under the symbolic Dolev-Yao adversary model (where
  an active attacker controls the network and can intercept, drop, reorder,
  replay, reflect, and forge arbitrary messages, subject to idealized
  cryptographic primitives), `acp1_session_auth.pv` proves:
  1. Confidentiality of initial and rotated `AES-GCM` stream traffic keys (`SEK`)
     and payloads against attackers without the shared passphrase.
  2. Mutual injective agreement between Caller and Listener on the full
     handshake tuple `(version, caller_socket_id, listener_socket_id,
     caller_nonce, listener_nonce, KM_0, two_peer_transcript, group_context)`
     (`CRYPTO-01`, `CRYPTO-02`).
  3. Authenticity and directional separation of `0x7f05` runtime controls
     (`K_caller` vs `K_listener`), preventing reflection and unauthenticated
     control injection.
  4. Injective freshness and session binding of runtime `KMREQ` key rotations
     (`#112`).
- **Negative mutant (`mutants/acp1_unauthenticated_transcript_mutant.pv`)**:
  Reproduces the pre-fix `CRYPTO-01` construction where `handshake_proof` MACs
  only `KM_0` without the two-peer handshake transcript. `tools/run_proverif.py`
  verifies that ProVerif derives a concrete active MITM counterexample
  (`RESULT ... is false.`), confirming the positive model's queries are
  reachable and non-vacuous.
- **What ProVerif does not prove**: Symbolic models idealize `HMAC-SHA256`,
  `PBKDF2`, and `AES-GCM` and do not inspect C++20 memory safety, parser bounds,
  sliding-window bit-shifts, constant-time execution, or side channels. Those
  implementation properties are covered separately by deterministic unit/KAT
  suites, negative wire-tampering tests, `LibFuzzer`, and `ASan`/`UBSan` CI.
  Neither symbolic verification nor AI-assisted source audit is a third-party
  human cryptographic audit.

## Running Locally

Requires an OCaml compiler (`brew install ocaml` on macOS or
`sudo apt-get install -y ocaml` on Ubuntu):

```sh
python3 tools/build_proverif.py --output build-proverif
python3 tools/run_proverif.py \
  --proverif build-proverif/bin/proverif \
  --model formal/acp1_session_auth.pv \
  --mutant formal/mutants/acp1_unauthenticated_transcript_mutant.pv \
  --output build-proverif/acp1-results.json
```
