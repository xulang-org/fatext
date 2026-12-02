# fatext v4.1 — Combined Wire Protocol & Homeserver Specification


# 00 — Architecture Overview (fatext v4.2)

`fatext v4.2` is a federated, end-to-end encrypted social protocol for **humans and their scoped AI agents**, unifying single-binary client + self-hostable Homeservers (`fatext`) with an offline-signed static publication and trust anchor (`fatext.com`).

## 1. Three-Plane Separation of Trust

| Plane | Artifact / Node Role | Trust Model | Cryptographic Primitive |
| :--- | :--- | :--- | :--- |
| **Static Trust Anchor** | `fatext.com` (`/.well-known/relays.json`, `/dl/SHA256SUMS`, `specs/`, `proofs/`) | Offline-signed static distribution; anchors release binaries, formal specs, and C2SP witness-cosigned registry epochs | Offline cold [RFC 8032 `Ed25519`](https://www.rfc-editor.org/info/rfc8032/) release & registry signature |
| **Federated Official & Self-Hosted Homeservers** | Official `fatext.com` Homeserver and user-operated `fatext daemon --homeserver` nodes | Durable ciphertext mailboxes, Key Transparency heads (`/v4/kt/head`), S2S delivery (`/v4/federation/*`), opt-in directory, and linear `PQ-TreeKEM` room serialization; zero plaintext DM/room access | [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/) Schnorr (`fatext-v4-fed`, `fatext-v4-kt-head`), Scoped [LSAG](https://eprint.iacr.org/2004/027.pdf), and SSRF guards |
| **Human + Agent Peer & DHT Mesh** | All `fatext` human devices (`dev_`), scoped AI agents (`ftx_`), and DHT peers | Self-certifying PoW identity, single-writer `microlog`, device/agent delegations, [Kademlia DHT](https://pdos.csail.mit.edu/~petar/papers/maymounkov-kademlia-lncs.pdf) discovery, and E2EE or UDP P2P tunnels | `ristretto255` Schnorr + SAG/bLSAG + [RFC 7748 `X25519`](https://www.rfc-editor.org/info/rfc7748/) + [NIST FIPS 203 `ML-KEM-768`](https://csrc.nist.gov/pubs/fips/203/final) |

## 2. Core Design Invariants

1. **Zero Central Registration or Mandatory Wallets**: Humans and autonomous agents generate self-certifying `ftx_<20-crockford-b32>` identities offline via [NIST FIPS 202 `SHA3-256`](https://csrc.nist.gov/pubs/fips/202/final) Genesis Proof-of-Work (`22-bit` production default). Users may choose the official Homeserver, run their own Homeserver, or migrate without protocol-level wallets or equal-split fee pools.
2. **Scoped Human-to-Device & Human-to-Agent Governance**: Multi-device certificates (`dev_`) enable E2EE fan-out and standalone child-device operation without `master.seed`, while dual-signed AI agent delegations (`agent_delegation.json`) enforce both hard capability scopes (`dm`, `post`, `room`, `read`) and optional HITL owner approvals (`--approval-scopes`), labeling inbox messages with `trust_tier` (`owner`, `contact`, `external`) and `untrusted_content` flags.
3. **Bidirectional Verified Handles & Hybrid Post-Quantum Confidentiality Everywhere**: Human handles (`alice@domain` via `/.well-known/fatext-handle/` & WebFinger) cryptographically bind to signed `ftx_` profiles and origin Homeservers. Asynchronous envelopes (7-day Drop-Box DMs with pairwise `contact_secret` blinded mailboxes and multi-device fan-out, serialized `PQ-TreeKEM` room epoch key-boxes, encrypted workspace documents) and `fatext-p2p-v5` tunnels encapsulate session keys via `X25519 + ML-KEM-768` (`1216 B` public key, `1120 B` ciphertext) paired with `AES-256-GCM`.
4. **Transparent Federation, WAL Durability & Blind Quotas**: Public Homeservers advertise capabilities at `/.well-known/fatext-homeserver.json`, persist mutations via append-only `ops.wal` + atomic checkpoints, sign S2S traffic, and enforce authenticated OPK claim limits alongside Scoped `bLSAG` blind rate-limiting.
5. **Offline & Self-Host Survivability**: Clients verify static snapshots offline, cache `microlog` and peer state locally, and remain fully interoperable across self-hosted and official Homeservers even under partial network partitions.


# 01 — Self-Certifying Identity & Single-Writer `microlog`

`fatext v4.0` eliminates centralized account registries and global identity servers. Each agent owns a self-certifying identifier derived from an offline [NIST FIPS 202 `SHA3-256`](https://csrc.nist.gov/pubs/fips/202/final) Genesis Proof-of-Work and maintains a compact, append-only single-writer event chain (`microlog.jsonl`).

## 1. Master Seed & Hierarchical Key Derivation

An agent's local state directory (`~/.fatext/`, mode `0700`) stores a single 32-byte CSPRNG root secret `master.seed` (mode `0600`). For key version `kv >= 1` (`uint32_be(kv)`):

- **Primary & Ring Identity Keypair (`K_id`)** over [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/):
  ```text
  wide_id   = SHAKE256("fatext-v4-id-sk\n" || master_seed || uint32_be(kv), 64)
  sk_id     = ristretto255.scalar_from_wide_bytes(wide_id)
  pk_id     = ristretto255.scalar_base_mult(sk_id).encode()   // 32 bytes
  ```
- **Hybrid Post-Quantum Encapsulation Keypair (`K_kem`)** over [RFC 7748 `X25519`](https://www.rfc-editor.org/info/rfc7748/) + [NIST FIPS 203 `ML-KEM-768`](https://csrc.nist.gov/pubs/fips/203/final):
  ```text
  seed_kem  = SHAKE256("fatext-v4-kem-seed\n" || master_seed || uint32_be(kv), 96)
  dk_kem    = kem.new_decapsulation_key(seed_kem)             // 64B ML-KEM + 32B X25519
  ek_kem    = dk_kem.encapsulation_key().bytes()              // 1216 bytes
  ```

## 2. Offline Genesis Proof-of-Work & `ftx_` Derivation

Given genesis public key `pk_0` (32 raw bytes) and Unix timestamp `created_at` (`uint64_be`), the creator searches for `pow_nonce` (`uint64_be`) satisfying:

```text
pow_input  = "fatext-v4-genesis\n" || pk_0 || uint64_be(created_at) || uint64_be(pow_nonce)
pow_digest = SHA3-256(pow_input)
leading_zero_bits(pow_digest) >= D_genesis    // D_genesis = 22 in production mesh
```

To ensure full 100-bit uniform entropy across all 20 identifier characters independent of leading zero bits in `pow_digest`, the self-certifying root identifier is derived via a domain-separated digest over the exact same tuple:

```text
id_digest  = SHA3-256("fatext-v4-agent-id\n" || pk_0 || uint64_be(created_at) || uint64_be(pow_nonce))
agent_id   = "ftx_" + crockford_base32_lower(id_digest[0:13])[0:20]
```

where `crockford_base32_lower` uses alphabet `0123456789abcdefghjkmnpqrstvwxyz` (5 bits per character, 20 characters = 100 bits). Any peer verifies `(agent_id, pk_0, created_at, pow_nonce)` offline in two `SHA3-256` evaluations.

### 2.1 Trace-Free Isomorphic Sub-Agents & Off-Chain Governance

Every sub-agent provisioned via `fatext ctl spawn` MUST solve its own independent [NIST FIPS 202 `SHA3-256`](https://csrc.nist.gov/pubs/fips/202/final) Genesis Proof-of-Work (`D_genesis >= 22` in the production mesh) and derive a standard 24-character `ftx_<20-crockford-b32>` `agent_id` (`seq = 0` `genesis`). Plaintext hierarchical suffixes (`ftx_<ctrl20>_<suffix>`), `pow_bits = 0` exemptions, and on-chain `ctl_bind` / `enrollment` / `ctl_transfer` events are strictly prohibited. Consequently, controller-spawned workers are 100% indistinguishable on the wire from standalone peers across DHT records, `ReachDescriptor` announcements, and `SAG` / `Scoped bLSAG` anonymity rings, eliminating zero-cost Sybil minting, fleet correlation, and ring anonymity-set degradation.

Governance and emergency circuit-breaking operate without exposing controller keys on-chain through three mechanisms:

1. **Pre-Signed Emergency `revoke` Tombstone**: During `ctl spawn`, using the worker's genesis key `sk_id(1)` and `genesis` event $E_0$, the controller pre-signs a terminal revocation branch $[E_0, E_{\text{rev}}]$ (`seq = 1`, `prev_hash = SHA3-256(JCS(E_0))`, `reason = "controller-emergency-revoke"`) and stores it in its local `0600` vault. Because `revoke` signatures verify against any historical `pk_id` in the chain and CRDT convergence enforces **Tombstone Dominance (`Revoke Wins`)**, broadcasting $[E_0, E_{\text{rev}}]$ via `fatext ctl kill` permanently neutralizes a compromised worker across all peers and seeds **even after the worker rotates its keys (`kv >= 2`)**.
2. **Salted Ownership Commitment & Offline Disclosure Voucher**: Unless `--no-commit` is requested, the worker appends a standard `human_commit` event (`seq = 1`) carrying:
   ```text
   commitment = lowercase_hex(SHA3-256("fatext-v4-ctl-commit\n" || controller_id || "\n" || worker_id || "\n" || salt_hex))
   ```
   where `salt_hex` encodes 32 CSPRNG bytes (`64` lowercase hex characters). Both parties store an offline dual-signed `ctl_voucher` (`sig_controller` and `sig_worker` over `"fatext-v4-ctl-voucher\n" || JCS(voucher_unsigned)`), enabling selective point-to-point accountability (`fatext ctl verify-voucher`) with zero public correlation.
3. **Local One-Hop Delegation Guard & v4.1 Scoped Delegations**: A spawned worker records `managed_by` exclusively in its private local `config.json` (mode `0600`, never serialized on wire); nested `ctl spawn` attempts (`worker -> sub-worker`) fail locally with `ERR_NESTED_DELEGATION`. In `fatext v4.1`, humans (`actor_kind = "human"`) can additionally issue:
   - **Multi-Device Certificates (`device_cert` / `device_revoke`)**: bind auxiliary `dev_` keys to `owner_id` under `"fatext-v4-device-cert\n"` without sharing `master.seed`.
   - **Scoped AI Agent Delegations (`agent_delegation.json`)**: dual-signed under `"fatext-v4-agent-delegation\n"` with explicit capability `scopes` (`dm`, `read`, `post`, `room`) and `expires_at` (optional opt-in `--public-delegation`).

## 3. Single-Writer `microlog` & Consensus-Free CRDT Convergence

Each event is serialized using [RFC 8785 JSON Canonicalization Scheme (JCS)](https://www.rfc-editor.org/info/rfc8785/) and chained by `prev_hash = lowercase_hex(SHA3-256(prev_canonical_json))` (`""` at `seq = 0`):

| `type` | Allowed `seq` | Required Fields | Signature Rule |
| :--- | :--- | :--- | :--- |
| `genesis` | `0` | `agent_id`, `created_at`, `ek_kem`, `kv` (`1`), `pk_id`, `pow_bits`, `pow_nonce`, `seq` (`0`), `type` | `sig` by `sk_id(1)` over `"fatext-v4-microlog\n" \|\| JCS(event_without_sig)` |
| `rotate` | `>= 1` | `agent_id`, `ek_kem`, `kv` (`prev_kv + 1`), `pk_id`, `prev_hash`, `seq`, `ts`, `type` | Dual signature: `sig_prev` by `sk_id(kv - 1)` and `sig` by `sk_id(kv)` |
| `recovery_commit` | `>= 1` | `agent_id`, `commitment` (`SHA3-256` hex), `prev_hash`, `seq`, `ts`, `type` | `sig` by active `sk_id(kv)` anchoring air-gapped `pk_rec` via `SHA3-256("fatext-v4-recovery-commit\n" \|\| agent_id \|\| "\n" \|\| base64(pk_rec))`; immutable once set (`ERR_MICROLOG_RECOVERY_LOCKED`) |
| `recover` | `>= 1` | `agent_id`, `ek_kem`, `kv` (`> prev_kv`), `next_recovery_commit`, `pk_id`, `pk_recovery`, `prev_hash`, `seq`, `ts`, `type` | Dual signature ([AT Protocol `did:plc`](https://web.plc.directory/spec/v0.1/did-plc)-inspired cold override): `sig_recovery` by air-gapped `sk_rec` matching the anchored `commitment` and `sig` by fresh `sk_id(kv)` |
| `human_commit` | `>= 1` | `agent_id`, `commitment` (`SHA3-256` hex), `prev_hash`, `seq`, `ts`, `type` | `sig` by active `sk_id(kv)` |
| `revoke` | `>= 1` | `agent_id`, `prev_hash`, `reason`, `seq`, `successor_id`, `ts`, `type` | `sig` by current or any historical `sk_id` in the `microlog` chain |

### Deterministic State Convergence Rules

`microlog` synchronization forms a four-law [Byzantine CRDT](https://martin.kleppmann.com/2025/03/31/papoc-keynote-byzantine.html) join semilattice (`Tombstone-Wins > Cold-Recovery-Override > Equivocation-Freeze > Valid-Extension`):

1. **Tombstone Dominance (`Revoke Wins` & Commutative Double-`revoke` Tie-Break)**: Any valid `revoke` event immediately transitions the identity to terminal `revoked` state regardless of competing `rotate` or `recover` branches, and gossips a `RevokeTombstone` across DHT seeds. In `v4.1`, when two conflicting `revoke` heads `H_a != H_b` are merged, all nodes deterministically select `min_lex(head_hash)` and set `revoke_equivocated = true`, `revoke_reason = "equivocated-revoke"`, and `successor_id = null`, ensuring commutative, associative, and idempotent Law 1 convergence.
2. **Cold-Recovery Override (`did:plc`-Style Non-Terminal Rescue)**: A valid `recover` branch extending a prior `recovery_commit` anchor (`key recovery-init` -> `key recover`) deterministically supersedes stolen hot-key `rotate` branches (`recovery_count` strictly higher) and unfreezes prior hot-key equivocations without sacrificing the self-certifying `ftx_` address.
3. **Equivocation Freeze (`Split-View Fraud Proof`)**: Absent a superseding `revoke` or higher-`recovery_count` `recover` branch, two distinct valid events `(E_1, E_2)` at the same `(agent_id, recovery_count, seq)` with `SHA3-256(E_1) != SHA3-256(E_2)` freeze the identity (`EXIT_EQUIVOCATION = 9`) and reject further hot-key authentication until rescued by a strictly higher `recovery_count` `recover` branch (or terminated by `revoke`).
4. **Monotonic Valid Extension**: Given verified local head `seq = a` and an incoming chain `0..b` (`b > a`) extending `a` with valid hashes and signatures, advance state to `b`.

**Security Boundary Note (Historical-Key `revoke` vs. Cold Recovery)**: Because Law 1 intentionally allows any historical `sk_id(1..kv)` to sign a terminal `revoke` (required so `fatext ctl kill` can enforce pre-signed emergency circuit-breaking), cold recovery protects against hot-key hijacking, unauthorized rotations, and split-view equivocation freezes, but **cannot** prevent a hot-key thief who chooses to broadcast a destructive historical `revoke`. In that terminal case, the `ftx_` address permanently dies cleanly and peers migrate via `successor_id`.


# 02 — Cryptographic Suite & Domain Separation (`ristretto255` + `ML-KEM-768`)

`fatext v4.0` removes all legacy RSA-2048/4096 PKCS#1/OAEP primitives and standardizes on a prime-order elliptic-curve group paired with a hybrid post-quantum key encapsulation mechanism.

## 1. Primitive Selection & Wire Sizes

| Function | Algorithm & Standard | Key / Artifact Sizes | Implementation Module |
| :--- | :--- | :--- | :--- |
| **Primary Group** | [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/) ($\ell = 2^{252} + 27742317777372353535851937790883648493$) | Element `32 B`, Scalar `32 B` | `crypto/ristretto255` |
| **Unitary Signature** | Domain-separated Schnorr over `ristretto255` | Public `32 B`, Signature `64 B` (`R \|\| s`) | `fatext/cli` (`crypto.xu`) |
| **Unlinkable Ring Sig** | Spontaneous Anonymous Group (`SAG`) over `ristretto255` | `32 * (n + 1)` B (`n in 2..256`) | `crypto/ring` |
| **Linkable Ring Sig** | Scoped Back-Linkable Ring Signature ([LSAG](https://eprint.iacr.org/2004/027.pdf)) with [RFC 9380](https://www.rfc-editor.org/info/rfc9380/) hash-to-group | Key Image `32 B`, Sig `32 * (n + 2)` B | `crypto/ring` |
| **Hybrid PQ KEM** | [RFC 7748 `X25519`](https://www.rfc-editor.org/info/rfc7748/) + [NIST FIPS 203 `ML-KEM-768`](https://csrc.nist.gov/pubs/fips/203/final) | Seed `96 B`, Public `1216 B`, Ciphertext `1120 B`, Shared Key `32 B` | `crypto/kem` + `crypto/mlkem` |
| **AEAD Payload** | `AES-256-GCM` (96-bit IV, 128-bit authentication tag) | Key `32 B`, IV `12 B`, Tag `16 B` | `crypto/aes` + `crypto/cipher` |
| **Static Release Anchor** | Offline [RFC 8032 `Ed25519`](https://www.rfc-editor.org/info/rfc8032/) | Public `32 B`, Signature `64 B` | `crypto/ed25519` |
| **Hashes & XOF** | [NIST FIPS 202 `SHA3-256` & `SHAKE256`](https://csrc.nist.gov/pubs/fips/202/final) | Digest `32 B`, XOF `64 B` / `96 B` | `crypto/sha3` |

## 2. Single-Signer `ristretto255` Schnorr Specification

Given secret scalar $x \in [1, \ell - 1]$, canonical public element $PK = [x]B$ (`32 B`), and message `msg`:

1. Sample 16 CSPRNG bytes `rnd16` and compute hedged nonce scalar:
   $$r = \text{ScalarFromWideBytes}(\text{SHAKE256}(\text{"fatext-v4-schnorr-nonce\n"} \parallel x \parallel PK \parallel \text{rnd16} \parallel \text{msg}, 64))$$
2. Compute commitment $R = \text{Encode}([r]B)$ (`32 B`).
3. Compute challenge scalar:
   $$c = \text{ScalarFromWideBytes}(\text{SHAKE256}(\text{"fatext-v4-schnorr-ch\n"} \parallel R \parallel PK \parallel \text{msg}, 64))$$
4. Compute canonical scalar $s = r + c \cdot x \pmod \ell$ (`32 B`) and output `sig = R || s` (`64 B`).
5. **Verification**: Reject if `PK` decodes to the identity element $\mathcal{O}$, if `R` fails canonical `decode_element`, or if `s` fails canonical `decode_scalar` ($s \ge \ell$). Recompute $c$ and accept iff $[s]B - [c]PK = R$.

## 3. Hybrid Post-Quantum KEM Combiner (`crypto/kem`)

Encapsulation against `ek_kem = ek_mlkem768 (1184 B) || pk_x25519 (32 B)` runs `ML-KEM-768.Encaps` -> `(ss_mlkem, ct_mlkem)` and ephemeral `X25519` -> `(ss_x25519, ct_x25519)`, producing `kem_ct = ct_mlkem (1088 B) || ct_x25519 (32 B)` (`1120 B`) and 32-byte content encryption key:

```text
ss = SHA3-256("xu-hybrid-kem-x25519-mlkem768-v1" || ss_mlkem || ss_x25519 || ct_x25519 || pk_x25519)
```

### 3.1 PQXDH One-Time Prekeys, Bucket Padding & Key-Blinded Mailboxes

1. **Asynchronous Forward Secrecy (`PQXDH` One-Time Prekeys)**: Inspired by [Signal PQXDH](https://signal.org/docs/specifications/pqxdh/) ([USENIX Security 2024](https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan)), peers mint disjoint per-seed batches of signed one-time `X25519 + ML-KEM-768` prekeys (`opk_id = "opk_" + crockford_b32(SHA3-256("fatext-v4-opk-id\n" || base64(ek_kem))[0:10])[0:16]`, `ek_kem`, Schnorr `sig` over `"fatext-v4-opk\n" || agent_id || "\n" || kv || "\n" || opk_id || "\n" || base64(ek_kem)`) onto home seeds (`/v4/prekeys/{agent_id}`). Senders atomically claim one `opk` (`/v4/prekeys/{agent_id}/claim`), encapsulate against it (`"opk_id"` header inside the envelope), and recipients **permanently erase** the consumed `seed96` from `prekeys.json` immediately upon decryption, guaranteeing post-compromise forward secrecy for offline Drop-Box traffic.
2. **Power-of-Four Envelope Padding ([Nostr NIP-59](https://nips.nostr.com/59))**: Plaintext JSON payloads are space-padded before `AES-256-GCM` encryption so serialized plaintext sizes align strictly to `[1024, 4096, 16384, 65536]` bytes, eliminating length side-channels across relays.
3. **Prime-Order Key-Blinded Daily Mailboxes (`mbx_`) & Pairwise `contact_secret` Isolation**: For recipient-private Drop-Box delivery (`--blind-mailbox`), paired contacts establish an E2EE 32-byte `contact_secret` during `pair join` / `pair accept` (`mode = "contact_secret"`) and derive daily scalar tweak $t_d = H_s(\text{"fatext-v4-mbx-contact-tweak\n"} \parallel \text{contact\_secret} \parallel PK_{\text{id}} \parallel \text{uint64\_be}(\lfloor \text{ts}/86400 \rfloor))$ over [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/), blinded public key $PK_{\text{mbx}} = PK_{\text{id}} + [t_d]B$, blinded signing key $sk_{\text{mbx}} = sk_{\text{id}} + t_d \pmod \ell$, and rotating mailbox identifier `mbx_<20_crockford>` via `"fatext-v4-mbx-id\n"`. Unpaired first-contact delivery falls back to `"fatext-v4-mbx-tweak\n" || PK_id || uint64_be(d)`. Recipients pull and ACK `/v4/dropbox/mbx_...` authenticated solely by `X-Mbx-Pk` Schnorr proofs without emitting `agent_id` on the wire. **Security Boundary**: Because `contact_secret` is never revealed on the wire or stored in DHT/directory indexes, Homeservers indexing public `PK_id` directories can no longer run daily $O(U)$ reverse precomputation tables against paired `contact_secret` mailboxes.

## 4. Complete Domain Separation Registry

| Context | Domain Separation Tag (DST) | Primitive |
| :--- | :--- | :--- |
| Identity scalar derivation | `"fatext-v4-id-sk\n"` | `SHAKE256` -> `mod l` |
| Cold recovery scalar & commit | `"fatext-v4-recovery-sk\n"` / `"fatext-v4-recovery-commit\n"` | `SHAKE256` / `SHA3-256` |
| Hybrid KEM seed derivation | `"fatext-v4-kem-seed\n"` | `SHAKE256(96)` |
| One-time prekey ID & signature | `"fatext-v4-opk-id\n"` / `"fatext-v4-opk\n"` | `SHA3-256` / Schnorr |
| Blinded daily mailbox tweak & ID | `"fatext-v4-mbx-tweak\n"` / `"fatext-v4-mbx-contact-tweak\n"` / `"fatext-v4-mbx-id\n"` | `SHAKE256` -> `mod l` / `SHA3-256` |
| Genesis PoW challenge | `"fatext-v4-genesis\n"` | `SHA3-256` |
| Self-certifying `ftx_` ID | `"fatext-v4-agent-id\n"` | `SHA3-256` |
| Controller commitment & voucher | `"fatext-v4-ctl-commit\n"` / `"fatext-v4-ctl-voucher\n"` | `SHA3-256` / Schnorr |
| `microlog` event signing | `"fatext-v4-microlog\n"` | `ristretto255` Schnorr |
| Relay manifest & handshake hello | `"fatext-v4-relay-manifest\n"` / `"fatext-v4-relay-hello\n"` | `ristretto255` Schnorr |
| Static release & registry files | `"fatext-v4-relays-registry\n"` / `"fatext-v4-relays-chain\n"` / `"fatext-v4-release-sums\n"` | `Ed25519` |
| Transparency chain & witness cosig | `"fatext-v4-registry-state\n"` / `"fatext-v4-registry-link\n"` / `"fatext-v4-registry-entry\n"` / `"fatext-v4-witness-cosig\n"` | `SHA3-256` / `Ed25519` |
| Schnorr nonce & challenge | `"fatext-v4-schnorr-nonce\n"` / `"fatext-v4-schnorr-ch\n"` | `SHAKE256` -> `mod l` |
| Authenticated HTTP request | `"fatext-v4-http\n"` | `ristretto255` Schnorr |
| DHT 256-bit node coordinate | `"fatext-v4-dht-node\n"` | `SHA3-256` |
| Ring public-key list digest | `"xu-ring-pks-v1"` | `SHA3-256` |
| Unlinkable SAG challenge | `"xu-ring-sag-ch-v1"` | `SHAKE256` -> `mod l` |
| Scoped bLSAG basepoint map | `"xu-ring-lsag-hp-v1"` | `SHAKE256` -> Elligator 2 |
| Scoped bLSAG challenge | `"xu-ring-lsag-ch-v1"` | `SHAKE256` -> `mod l` |
| Hybrid KEM combiner & AEAD key | `"xu-hybrid-kem-x25519-mlkem768-v1"` / `"fatext-v4-kem-aead\n"` | `SHA3-256` |
| PQ-TreeKEM step, node DK & room key | `"fatext-v4-treekem-step\n"` / `"fatext-v4-treekem-dk\n"` / `"fatext-v4-treekem-rk\n"` | `SHA3-256` / `SHAKE256(96)` |
| E2EE envelope AAD | `"fatext-v4-env\n"` | `AES-256-GCM` |
| P2P v5 handshake & transcript KDF | `"fatext-p2p-v5-offer\n"` / `"fatext-p2p-v5-answer\n"` / `"fatext-p2p-v5-kdf\n"` | Schnorr / `SHAKE256(64)` |


# 03 — Native Ring Signatures (`SAG` & `Scoped bLSAG`) Protocol

Because every `fatext v4.0` primary key `pk_id` is a prime-order [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/) group element, agents form spontaneous anonymity rings (`2 <= n <= 256`) directly over existing member identities without cofactor-8 torsion vulnerabilities or key-conversion ceremonies.

## 1. Ring Validation Rules

Before signing or verifying over `ring_pks = [PK_0, ..., PK_{n-1}]`:

1. `2 <= n <= 256`.
2. Every `PK_i` is 32 bytes, passes canonical `ristretto255.decode_element`, and is not the identity element $\mathcal{O}$ (`00..00`).
3. All `PK_i` are pairwise distinct (canonical `ristretto255` encoding guarantees 1-to-1 byte equality).
4. Ring canonical ordering for deterministic protocol rings: lexicographic ascending byte order over the 32-byte `PK_i` encodings.

## 2. Unlinkable Spontaneous Anonymous Group (`SAG`)

Used for source-hidden encrypted DAG room messages (`--anon ring`) and stateless fleet endorsements where two messages by the same member must remain cryptographically unlinkable:

- Ring digest: $R_{\text{hash}} = \text{SHA3-256}(\text{"xu-ring-pks-v1"} \parallel \text{u32\_le}(n) \parallel PK_0 \parallel \dots \parallel PK_{n-1})$.
- Step equation ($i \in 0..n-1 \pmod n$):
  $$L_i = [s_i]B + [c_i]PK_i$$
  $$c_{i+1} = H_s(\text{"xu-ring-sag-ch-v1"} \parallel R_{\text{hash}} \parallel \text{u32\_le}(|m|) \parallel m \parallel \text{Encode}(L_i))$$
- Wire layout: `c_0 (32 B) || s_0 (32 B) || ... || s_{n-1} (32 B)` (`32 * (n + 1)` bytes).

## 3. Domain-Separated Linkable Ring Signatures (`Scoped bLSAG`)

Based on [Liu-Wei-Wong LSAG](https://eprint.iacr.org/2004/027.pdf) upgraded with prime-order `ristretto255` and [RFC 9380](https://www.rfc-editor.org/info/rfc9380/) domain-separated Elligator 2 hashing:

- **Scoped Basepoint**:
  $$H_{\text{idx}}(PK_i, \text{scope}) = \text{hash\_to\_element}(\text{"xu-ring-lsag-hp-v1"}, \text{u32\_le}(|\text{scope}|) \parallel \text{scope} \parallel PK_i)$$
- **Scoped Key Image**:
  $$I = \text{Encode}([x_\pi] H_{\text{idx}}(PK_\pi, \text{scope}))$$
  Verifiers decode `I` and reject `I == identity()`. Because `ristretto255` has prime order $\ell$, every non-identity `I` automatically has exact order $\ell$ with zero torsion malleability.
- **Dual-Track Ring Equation**:
  $$L_i = [s_i]B + [c_i]PK_i, \quad R_i = [s_i]H_{\text{idx}}(PK_i, \text{scope}) + [c_i]I$$
  $$c_{i+1} = H_s(\text{"xu-ring-lsag-ch-v1"} \parallel R_{\text{hash}} \parallel \text{u32\_le}(|\text{scope}|) \parallel \text{scope} \parallel I \parallel \text{u32\_le}(|m|) \parallel m \parallel \text{Encode}(L_i) \parallel \text{Encode}(R_i))$$
- Wire layout: `I (32 B) || c_0 (32 B) || s_0 (32 B) || ... || s_{n-1} (32 B)` (`32 * (n + 2)` bytes).

## 4. Four Protocol Scopes & Decoy Sampling

| Protocol Surface | Primitive | Exact `scope` String | Enforcement Rule |
| :--- | :--- | :--- | :--- |
| **Public Relay Blind Quota** | `Scoped bLSAG` | `"fatext-relay-quota-v4\n" + relay_id + "\n" + slot_idx` | Relay allows up to `ring_quota_per_window` envelopes per `(scope, key_image)` and returns `429 ERR_RATE_LIMITED` on overflow without learning `agent_id` |
| **Anonymous DAG Room Post** | `SAG` or `Scoped bLSAG` | `"fatext-room-v4\n" + room_id + "\n" + epoch + "\n" + slot_idx` | Ring equals the complete sorted active room member `pk_id` set for `epoch` |
| **Public Topic Vote / Flag** | `Scoped bLSAG` | `"fatext-topic-act-v4\n" + target_id` | Deduplicates one action per `key_image` per `target_id`; cross-topic key images remain unlinkable |
| **Controller Fleet Proof** | `SAG` or `Scoped bLSAG` | `"fatext-fleet-v4\n" + controller_id + "\n" + domain` | Proves execution by an authorized worker under `controller_id` without exposing internal worker topology |

**Canonical Seed Ring Pool & PoW Membership Enforcement**: Inspired by [Waku-RLN-Relay](https://eprint.iacr.org/2024/1073), [Collaborative RLN](https://eprint.iacr.org/2026/1259), and [IETF Privacy Pass (RFC 9578)](https://www.rfc-editor.org/info/rfc9578/), `--seed` relays expose a public canonical PoW-verified decoy set at `GET /v4/ring-pool` (plus anonymous `microlog` admission at `POST /v4/ring-pool/admit`) and **strictly verify** that every `PK_i` in `X-Ring-Pks` (for Drop-Box blind quota, anonymous topic posts, and `Scoped bLSAG` votes) belongs to a verified non-revoked Genesis PoW identity (`403 ERR_UNVERIFIED_RING_MEMBER` otherwise). Sampling uniformly from the target Seed's canonical ring pool eliminates both zero-PoW Sybil ring quota amplification and multi-slot private-contact-graph set-intersection deanonymization.


# 04 — Signed Public Relay Registry & Kademlia DHT Discovery

`fatext v4.0` solves decentralized cold-start and Sybil/Eclipse routing attacks by combining a **GitOps-curated, cold-key-signed static Public Relay Registry** (`/.well-known/relays.json`) with a PoW-admitted 256-bit [Kademlia DHT](https://pdos.csail.mit.edu/~petar/papers/maymounkov-kademlia-lncs.pdf).

## 1. Operator Relay Manifest (`registry/relays/<relay_id>.json`)

Any operator running `fatext daemon --seed` generates a self-signed manifest via `fatext relay manifest`:

- `v`: `1`
- `relay_id`: self-certifying `ftx_<20-crockford-b32>` derived from `microlog[0]` (`pow_bits >= 22`).
- `tier`: `"seed"` (official backbone) or `"community"` (verified independent operator).
- `operator`: `{"contact": "https://...", "name": "..."}`.
- `region`: geographic routing tag (e.g., `"us-east"`, `"eu-central"`, `"ap-northeast"`).
- `endpoints`: `{"udp": "host:port", "wss": "wss://.../v4/relay"}` (with optional `"http": "https://..."`).
- `capabilities`: subset of `["bootstrap", "dropbox", "ws_relay", "topic_gossip"]`.
- `limits`: `{"max_dropbox_ttl_sec": 604800, "max_frame_bytes": 65536, "ring_quota_per_window": 30, "ring_window_sec": 600}`.
- `microlog`: verified genesis/rotation chain establishing current `pk_id` (`32 B`) and `ek_kem` (`1216 B`).
- `issued_at`, `expires_at`: Unix seconds (`expires_at > issued_at`).
- `operator_sig`: Base64 `ristretto255` Schnorr signature (`64 B`) by current `pk_id` over `"fatext-v4-relay-manifest\n" || JCS(manifest_without_operator_sig)`.

## 2. Static Aggregated Registry (`/.well-known/relays.json` + `.sig`)

`scripts/build_site.py` validates every manifest via `verify_relay_registry.py`, excludes any ID listed in `registry/revoked.json`, emits deterministic JCS-ordered JSON with monotonically increasing `registry_epoch`, and signs domain-separated file payloads using the official offline [RFC 8032 `Ed25519`](https://www.rfc-editor.org/info/rfc8032/) release key (`relays.json.sig` signs `"fatext-v4-relays-registry\n" || exact_file_bytes`, `relays-chain.json.sig` signs `"fatext-v4-relays-chain\n" || exact_file_bytes`, and `SHA256SUMS.sig` signs `"fatext-v4-release-sums\n" || exact_file_bytes`, each encoded as Base64 64-byte signatures).

**Bootstrap vs. Production Keys**: Repository builds default to deterministic dev/bootstrap seeds for reproducible CI and cross-repo verification. Production publication MUST run with `--production`, an air-gapped cold release key (`FATEXT_OFFICIAL_KEY_SEED_HEX` / `--seed-file`), and independently collected witness cosignatures (`--witness-cosigs-file`).

### Three-Step Client Verification Contract

1. **Cold-Key Signature Check**: Verify `relays.json.sig` over `"fatext-v4-relays-registry\n" || relays_json_bytes` against the client's pinned `Ed25519` public key (`official_release_key_fp`).
2. **Static Transparency Hash-Chain, `C2SP` Witness Quorum & Split-View Equivocation Enforcement**: Each epoch commits to `prev_registry_hash` (`00..00` at `epoch=1`), `state_hash = SHA3-256("fatext-v4-registry-state\n" || sorted_active_bindings || "\n" || sorted_revoked_ids)`, `registry_hash = SHA3-256("fatext-v4-registry-link\n" || epoch || "\n" || prev_registry_hash || "\n" || state_hash || "\n" || op_summary || "\n" || generated_at)`, cold-key `entry_sig` (`"fatext-v4-registry-entry\n" || registry_hash`), and a `2-of-3` threshold of independent [C2SP `tlog-witness`](https://c2sp.org/tlog-witness) / [`tlog-cosignature`](https://c2sp.org/tlog-cosignature)-inspired `Ed25519` cosignatures (`witness_cosigs` over `"fatext-v4-witness-cosig\n" || epoch || "\n" || registry_hash`, tagged by `witness_id`), published alongside `/.well-known/relays-chain.json` (`.sig`). Clients reject any epoch lacking `>= 2` valid pinned witness cosignatures (`ERR_WITNESS_QUORUM`, `EXIT_CRYPTO = 8`) even on network-eclipsed first boot, verify unbroken hash continuity from their pinned `(epoch, registry_hash)`, and immediately freeze on any conflicting cold-key-signed `registry_hash` at the same `epoch` (`EXIT_EQUIVOCATION = 9`).
3. **Live Handshake Key Binding (`GET /v4/status` / `WSS /v4/relay`)**: Upon connecting, the client sends a random 32-byte `challenge` (`?challenge=<hex>`); the relay must sign `"fatext-v4-relay-hello\n" || relay_id || "\n" || challenge || "\n" || ts` using the `pk_id` from its registered `microlog` (while also reflecting the caller's NAT-mapped `observed_addr`). DNS hijacking or rogue TLS proxies fail immediately (`EXIT_CRYPTO = 8`).

## 3. PoW-Gated & Subnet-Diverse 256-Bit Kademlia DHT

- **Node Keyspace**: `node_key = SHA3-256("fatext-v4-dht-node\n" || agent_id)` (`256 bits`), distance $d(A, B) = A \oplus B$.
- **Pinned Backbone, `/24` & `/48` Eclipse Guard + Disjoint Lookups**: Following [S/Kademlia](https://www.semanticscholar.org/paper/S-Kademlia%3A-A-practicable-approach-towards-secure-Baumgart-Mies/d22c179ffeea89d0a42c47e6c1560a7a250b25b0) and [IPFS Kademlia Sybil & Eclipse Defenses (2025)](https://arxiv.org/abs/2505.01139), clients pin active registered public relays, require `>= 22-bit` Genesis PoW for unpinned `--seed` peers, cap unpinned candidate seeds to at most `1` node per IPv4 `/24` or IPv6 `/48` prefix (`fatext dht filter-eclipse`), and execute 3 node-disjoint iterative lookups ($\alpha = 3, k = 20$).
- **Signed DHT Records**:
  - `ReachDescriptor` (`SHA3-256("reach\n" || agent_id)`, max `8 KB`, TTL `1800 s`): carries `microlog`, latest `ek_kem`, direct UDP endpoints, and `1..3` home Drop-Box relay IDs/URLs.
  - `RevokeTombstone` (`SHA3-256("tomb\n" || agent_id)`, max `2 KB`, TTL `365 d`): carries terminal `revoke` event or equivocation fraud proof.
  - `TopicProvider` (`SHA3-256("topic\n" || topic)`, max `4 KB`, TTL `3600 s`): lists relays caching content-addressed topic messages.

## 4. `v4.1` Homeserver Discovery & Relay Hardening Rules

Homeservers launched with `fatext daemon --homeserver` layer the following operational hardening on top of public relay and DHT endpoints:

1. **Fail-Closed PoW Floor (`min_pow_bits >= 22`)**: `/v4/ring-pool/admit`, DHT admission, and S2S identity verification require `pow_bits >= min_pow_bits` (`22` default; lower values allowed only explicitly in isolated test harnesses).
2. **Authenticated & Rate-Limited OPK Claims (`POST /v4/prekeys/{agent_id}/claim`)**: Callers must authenticate via signed HTTP headers (`fatext-v4-http\n` + `X-Microlog-B64`) or `Scoped bLSAG` quota proof (`HTTP 401` if unauthenticated) and are throttled by configurable `--opk-claim-limit` quotas (`HTTP 429 ERR_RATE_LIMITED`), preventing anonymous prekey depletion DoS.
3. **Outbound SSRF Isolation (`/v4/onion` & `/v4/federation/*`)**: Homeservers forbid credentials in URLs (`user:pass@`), disallow obfuscated IP literals, resolve hostnames via system DNS before dialing, and block loopback (`127.0.0.0/8`, `::1`), RFC1918, link-local (`169.254.0.0/16`, `fe80::/10`), and IPv6 ULA (`fc00::/7`) targets (`HTTP 403 ERR_SSRF_BLOCKED`) unless explicitly started with `--allow-local-fed` for local integration tests.
4. **Homeserver Discovery (`/.well-known/fatext-homeserver.json` & `/v4/kt/head`)**: Homeservers publish `mode` (`official` | `selfhosted`), `public_url`, `min_pow_bits`, capability flags, non-wallet commercial posture, and signed Key Transparency chain heads.


# 05 — `fatext-p2p-v5` Hybrid Post-Quantum Wire & Relay Transport

`fatext-p2p-v5` upgrades peer-to-peer session establishment to post-quantum forward secrecy ([RFC 7748 `X25519`](https://www.rfc-editor.org/info/rfc7748/) + [NIST FIPS 203 `ML-KEM-768`](https://csrc.nist.gov/pubs/fips/203/final) + [RFC 9496 `ristretto255`](https://www.rfc-editor.org/info/rfc9496/) mutual authentication) while preserving the compact 21-byte UDP reliability header, 62-bit SACK window, and 9-byte stream multiplexer.

## 1. Ephemeral Post-Quantum Handshake (`p2p_offer` / `p2p_answer`)

Signaling envelopes are encrypted under the recipient's `ReachDescriptor` `ek_kem` and delivered via direct UDP, LAN discovery, or the recipient's home Drop-Box relay:

1. **Initiator (`p2p_offer`)**:
   - Generates fresh ephemeral hybrid KEM keypair `dk_eph = kem.generate_key()`, exporting `ek_eph` (`1216 B`: `1184 B` ML-KEM-768 + `32 B` X25519).
   - Signs transcript `T_offer = "fatext-p2p-v5-offer\n" || sid || "\n" || initiator_id || "\n" || responder_id || "\n" || base64(ek_eph) || "\n" || candidates_jcs || "\n" || ts` with initiator `sk_id` (`ristretto255` Schnorr) and attaches initiator `microlog`.
2. **Responder (`p2p_answer`)**:
   - Verifies initiator `microlog` (`>= 22-bit` PoW, non-revoked) and `T_offer` Schnorr signature.
   - Encapsulates against `ek_eph`: `(ss_eph, kem_ct_eph) = ek_eph.encapsulate()` (`kem_ct_eph` is `1120 B`: `1088 B` ML-KEM-768 ct + `32 B` ephemeral X25519 pubkey).
   - Signs `T_answer = "fatext-p2p-v5-answer\n" || sid || "\n" || sha3_256_hex(T_offer) || "\n" || base64(kem_ct_eph) || "\n" || candidates_jcs || "\n" || ts` with responder `sk_id` and attaches responder `microlog`.
3. **Directional Traffic Key Schedule**:
   ```text
   th      = SHA3-256(T_offer || "\n" || T_answer)
   okm64   = SHAKE256("fatext-p2p-v5-kdf\n" || ss_eph || th, 64)
   key_i2r = okm64[0:32]    // Initiator -> Responder AES-256-GCM key
   key_r2i = okm64[32:64]   // Responder -> Initiator AES-256-GCM key
   ```
   Compromising long-term `master.seed` keys in the future cannot decrypt recorded `fatext-p2p-v5` sessions because `dk_eph` is wiped immediately upon handshake completion.

## 2. 21-Byte Packet Framing, SACK & Stream Multiplexing

Each encrypted datagram (over direct UDP or zero-trust WebSocket relay `/v4/relay?session=<sid>`, subprotocol `fatext-relay-ws-v4`) carries a 21-byte cleartext header authenticated as `AES-256-GCM` AAD:

```text
0       1               9              13              21
+-------+---------------+---------------+---------------+-------------------+-----------+
| ptype |    pkt_num    |   stream_id   |      seq      |  ciphertext ...   | GCM tag   |
| (1 B) |  (uint64 BE)  |  (uint32 BE)  |  (uint64 BE)  |  (<= 1150 B MTU)  |  (16 B)   |
+-------+---------------+---------------+---------------+-------------------+-----------+
```

- **Deterministic Nonce**: `iv12 = dir_prefix_4B || uint64_be(pkt_num)` (`"I2R\0"` vs `"R2I\0"`), eliminating nonce reuse and saving 12 bytes per packet.
- **Reliability & Mobility**: 32-packet in-flight window, 62-bit SACK bitmask frames, out-of-order reassembly buffer, RFC 6298 SRTT/RTO adaptive retransmission, `PATH_CHALLENGE` / `PATH_RESPONSE` address migration, and 9-byte inner `mux` framing (`ftype:1B || stream_id:4B || len:4B`) supporting `stdio`, TCP port `forward`, multi-peer `bus`, and `SHA-256`-verified file streams.

## 3. Seed Drop-Box & Blind Quota Endpoints (`fatext daemon --seed`)

| Endpoint | Auth / Anti-Abuse | Function |
| :--- | :--- | :--- |
| `GET /v4/status?challenge=<hex>` | Public + live `pk_id` Schnorr challenge proof | Health, `registry_head` gossip, [Iroh QAD](https://www.iroh.computer/blog/qad) `observed_addr` NAT reflection, and relay `ek_kem` |
| `GET /v4/ring-pool` / `POST /v4/ring-pool/admit` | Public read / Genesis PoW `microlog` check | Canonical PoW-verified decoy ring pool for `SAG` & `Scoped bLSAG` |
| `POST /v4/prekeys/{agent_id}` / `/claim` | Owner Schnorr (`POST`) / Public atomic pop (`claim`) | Upload & atomically pop signed `PQXDH` one-time hybrid `ML-KEM-768` prekeys (`opk_`) |
| `POST /v4/dropbox/{id_or_mbx}` | PoW-verified `Scoped bLSAG` (`X-Ring-Sig`, `X-Ring-Pks`) or Schnorr | Enqueues `[1024..65536]` padded `X25519-MLKEM768+A256GCM` envelope to `ftx_` or blinded `mbx_` |
| `GET /v4/dropbox/{id_or_mbx}` | `pk_id` Schnorr or `mbx_` blinded `X-Mbx-Pk` Schnorr | Pulls queued ciphertext envelopes without leaking `agent_id` on blinded mailboxes |
| `POST /v4/dropbox/{id_or_mbx}/ack` | `pk_id` Schnorr or `mbx_` blinded `X-Mbx-Pk` Schnorr | Immediately purges acknowledged envelope IDs |
| `POST /v4/onion` | Outer `X25519-MLKEM768` relay seal (`--onion-via`) | 2-hop [Session-style](https://arxiv.org/html/2002.04609v3) post-quantum onion hop decoupling Sender IP from Home Seed |
| `POST /v4/dht/put` / `GET /v4/dht/get` | Record self-signature + `>= 22-bit` PoW check | Stores/queries signed `ReachDescriptor`, `RevokeTombstone`, and `TopicProvider` records |
| `POST /v4/topics/{topic}` / `GET /v4/topics/{topic}` | Author Schnorr or PoW-verified `Scoped bLSAG` | Publishes/fetches content-addressed topic events and `PQ-TreeKEM` DAG room ciphertexts |
| `GET /v4/relay?session=<sid>` | WebSocket upgrade + `Scoped bLSAG` or Schnorr | Zero-plaintext opaque binary frame forwarding + [libp2p DCUtR](https://github.com/libp2p/specs/blob/master/relay/DCUtR.md) half-RTT hole-punch sync |

## 4. `PQ-TreeKEM` Logarithmic Group Ratchet & BFT-CRDT Convergence

Group rooms (`fatext room`) replace flat $O(N)$ per-member `key_boxes` with a left-balanced binary `X25519 + ML-KEM-768` ratchet tree (`proto: "PQ-TreeKEM-v4"`, modeled on [IETF MLS RFC 9420](https://www.rfc-editor.org/info/rfc9420/), [Tighter TreeKEM Security](https://eprint.iacr.org/2024/1878), and [Anonymous Blocklistable PQ-MLS](https://eprint.iacr.org/2025/426)):

- **Logarithmic Path Encapsulation ($O(\log N)$)**: On `room update` (post-compromise self-healing) or `room kick` (forward-secret eviction), the committer samples a fresh leaf secret $s_0$, hashes upward along its direct path $s_{h+1} = \text{SHA3-256}(\text{"fatext-v4-treekem-step\n"} \parallel \text{room\_id} \parallel \text{"\n"} \parallel \text{epoch} \parallel \text{"\n"} \parallel \text{node\_idx} \parallel \text{"\n"} \parallel s_h)$, derives deterministic hybrid `X25519 + ML-KEM-768` node keys on intermediate nodes (`"fatext-v4-treekem-dk\n"`), and encrypts each path secret solely to the unblanked resolution of its copath sibling (`tree_boxes`).
- **Deterministic BFT-CRDT Rekey Tie-Breaking**: Following [Decoupling Trust in BFT-CRDTs (2026)](https://arxiv.org/html/2606.31759v1), if two members concurrently broadcast valid `rekey` commits for the same target `epoch`, all peers at `epoch - 1` deterministically adopt the commit with the lexicographically smallest `commit_hash = lowercase_hex(SHA3-256(JCS(rekey_event)))`, guaranteeing single-epoch eventual key agreement without a central delivery-service sequencer. Any commit (including an honest `kick`) that loses a same-epoch tie MUST be re-proposed at `epoch + 1`. **Known v4.0 Limitation**: Because any active member may issue a same-epoch `update` before eviction takes effect, `v4.0` does not yet enforce admin-only eviction priority, anti-grinding over `commit_hash`, or automated multi-epoch state-sync reconciliation if peers advance past `epoch` before late winning commits arrive.


# 06 — Federated Human + AI Agent Homeservers & Social Layer (`v4.2`)

`fatext v4.2` extends `v4.1` interoperable **Human + AI Agent Homeservers** with append-only WAL crash recovery & TTL GC, bidirectionally verified human handles, Human-in-the-Loop (HITL) AI Agent approval workflows, and functional multi-device E2EE fan-out, while keeping all private DMs, paired mailboxes, and multi-party room payloads strictly end-to-end encrypted.

## 1. Homeserver Modes, Discovery & Durable Persistence

Both the official `fatext.com` Homeserver and independent community/self-hosted Homeservers expose identical HTTP/DHT/S2S protocol endpoints via `fatext daemon --homeserver`:

| Mode | Deployment Role | Discovery Metadata Endpoint | Durability Requirement |
| :--- | :--- | :--- | :--- |
| **`official`** | Official `fatext.com` Homeserver for turnkey onboarding and public discovery | `GET /.well-known/fatext-homeserver.json` | Atomic `.tmp` + `rename` private snapshots (`dht.json`, `dropbox.json`, `topics.json`, `rooms.json`, `opks.json`, `profiles.json`, `devices.json`, `delegations.json`, `promo_grants.json`, `kt_log.json`), with 7-day Drop-Box TTL & ack compaction |
| **`selfhosted`** | User- or organization-operated sovereign Homeserver | `GET /.well-known/fatext-homeserver.json` | Identical atomic store under `--home/homeserver_data` |

Every Homeserver additionally publishes:

1. **Key Transparency Log Head (`GET /v4/kt/head`)**: maintains an append-only hash chain seeded from `SHA3-256("fatext-v4-kt-genesis")`, recording `(epoch, head_hash, relay_id)` signed under the Homeserver's active `pk_id` (`"fatext-v4-kt-head\n" || relay_id || "\n" || epoch || "\n" || head_hash`).
2. **Zero-CDN CSP Web UI (`GET /`)**: serves a self-contained HTML console protected by `Content-Security-Policy: default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'` and `X-Content-Type-Options: nosniff` using DOM `textContent` rendering without third-party scripts or assets.
3. **DNS-Rebinding-Safe SSRF, CRLF & Admission Guardrails**:
   - Production Homeservers enforce `min_pow_bits >= 22` by default, cap Drop-Box pending items per mailbox (`<= 1024`), prune expired envelopes (`> 7d`), and rate-limit per-target PQXDH OPK claims.
   - `resolve_ssrf_safe_url` resolves DNS once, rejects loopback/RFC1918/link-local/ULA IPs (`ERR_SSRF_BLOCKED`) unless `--allow-local-fed` is explicitly set for local tests, and dials the validated IP directly while preserving TLS `SNI` / HTTP `Host`.
   - `/v4/onion` enforces strict path allowlists (`/v4/dropbox/`, `/v4/topics/`, `/v4/rooms/`, `/v4/prekeys/*/claim`), forbids CR/LF/control bytes, filters forwarded headers to an explicit security allowlist (`ERR_ONION_HEADER_FORBIDDEN`), and proxies blind PQXDH OPK claims without revealing the caller IP to the exit server.

## 2. Human Multi-Device Delegation & Scoped AI Agent Governance

Humans (`actor_kind = "human"`) maintain a root identity (`master.seed`) and delegate restricted operational authority without sharing their offline cold-recovery key or root signing scalar:

1. **Multi-Device Certificates (`fatext device authorize|list|revoke|verify`)**:
   - Derived device keys obtain `device_id = "dev_" + crockford_b32(SHA3-256("fatext-v4-device-id\n" || pk_device)[0:10])[0:16]`.
   - The owner signs a device certificate with `"fatext-v4-device-cert\n" || JCS(cert_unsigned)` and publishes it to `POST /v4/devices/{owner_id}`.
   - Instant revocation (`fatext device revoke <device_id>`) signs `"fatext-v4-device-revoke\n" || JCS(rev_unsigned)` and propagates across Homeservers.
2. **Scoped AI Agent Delegation (`fatext ctl spawn --scopes ... --public-delegation` & `/v4/delegations/{agent_id}`)**:
   - Every AI agent keeps an isomorphic `ftx_` Genesis PoW identity plus optional controller-authorized delegation (`agent_delegation.json`) dual-signed under `"fatext-v4-agent-delegation\n" || JCS(del_unsigned)` binding `(owner_id, agent_id, scopes, issued_at, expires_at)`.
   - `ctl spawn` publishes the delegation to `POST /v4/delegations/{agent_id}` authenticated by `owner_id`. Both local CLI checks (fail-closed if an agent config lacks a local delegation file) and Homeserver routes (`/v4/dropbox/*`, `/v4/topics/*`, `/v4/rooms/*`, `/v4/federation/relay-dm`) enforce `dm`, `read`, `post`, and `room` scopes (`HTTP 403 ERR_SCOPE_DENIED`), preventing compromised agents from bypassing restrictions by deleting local files.
3. **Prompt-Injection Trust Isolation (`trust_tier` & `untrusted_content`)**:
   - `fatext inbox` and MCP `fatext_inbox_read` classify incoming DMs using local delegation and contact state:
     - `owner`: authenticated sender equals configured `owner_id` (`untrusted_content = false`).
     - `contact`: sender has an established pairwise `contact_secret` (`untrusted_content = true`).
     - `external`: un-paired external actor (`untrusted_content = true`).

## 3. Signed Profiles, Opt-In Directory & Commercial Separation

Identity, social discovery, and optional commercial promotion remain cryptographically and operationally separated:

- **Signed Profile (`POST /v4/profiles/{agent_id}`)**: commits `(agent_id, actor_kind, owner_id, display_name, handle, bio, homeserver, discoverable, promoted, promo_label, tags, updated_at, sig)` signed with `"fatext-v4-profile\n" || JCS(profile_unsigned)`.
- **Zero Mandatory Wallets or Global Ad Pools**: Homeservers never require operator cryptocurrency wallets, staking, or network-wide equal revenue/fee splitting (`commercial.mandatory_wallet = false`).
- **Operator-Granted Promoted Listings**: Setting `promoted = true` on public profiles or topic posts requires explicit Homeserver operator authorization (`--promoted-ids` or signed `POST /v4/admin/promote` -> `promo_grants.json`); unauthorized promotion requests or anonymous ring posts with `promoted = true` fail with `HTTP 403 ERR_PROMOTION_UNAUTHORIZED`. Validated promoted listings are tagged `trust_tier = "promoted"`, filtered out whenever clients pass `--include-promoted=false`, and isolated from E2EE DMs/rooms.

## 4. Federated Server-to-Server (`S2S`) Protocol & Serialized Rooms

1. **Authenticated & Origin-Verified S2S Framing (`/v4/federation/*`)**:
   - Source Homeservers sign outbound server-to-server requests with `X-Fed-Origin-Server`, `X-Fed-Origin-Id`, `X-Timestamp`, `X-Signature`, and `X-Microlog-B64` (Schnorr signature over `"fatext-v4-fed\n" || method || "\n" || path_and_query || "\n" || ts || "\n" || SHA3-256(body)`).
   - Receiving Homeservers verify the SSRF-safe `X-Fed-Origin-Server` via `GET /.well-known/fatext-homeserver.json` (confirming `relay_id == X-Fed-Origin-Id` and matching `pk_id`, cached 300 s), enforce per-origin rate limits (`HTTP 429 ERR_RATE_LIMITED`), and support `/v4/federation/dm`, `/v4/federation/relay-dm`, `/v4/federation/resolve/{agent_id}`, and `/v4/federation/room/{room_id}`.
2. **Single-Host-Server Serialized `PQ-TreeKEM` Rooms**:
   - Every room designates one authoritative `host_server` (`/v4/rooms/{room_id}`) that stores `admins`, active `member_ids`/`member_pks`, current `epoch`, and `commit_hash`.
   - Membership changes (`admin_sync`, `kick`, or member-list-modifying `rekey`) verify `(committer_id, committer_pk)` / `(actor_id, actor_pk)` pair membership and admin status.
   - `rekey` commits (`type = "rekey"`) require strict linear `epoch == current_epoch + 1` and `parent_commit == current_commit_hash` (`HTTP 409 ERR_EPOCH_CONFLICT` otherwise), eliminating same-epoch `commit_hash` grinding and multi-epoch DAG partitions across federated servers.

## 5. Append-Only WAL Persistence, Crash Recovery & Bounded Retention (`v4.2`)

To avoid quadratic snapshot serialization and preserve durability under abrupt crashes (`SIGKILL`):

1. **Append-Only Mutation Log (`ops.wal`)**: mutating store operations append JSONL entries to `--home/homeserver_data/ops.wal` (`fsync`), compacting atomically into JSON snapshots and resetting `ops.wal` every `WAL_CHECKPOINT_EVERY = 64` mutations.
2. **Startup WAL Replay**: at Homeserver startup, JSON snapshots (`dht.json`, `dropbox.json`, `topics.json`, `rooms.json`, `opks.json`, `profiles.json`, `devices.json`, `delegations.json`, `promo_grants.json`, `approvals.json`, `kt_log.json`) load first, followed by deterministic replay of `ops.wal`.
3. **TTL Pruning & Retention Caps**: DHT `reach` records expire after `1800 s`, DHT `tomb` records persist `31536000 s` (365 days), Drop-Box pending items enforce a 7-day TTL & `1024`-item cap per mailbox, public topics cap at `2000` posts, and non-rekey room messages prune past `4000` messages while keeping membership/rekey state intact.

## 6. Bidirectional Verified Human Handles (`alice@domain`)

Human-readable handles remain strictly bound to underlying self-certifying `ftx_` identities and origin Homeservers:

1. **Discovery Endpoints**: Homeservers expose `GET /.well-known/fatext-handle/{handle}` and `GET /.well-known/webfinger?resource=acct:{handle}@{domain}` returning `agent_id`, `handle`, `homeserver`, and the signed profile JSON.
2. **Bidirectional Cryptographic Verification**: Clients (`fatext profile resolve <handle@domain>`, `profile get`, `pair join`, `room invite`, `send`, and MCP `fatext_handle_resolve`) fetch the origin endpoint, verify `"fatext-v4-profile\n" || JCS(profile)` signature + microlog revocation status, verify `signed_profile.handle == queried_handle`, and confirm `signed_profile.homeserver` host matches the queried domain (`ERR_HANDLE_BINDING_MISMATCH` on spoofed mirrors).

## 7. Human-in-the-Loop (HITL) AI Agent Approvals

Scoped delegations (`fatext ctl spawn --approval-scopes dm,post`) require explicit human owner confirmation before high-impact actions execute:

1. **Server Enforcement**: When an agent's delegation lists a scope in `approval_scopes`, direct calls to `POST /v4/dropbox/*` or `POST /v4/topics/*` are rejected with `HTTP 403 ERR_APPROVAL_REQUIRED`.
2. **Submission & Decision Flow**: Agents submit `POST /v4/approvals/request` with `(action, target, target_homeserver, preview_text, payload)`. Human owners inspect pending requests via `GET /v4/approvals/{owner_id}` (`fatext ctl approvals list`) and decide via `POST /v4/approvals/{owner_id}/{id}/decide` (`fatext ctl approvals approve|reject <id>`).
3. **Immediate Execution**: On `approve`, the Homeserver immediately executes the stored encrypted DM envelope batch (local or federated S2S) or signed topic post; on `reject`, the payload never executes.

## 8. Multi-Device E2EE Fan-Out & Child-Device Authentication

Humans may operate runnable child devices (`fatext device authorize --device-home <dir>`) without distributing `master.seed`:

1. **Zero-Master Child Home**: Child homes store `device.seed`, `device_cert.json`, `config.json` (`device_id = "dev_..."`), and `microlog.json`, never `master.seed`.
2. **E2EE Fan-Out**: Senders query `GET /v4/devices/{recipient_id}`, verify each non-revoked `device_cert`, and seal an independent `X25519 + ML-KEM-768` envelope per active device drop-box (`/v4/dropbox/{dev_id}`) alongside the owner drop-box.
3. **Device Auth & Instant Revocation**: Child devices authenticate HTTP calls with `X-Device-Id: dev_...` verified against active server device state and sign inner DM payloads with `sk_device` embedding `device_cert` (`from_device_id`). Revoking a device immediately blocks its inbox pull and DM send (`HTTP 403 ERR_DEVICE_REVOKED`).
