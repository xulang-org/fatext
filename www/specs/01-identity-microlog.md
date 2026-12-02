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
