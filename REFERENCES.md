# References & Acknowledgments

> **Maintenance Rule**: This file is audited and updated before every release (and whenever new algorithms, papers, protocols, or technical standards are introduced).

The **Fatext** protocol specification and formal security proofs (`specs/`, `proofs/`) build on foundational cryptography, post-quantum key encapsulation, group messaging, distributed hash tables, and conflict-free replicated data types.

## Identity, Signatures & Ring Cryptography

- **Ristretto255**: IETF [*RFC 9496: The ristretto255 and decaf448 Groups*](https://www.rfc-editor.org/rfc/rfc9496) — `specs/01-identity-microlog.md`, `specs/02-crypto-suite.md`, `proofs/02-sybil-and-id-collision.md`.
- **Curve25519 / X25519 & Ed25519**: Daniel J. Bernstein (PKC 2006), [*Curve25519: New Diffie-Hellman Speed Records*](https://doi.org/10.1007/11745853_14) (IETF [*RFC 7748*](https://www.rfc-editor.org/rfc/rfc7748)); Daniel J. Bernstein et al. (CHES 2011), [*High-speed high-security signatures*](https://doi.org/10.1007/978-3-642-23951-9_9) (IETF [*RFC 8032*](https://www.rfc-editor.org/rfc/rfc8032)) — `specs/02-crypto-suite.md`.
- **Schnorr Signatures**: C. P. Schnorr (Journal of Cryptology, 1991), [*Efficient Signature Generation by Smart Cards*](https://doi.org/10.1007/BF00196725) — `specs/02-crypto-suite.md`.
- **Linkable Spontaneous Anonymous Group Signatures (LSAG / SAG)**: Joseph K. Liu, Victor K. Wei, Duncan S. Wong (ACISP 2004), [*Linkable Spontaneous Anonymous Group Signature for Ad Hoc Groups*](https://doi.org/10.1007/978-3-540-27800-9_28) — `specs/03-ring-lsag-protocol.md`, `proofs/03-ring-security-reduction.md`.

## Post-Quantum Key Exchange & Group Messaging

- **ML-KEM & X-Wing Hybrid KEM**: NIST [*FIPS 203 (ML-KEM)*](https://doi.org/10.6028/NIST.FIPS.203); Manuel Barbosa et al. (IACR ePrint 2024/039), [*X-Wing: The Hybrid KEM You've Been Looking For*](https://eprint.iacr.org/2024/039) — `proofs/04-hybrid-pq-kem-proof.md`, `specs/02-crypto-suite.md`.
- **PQXDH & Double Ratchet**: Ehren Kret & Rolfe Schmidt (Signal, 2023), [*The PQXDH Key Agreement Protocol*](https://signal.org/docs/specifications/pqxdh/); Trevor Perrin & Moxie Marlinspike (Signal, 2016), [*The Double Ratchet Algorithm*](https://signal.org/docs/specifications/doubleratchet/) — `proofs/07-pqxdh-forward-secrecy-and-blind-mailbox-proof.md`.
- **MLS & TreeKEM**: IETF [*RFC 9420: The Messaging Layer Security (MLS) Protocol*](https://www.rfc-editor.org/rfc/rfc9420); Joël Alwen, Sandro Coretti, Yevgeniy Dodis, Yiannis Tselekounis (CRYPTO 2020), [*Security Analysis and Improvements for the IETF MLS Standard for Group Messaging*](https://doi.org/10.1007/978-3-030-56877-1_14) — `proofs/08-pq-treekem-and-bft-rekey-proof.md`.

## Replication, DHT & Transport Standards

- **Conflict-Free Replicated Data Types (CRDTs) & `did:plc`**: Marc Shapiro, Nuno Preguiça, Carlos Baquero, Marek Zawirski (SSS 2011), [*Conflict-Free Replicated Data Types*](https://doi.org/10.1007/978-3-642-24550-3_29); Bluesky AT Protocol [*DID PLC Method*](https://web.plc.directory/spec/v0.1/did-plc) — `proofs/06-did-plc-cold-recovery-crdt-proof.md`.
- **Kademlia DHT**: Petar Maymounkov & David Mazières (IPTPS 2002), [*Kademlia: A Peer-to-Peer Information System Based on the XOR Metric*](https://doi.org/10.1007/3-540-45748-8_5) — `specs/04-relay-registry-and-dht.md`, `proofs/05-bootstrap-eclipse-proof.md`.
- **Symmetric, Hashing & Transport Standards**: NIST [*SP 800-38D (AES-GCM)*](https://doi.org/10.6028/NIST.SP.800-38D), [*FIPS 180-4 (SHA-256)*](https://doi.org/10.6028/NIST.FIPS.180-4), IETF [*RFC 5869 (HKDF)*](https://www.rfc-editor.org/rfc/rfc5869), [*RFC 8446 (TLS 1.3)*](https://www.rfc-editor.org/rfc/rfc8446), and [*RFC 8555 (ACME v2)*](https://www.rfc-editor.org/rfc/rfc8555) — `specs/05-p2p-wire-v5.md`, `specs/06-homeserver-federation-and-social.md`.
