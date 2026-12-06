# Transition to a hybrid post-quantum KEM

Status: 2026-12-03. Step 1 is implemented in this tree (spec, Go server
and oracle, fixtures, all six clients, hybrid required except Swift below
macOS/iOS 26, which selects X25519); the six-runner harness is green with
every runner on 0x647a, the Swift runner being on macOS 26. Steps 2 to 4 are not started;
step 2 lives outside this repo.

## 1. Choice: MLKEM768-X25519 (X-Wing), KEM ID 0x647a

Source: draft-ietf-hpke-pq-04 (2026-03-02), which registers the KEM by
reference to draft-irtf-cfrg-concrete-hybrid-kems; it is the KEM every
library below calls "X-Wing".

| | X25519 (today) | MLKEM768-X25519 |
|---|---|---|
| KEM ID | 0x0020 | 0x647a |
| Npk (public key) | 32 | 1216 |
| Nenc (encapsulated key) | 32 | 1120 |
| Nsecret | 32 | 32 |

KDF (HKDF-SHA256, 0x0001) and AEAD (AES-256-GCM, 0x0002) stay. The
response derivation (SPEC 4.4), framing (4.3), and session recovery token
(6) are unchanged in form; only the lengths of `public_key` and `enc`
change. `Ehbp-Encapsulated-Key` grows to 2240 hex characters. Every hop
between client and server needs a per-header limit above that: nginx
defaults to 8 KiB, but a proxy capped at 2 KiB rejects hybrid requests, so
check the deployment before servers advertise the hybrid.

Why not pure ML-KEM-768 (0x0041) or MLKEM768-P256 (0x0050): the hybrid
keeps today's X25519 security floor if ML-KEM falls, and X25519 is what
every SDK already ships. P-256 would only matter for FIPS, which EHBP does
not target.

## 2. Library readiness (measured 2026-12-03)

| SDK | HPKE library | X-Wing | Needed |
|---|---|---|---|
| Go | stdlib `crypto/hpke` (go 1.26) | `hpke.MLKEM768X25519()` | nothing |
| JS | `@panva/hpke-noble` 1.0.3 | `KEM_MLKEM768_X25519` (via `@noble/post-quantum`, already a transitive dep) | nothing |
| Rust | `hpke` 0.14.1 | `hpke::kem::XWing` behind feature `mlkem` | add the feature (pulls `ml-kem` + `x-wing`) |
| Kotlin | `bcprov-jdk18on` 1.85 | no; 1.87 has `HPKE.kem_X_WING` + `XWingKEM` | bump to 1.87 |
| Swift | CryptoKit | `HPKE.KEM.XWingMLKEM768X25519`, `@available(macOS 26, iOS 26)` | runtime `#available` fallback; package floor stays macOS 14 / iOS 17 |
| Python | `pyhpke` 0.6.5 | DHKEM only | hand-roll X-Wing as a `pyhpke.KEMInterface` over `cryptography.hazmat...mlkem.MLKEM768` + X25519 + SHA3-256; `cryptography>=48` (first version with ML-KEM in the default OpenSSL wheels) |

Five independent X-Wing implementations (Go, RustCrypto, noble,
CryptoKit, BouncyCastle) plus a sixth hand-rolled one. The conformance
e2e round-trip against the Go oracle is the interop proof; do not trust
the KEM ID alone.

## 3. Wire format: no new framing

EHBP's `/.well-known/hpke-keys` body is a bare `key_config` (no RFC 9458
two-byte length prefix), and every SDK already ignores bytes after the
first config (fixture `parse-config-two-configs-first-wins`). That gives a
backward-compatible multi-config encoding for free:

```
key_config(X25519) || key_config(MLKEM768-X25519)
```

- Old clients read the first config, use X25519, ignore the rest. Unchanged.
- New clients parse configs in sequence until the data ends or a KEM ID
  whose `Npk` they do not know appears, then **require** 0x647a: an X25519
  config is validated but never selected, so an on-path attacker who strips
  the hybrid config gets `UNSUPPORTED_SUITE`, not a downgrade. The only
  exception is a platform without the hybrid (Swift below OS 26), which
  takes X25519.
- Any parsed config with more than one cipher suite or an unknown KDF/AEAD
  rejects the whole key configuration, as SPEC 3.2 says: a server has no
  business advertising a broken config.

Server-side dispatch: the request carries no key id, so the server picks
the private key by `enc` length (32 or 1120). The two lengths are
distinct by construction and the KEM is also bound into the HPKE
`suite_id`, so a mismatched key fails at decapsulation (422) as it does
today. `shortcut: length dispatch assumes advertised KEMs have distinct
Nenc; add Ehbp-Key-Id if a third KEM is ever advertised.`

## 4. SPEC amendments

- 3.1: the body MAY contain several concatenated `key_config`s.
- 3.2: list both KEMs; add the selection rule above; keep "exactly one
  cipher suite per config".
- 4.1 / 5.4: "not the KEM's encapsulated-key length" becomes "not the
  encapsulated-key length of any advertised KEM".
- 6: `request_enc` is 32 or 1120 bytes.
- 7.3: reference implementation lists both suites; note the hybrid's
  purpose.
- `conformance/spec/errors.md`: `UNSUPPORTED_SUITE` wording.

## 5. Per-SDK touch list

Each SDK pins `32` for `request_enc` in three places (derive, session
token, encapsulated-key validation) and `0x0020` once in the config
parser. Every one of those lines changes.

- **Go** (reference + only server): `identity.go` `NewIdentity` returns a
  dual-key identity (hybrid primary with an X25519 legacy `Identity`),
  `NewIdentityForKEM` a single-KEM one; `kemSizes` maps a KEM id to
  `Npk`/`Nenc`; `UnmarshalPublicConfig` loops configs. `derive.go`,
  `crypt.go` and `session_recovery.go` accept both `enc` lengths.
  `MarshalConfig` emits the legacy config first, then its own;
  `DecryptRequestWithContext` dispatches on `len(enc)`. `IdentityStore`
  gains `Legacy`, so `Export`/`Import`/`FromFile` persist both keys.
- **JS**: `identity.ts` `createSuite(kemId)`, parser loop; `derive.ts:29`.
  Browser bundle grows by ML-KEM code that is already installed but
  tree-shaken today; measure.
- **Python**: new `xwing.py` (encap/decap/deserialize, ~60 lines, with
  one KAT test from the draft); `identity.py`, `derive.py`, `session.py`,
  `protocol.py`; `pyproject.toml` `cryptography>=48`.
- **Rust**: `Cargo.toml` feature `mlkem`; `identity.rs` wraps the two
  `Kem` types in an enum (the sender context is generic over the KEM);
  `derive.rs`, `session.rs`, `protocol.rs` constants.
- **Swift**: `Identity.swift` stores the KEM id and the raw public key
  bytes and rebuilds the CryptoKit key per request;
  `#available(macOS 26, iOS 26, tvOS 26, watchOS 26, *)` picks X-Wing,
  else X25519. `HPKEConfig`, `Protocol.swift` constants.
- **Kotlin**: `build.gradle.kts` 1.85 to 1.87; `Identity.kt` KEM table,
  `RequestEncLength` usages (also used for the public key length at
  `Identity.kt:106`, which must become per-KEM).
- **Conformance**: `gen_fixtures.py` needs a real X-Wing public key (an
  all-`07` key fails ML-KEM modulus validation; generate once with Go and
  embed). New fixtures: `config.json` X-Wing only, dual, unknown-KEM
  first then X25519, X-Wing pk wrong length; `crypto.json` derive and
  token with a 1120-byte `enc`; `e2e.json` X-Wing round-trip and
  token-across-process with the oracle serving both configs. The adapter
  result should report the KEM used so the harness can prove the X-Wing
  path ran on every runner (anti-concealment rule 6). Oracle: load both
  identities.

## 6. Rollout

1. **Spec + fixtures + oracle + six SDK clients** (this PR). Each client:
   X-Wing KEM, multi-config parsing, hybrid required, length relaxations,
   harness green. Do not release the clients yet.
2. **Servers advertise dual configs**, X25519 first, and the attestation
   binds the hybrid key. Lives outside this repo (the EHBP middleware
   deployment in cvmimage). Old clients see nothing.
3. **Release the six clients.** They fail against any server that still
   serves X25519 only, so step 2 must be complete everywhere first.
4. **Drop X25519** once no supported client version predates step 3.
   Blockers to track: Swift clients on macOS/iOS below 26 stay on X25519
   until the package floor is raised (they are the one remaining downgrade
   surface); any pinned app SDK versions.

## 7. Risks

- Interop between the six X-Wing implementations (combiner label,
  seed-expanded private keys). Covered by step 1's e2e fixtures on every
  runner; a divergence shows up as a 422 on the oracle.
- Header size: 2240-character header hits proxies with a 2 KiB per-header
  cap (rare; nginx default is 8 KiB). Decide before step 3 whether the
  Tinfoil edge has such a cap.
- `cryptography>=48` raises the Python floor from 42; check downstream
  pins (tinfoil-python).
- Session recovery tokens persisted by old clients still carry 32-byte
  `enc`; the relaxed check keeps them valid.
