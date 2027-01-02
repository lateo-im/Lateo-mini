# PQ1 tasks (spec draft 6)

Each implementer session gets AGENTS.md, docs/SPEC.md and ONE task of this file.
Back to the reviewer: the diff, the commands run, their output, QUESTIONS.md.

## Order and gates

| step | what | starts |
|---|---|---|
| R0 | repository | now |
| M0 | integration probe (owner tests on the phone) | after R0 |
| M1a | message core (its format held through five reviews) | after R0 |
| G1 | spec freeze: an incremental review leaves no confirmed high or critical finding | now, in parallel |
| M1c | state core: vault, pairing, rotation, expiry, contacts | after G1 |
| P | ProVerif model: reviewer writes it, agent runs it | after G1 |
| G2 | P passes and the reviewer accepts M1a and M1c | |
| M2 | Android app (task written after M0) | after G2 |
| M3 | distribution | after M2 |

Done: KEM interop with the reference libraries (tools/interop/README.md); independent reference `reference/pqref.py`, matched by the reviewer's own implementation on 20 of 20 vectors. G1 passed with SPEC draft 7.

## R0: repository

Private git repository:
```
docs/SPEC.md   AGENTS.md   TASKS.md   QUESTIONS.md
core/          crate pq1-core, empty, #![forbid(unsafe_code)]
reference/     pqref.py
tools/interop/ from interop.zip
android/       empty until M0
ci.sh  deny.toml  rust-toolchain.toml  LICENSE  .gitignore
```
- Cargo workspace, toolchain 1.91.0, the dependencies of SPEC §2 with exactly those versions and features, Cargo.lock committed
- ci.sh: `cargo fmt --check`, `clippy --all-targets -- -D warnings`, `test`, `cargo deny check`, `cargo audit`, tools/interop (`s 200`, `m 10`) when the reference tools are installed
- deny.toml: crates.io only, licences compatible with AGPL-3.0-only
- LICENSE AGPL-3.0-only; .gitignore: target/, *.jks, *.keystore, local.properties

Done when ci.sh passes on the empty crate; first commit tagged `spec-d6`.

## M0: integration probe (NO cryptography)

Kotlin, minSdk 30, no INTERNET permission, AndroidX only.

1. "Generate" screen:
   - text: `"PQ1:" + random standard base64 + "."`, total length 3273 or 4084
   - files of random bytes: `test.pq1` (6291 bytes), `test.pqk` (1359931 bytes)
   - show SHA-256; buttons Copy (text only) and Share
2. "Receive" activity for ACTION_PROCESS_TEXT, ACTION_SEND (text/plain, application/octet-stream) and ACTION_VIEW (application/octet-stream). Shows length, SHA-256, MIME type, file name. Never returns data to the caller.
3. Quick Settings tile that opens Receive and reads the clipboard (`startActivityAndCollapse`: PendingIntent from API 34, Intent on API 30–33).

For text, hash the substring from `PQ1:` to `.` with whitespace removed.

Deliver: source and debug APK.

Test on the real phone, one row for each of WhatsApp, Signal, Telegram, email:

| check | result |
|---|---|
| 3273 and 4084 characters arrive as ONE message, same hash | |
| "PQ test" appears when selecting a received message | |
| copy whole message, then tile: same hash | |
| long message gets collapsed or cut | |
| `.pq1` received: tap opens PQ test; same hash | |
| `.pqk` received (1.36 MB): same | |

## M1a: message core

Scope: SPEC §2, §3, §5, §6 and the key file format of §4. No vault, no Android code.
```
generate_identity(rng) -> (Identity, pqk_bytes)
check_pqk(bytes) -> Result<Fp, Error>                    // format check only
seal(recipient_pqk, psk, sent_at, body, carrier, k_self_or_none, rng) -> blob
open(identities, retired_key_ids, psks, k_selfs, blob) -> Result<Opened, Error>
encode_text(blob) -> String
decode_text(&str) -> Result<Vec<Vec<u8>>, Error>         // every well-formed frame
```
Done when:
- the message and decoder tests of SPEC §9 pass
- vectors: a test writes JSON (every value lowercase hex, body as {"hex": …}), runs `python3 reference/pqref.py` and compares bytes
- ci.sh passes; fuzz targets for decoder, open and `.pqk` run 10 minutes without findings
- interop is run on arm64 as well and reported

## M1c: state core (after G1)

Scope: SPEC §4 and §8, without Keystore calls and UI.
First deliverable, before any code: core/VAULT.md with the state types, the functions, and where each rule of §4 and §8 is enforced. Stop there for review.
Done when the remaining tests of SPEC §9 that need no phone pass, crash and clock tests included.

## P: ProVerif (after G1)

The reviewer writes `proofs/pq1.pv` from the frozen spec; the agent installs ProVerif, runs it and returns the full output.
To prove: a message stays secret while at least one of X25519, sntrup1277, McEliece, PSK holds; only a PSK holder can make a message that opens as that contact; no key notice is accepted without the PSK; the pairing PSK stays secret if the QRs are not seen.
