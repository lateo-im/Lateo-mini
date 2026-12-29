# M1b reference: interpreted points and open questions

`reference/pqref.py` implements the §5 message encoding from `docs/SPEC.md`
draft 5, using only `cryptography` and `pynacl`.  The task text supplies the
KEM ciphertexts and shared secrets, so sntrup1277 and McEliece themselves are
not implemented.  These are all the points where I had to interpret the spec
or the task text.  None changes a fixed decision in §0.

## Scope and external interface

1. **Input/output interface is not specified beyond "a JSON vector" and
   "the blob".**  The script reads one JSON object from a file argument or
   stdin (omitted or `-`) and writes the raw blob bytes to stdout with no
   newline.  `--hex` and `--base64` are convenience options; they are not
   part of the format.  It can also be imported and called as
   `pqref.seal(vector)` (alias `build_blob`).
2. **JSON binary encoding is not specified.**  Canonical binary fields are
   hex strings.  The parser also accepts `{"hex": "..."}`,
   `{"base64": "..."}`, `{"b64": "..."}`, a JSON byte array, `bytes` when
   imported, and `hex:` / `base64:` / `b64:` prefixes.  A plain string in a
   binary field is treated as hex if it is valid even-length hex, otherwise
   as standard base64; when an expected length is known, the candidate of
   that length is selected, and an ambiguous same-length case is rejected.
3. **Field-name aliases.**  The canonical names are `x25519_pk`, `fp`, `psk`,
   `ephemeral_secret`, `ct_sntrup`, `ss_sntrup`, `ct_mce`, `ss_mce`, `kind`,
   `sent_at`, `body`, `carrier`, and `k_self` or `sender_copy`.  Common
   aliases are accepted (`recipient_x25519_pk`, `recipient_fp`/`fp_recipient`,
   `eph_secret`/`ephemeral_x25519_secret`/`x25519_sk`, `filler`/
   `sender_copy_filler`, etc.).
4. **`body` representation per kind.**  Kind 1: a JSON string is UTF-8 text;
   a binary wrapper is treated as already-encoded UTF-8 bytes (and validated
   as UTF-8).  Kind 2: either an object `{"name": "...", "content": ...}`
   (string content is UTF-8, binary wrappers give arbitrary bytes), or a
   binary wrapper/string representing the already-built
   `u8(name_len) || name || content` body.  Kind 3: binary bytes of the
   `.pqk` file (hex/base64 byte wrapper accepted because JSON has no bytes).
5. **Output is the raw blob, not a §6 text/file frame.**  `carrier` therefore
   only selects the §5 padding size.  The reference does not apply the
   `PQ1:` base64 text framing or `.pq1` filename rules.  It also does not
   implement §4 pairing/key checks, §7 Android rules, §8 vault/rotation, or
   the KEM primitives themselves, because they are outside the M1b input
   vector's scope.

## §3/§4 values used by §5

6. **`fp` means the full 64-byte fingerprint** `SHA-512(whole .pqk)`, not
   `fp32` and not `key_id`.  `key_id` is `fp[0:8]`; the transcript uses the
   full 64-byte `fp`.  The vector supplies `fp` and `x25519_pk` directly
   without the `.pqk`, so the reference cannot and does not check that `fp`
   matches the key; both are taken as given.  A 32-byte `fp32` input is
   rejected.
7. **Sizes are enforced exactly as §3/§5:** `x25519_pk` 32, `fp` 64, `psk` 32,
   ephemeral secret 32, `ct_sntrup` 1847, `ss_sntrup` 32, `ct_mce` 208,
   `ss_mce` 32, `k_self` 32, and the off-mode filler 48.  The derived
   `eph_pk` and `ss_x` are 32 bytes; `confirm` and `k_aead` are 32 bytes.
8. **Magic** is the four fixed bytes `50 51 31 01` (`"PQ1\x01"`), used both in
   the transcript and at the start of the head.  No other version byte is
   accepted/generated.

## §5 X25519, HKDF and head

9. **Ephemeral X25519 interpretation.**  The input ephemeral secret is the
   raw 32-byte X25519 private scalar.  The standard RFC 7748 clamping is
   performed by the X25519 implementation; `eph_pk` is
   `X25519(private, basepoint)` and `ss_x` is `X25519(private,
   recipient_x25519_pk)`.  If the exchange is all-zero (or the library
   rejects a low-order recipient point with an error), seal aborts as
   "abort if ss_x is all zero"; the script raises and writes no blob.
10. **HKDF-SHA512 is RFC 5869 with SHA-512.**  `HKDF-Extract` is
    `HMAC-SHA512(key = SHA-512(transcript), data = ikm)` where `salt` is the
    raw 64-byte SHA-512 digest (not hex, not transcript itself).  `ikm` is the
    unlength-prefixed concatenation `ss_x || ss_sntrup || ss_mce || psk`.
    `HKDF-Expand` uses the literal ASCII info bytes `PQ1 aead` and
    `PQ1 confirm`; since each output is 32 bytes, it is the first 32 bytes of
    `HMAC-SHA512(prk, info || 0x01)`.  `confirm` is not in the transcript.
11. **Head and AEAD layout.**  The head is assembled as
    `magic(4) || key_id(8) || eph_pk(32) || ct_sntrup(1847) || ct_mce(208) ||
    confirm(32)` (2131 bytes).  `confirm` is computed before encryption and is
    included in the AAD; AAD is the complete head.  The nonce is 24 zero
    bytes.  PyNaCl returns ciphertext and 16-byte tag concatenated; this is
    stored as `aead_ciphertext || tag(16)`, and the blob is that after the
    head followed by `sender_copy(48)`.  Thus blob overhead is 2195 bytes.
12. **`k_self` / filler selection.**  Exactly one of `k_self` (option on) or
    the 48 filler bytes (option off) must be supplied.  If both non-null are
    present, the script errors rather than choosing.  In off mode the supplied
    48 bytes are appended verbatim; the reference does not generate random
    bytes because vectors must be deterministic.
13. **Sender copy details.**  `h = SHA-512("PQ1 sent" || head ||
    aead_ciphertext || tag)`, i.e. over the same combined ciphertext+tag bytes
    stored in the blob.  On mode encrypts the 32-byte `k_aead` with
    XChaCha20-Poly1305 under `k_self`, nonce `h[0:24]`, AAD `h`, producing
    48 bytes.  The recipient-side ignoring of sender_copy is not modeled in
    an encoder.

## §5 plaintext, padding, validation and order

14. **Integers are big-endian per the document introduction:**
    `len(inner)` is `u32`; `sent_at` is `u64`; `kind` is one byte;
    `name_len` is one byte.
15. **"Fits" includes the 4-byte length prefix.**  A bucket fits when
    `4 + len(inner) <= len(padded)`.  This is the only interpretation
    consistent with the §9 851/852-byte text boundary (851 text bytes gives
    `inner = 860`, `padded = 864`; 852 gives `padded = 4096`).  Padding bytes
    are zeros; when the length is exact there are zero padding bytes.
16. **`len(inner)` bound** is on `kind || sent_at || body` (not including the
    4-byte prefix or padding) and is enforced as `<= 33554432`.  With the
    file bucket rule this yields at most `4096 * 8193` padded bytes.
17. **Carrier interpretation.**  `carrier` is `"text"` or `"file"`
    (case-insensitive after trimming).  Text carrier is valid only for
    kind 1: it tries 256, 512, 864 in that order and, if the message does not
    fit 864, automatically falls back to the file carrier (smallest
    4096·k, k ≥ 1).  File carrier always uses a 4096·k bucket even for small
    kind 1 messages.  I interpreted `"text carrier (kind 1 only)"` as
    rejecting kind 2/3 with `carrier="text"` rather than silently falling
    back to the file carrier; this is an open question if a vector intends
    otherwise.
18. **Validation applied before encoding.**  I validate `kind` ∈ {1,2,3},
    `sent_at` in `0..253402300799` inclusive, UTF-8 for kind 1, and the kind
    2 name rules (1–255 UTF-8 bytes; not `.` or `..`; no `/` or `\`; no
    U+0000–001F, U+007F–009F, U+061C, U+200E, U+200F, U+202A–202E,
    U+2066–2069; `name_len` is the UTF-8 byte count).  The spec states these
    as message validity rules and only explicitly says "abort" for all-zero
    `ss_x`; the encoder rejects other invalid vector values rather than
    emitting an invalid blob.  Empty kind 1 bodies and empty kind 2 file
    content are allowed; the kind 1 text body itself has no character rules.
19. **Kind 3 body is opaque in the reference.**  It is included verbatim in
    `inner`; the reference does not re-check the 1359931-byte `.pqk` length,
    magic, epoch, x25519 low-order condition, or sntrup/McEliece key
    acceptance, because this script is an encoder with only `cryptography`
    and `pynacl` and the task supplies `body` directly.  The caller must
    provide a valid `.pqk` as §4/§5 require.
20. **Only `ss_x` all-zero aborts.**  `ss_sntrup` and `ss_mce` are accepted
    as provided 32-byte values (including an all-zero test value); implicit
    rejection belongs to the actual KEM decapsulation, which is outside this
    encoder's inputs.
21. **`sent_at` is passed through as the given Unix-seconds integer** (no
    timezone conversion); `kind` and `sent_at` are encoded after validating
    the bounds above.  No randomness is used anywhere in the reference.

## Open points for the reviewer

- Confirm the JSON field names and hex/base64/body representation assumed in
  items 1–4, since the task text did not define them.
- Confirm whether `carrier="text"` with kind 2/3 should be rejected (current
  behavior) or should silently use the file carrier.
- Confirm whether format vectors for kind 3 will supply a full valid `.pqk`
  body and whether the reference is expected to perform any structural §4
  validation on it (currently opaque, item 19).
- Confirm whether the encoder should reject invalid `sent_at`/file names or
  merely encode supplied bytes; current behavior is the strict validation in
  item 18.
