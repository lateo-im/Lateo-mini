# PQ1 specification, draft 7 (2026-12-30)

This is the contract. If code and this file disagree, the code is wrong.
If this file is ambiguous, stop and ask. Do not choose.
Here integers are big-endian; base64 means the standard alphabet `A-Z a-z 0-9 + /`, no `=`, strict (unused bits zero); hex is lowercase; a day is floor(Unix seconds / 86400).

## 0. Decisions

- D1 One suite: X25519 + sntrup1277 + mceliece8192128f + 32-byte PSK. No negotiation, no reduced suite.
- D2 The PSK is mandatory. A quantum attacker removes X25519; the PSK is the third independent protection. It also authenticates the sender.
- D3 McEliece stays until a practical attack is demonstrated. Its replacement must be code-based (candidate: HQC, once standardised). Recorded risk: BSI advises against Classic McEliece in new developments (Oct 2026). In a hybrid it cannot lower confidentiality.
- D4 sntrup, not ML-KEM (owner: no cyclotomics). Recorded risk: `sntrup-kem` declares itself unaudited, with no guarantee of correctness or constant time. Review the pinned source before a public release; the interop test says nothing about timing.
- D5 No SMS, no keyboard (IME), no AccessibilityService, no overlay.
- D6 Any change of algorithms gets a new magic version byte.
- D7 Deleting old keys and old PSKs is the end user's choice, with a selectable timer. Recommended and default: 30 days (§8).
- D8 Reopening one's own sent messages is optional, off by default, labelled "less secure" (§5, §7).
- D9 Sent copies expire on their own, on a separate selectable timer (default 30 days), with or without key rotation (§8).

## 1. Threat model

In scope:
- T1 app provider, server, carrier: reads, stores, alters, replays everything that passes through, including unsent drafts.
- T2 records ciphertext today, has a quantum computer later.
- T3 takes the phone: locked, or unlocked while PQ1 is locked.

Phase 2 only (air-gapped second phone): T4 spyware on the device that encrypts and decrypts. Phase 2 creates new identities on the offline phone; v1 keys are never moved there.

Not protected: an unlocked PQ1 session in someone else's hands; coercion; metadata (who, when, size bucket); the fact that PQ1 is used; messages to one recipient are linkable by key_id; no per-message forward secrecy. Not provided: group messages; opening one's own sent messages unless the sender copy was on when they were sent. The keyboard app sees what is typed (use an offline one). A recipient cannot know or stop the sender keeping a readable copy. A replay of a message older than the last 500 opened from that contact is not noticed.

T1 + T3 together: recorded past messages become readable if the attacker opens the vault and the key is still there. §8 limits this.

If someone else may have opened the vault, every key and PSK in it is exposed: warn the contacts by voice or in person (the app lists them), then reset PQ1 (§8). They block you at once (§4) and send nothing and apply no notice until you have paired again in person.

## 2. Dependencies (Rust ≥ 1.87; pin exactly, commit Cargo.lock)

| role | crate |
|---|---|
| X25519 | x25519-dalek =3.0.0, features static_secrets, zeroize |
| sntrup1277 | sntrup-kem =0.1.0-rc.1 (rc.0 is broken for 1277) |
| McEliece, round 4 | classic-mceliece-rust =3.1.0, features mceliece8192128f, zeroize, alloc |
| AEAD | chacha20poly1305 =0.11.0, feature zeroize |
| hash, KDF | sha2 =0.11.0 and hmac =0.13.0 (feature zeroize on both), hkdf =0.13.0 |
| vault KDF | argon2 =0.6.0, feature zeroize |
| encoding | base64 =0.22.1 |
| utilities | subtle =2.6.1, zeroize =1.9.2 |
| randomness | getrandom =0.4.4, feature sys_rng |
| adapter traits | rand =0.8.8, no default features |

- No other crate in the core without approval.
- One random source, the OS, injectable in tests: one adapter implements the `getrandom::rand_core` traits (sntrup-kem) and the rand 0.8 traits (McEliece). If the OS fails it panics, so nothing is ever made from a failed read.
- McEliece: only the `*_boxed` functions; every keygen, encapsulation and decapsulation on a dedicated thread with at least 4 MiB of stack; load keys from a `Vec`, never build the array on the stack.
- argon2: `hash_password_into_with_memory` on your own buffer, then zeroize it (`hash_password_into` frees it unwiped).
- Plaintext buffers are `Zeroizing`; decrypt in place.

## 3. Sizes (bytes)

| | public | secret | ciphertext | shared |
|---|---|---|---|---|
| X25519 | 32 | 32 | 32 (ephemeral) | 32 |
| sntrup1277 | 2067 | 3059 | 1847 | 32 |
| mceliece8192128f | 1357824 | 14120 | 208 | 32 |

## 4. Identity, pairing, contacts

**Public key file** `.pqk`, exactly 1359931 bytes:
`"PQK1" || epoch(u32) || x25519_pk || sntrup_pk || mceliece_pk`

- `epoch` starts at 1 and grows by 1 at each rotation (checked addition); `fp` covers it
- `fp = SHA-512(whole file)` (64 bytes), `fp32 = fp[0..32]`, `key_id = fp[0..8]`
- **Format check**, for every `.pqk`: length, magic, epoch ≥ 1, x25519_pk not low-order (X25519 with it gives a non-zero result). The sntrup and McEliece keys are checked for length only: the libraries check nothing more.
- **Peer check**, at pairing and when applying a notice: fp32 is not that of a current or retained own identity, key_id is not a retired own one, and no other contact holds this fp32.

**Pairing**, in person only. Over a call or any other app, whoever runs it can replace what each side sees, and the check code can be made to match. A recording of both QRs reveals the PSK.
1. Exchange the `.pqk` files first. They are public and unverified until a QR matches them; unverified imports stay in the cache directory, 7 days at most.
2. In one session, screen kept on, each side shows `"PQP1:" || base64(fp32 || r)` (exactly 91 characters, r = 32 fresh random bytes) and scans the other. r and the PSK are made in Rust. ZXing takes and returns the QR text as a Java String, which cannot be wiped: keep no reference to it, or to the QR image, after the pairing screen closes. A lock, restart, crash, cancel or leaving the screen cancels only that side's unsaved pairing. The other side may already have saved: the pairing is then split, and must be repeated in person on both sides.
3. `psk = SHA-512("PQ1 pair" || fp32_A || r_A || fp32_B || r_B)[0..32]`, A = the smaller fp32 in unsigned byte order.
4. Each phone shows a check code, `u64(SHA-512("PQ1 pair check" || psk)[0..8]) mod 10^8`, as eight digits. Each side saves only after its user confirms that the codes match, and only with a `.pqk` whose fp32 is the scanned one. Until then nothing changes on that phone. (The code catches mistakes, not an attacker.)

The QR is secret: FLAG_SECURE, never saved or shared as an image. The only other way to accept a key is a rotation notice (§8).

**Existing contact**: the user picks it (preselected when the fp32 matches); the app names it and asks to confirm. `.pqk`, epoch and PSK are replaced in one vault write. The app asks about every earlier PSK of that contact, blocked ones included: those kept are receive-only, except blocked ones, which stay blocked; each is counted from the day it first stopped being current. Any that may have been copied is deleted at once.

**Receive-only PSK**: `open` tries it, `seal` never uses it, no notice opened with it is ever applied, and the UI says the sender is not guaranteed. It is deleted on the old-key timer (§8).

**Block**: every PSK of that contact becomes blocked: nothing can be sent to it until paired again, and a blocked PSK opens only messages already in the opened memory (§5), so nothing new is accepted. A blocked PSK is deleted on the old-key timer. **Delete**: removes key, PSKs and past key_ids, then rekey. Block and Delete name the contact and ask first.

## 5. Message

All strings are ASCII without terminator. Concatenation only; every field of `head` has a fixed length.

```
blob = head || aead_ciphertext || tag(16) || sender_copy(48)
head = magic(4 = 50 51 31 01) || key_id(8) || eph_pk(32) || ct_sntrup(1847) || ct_mce(208) || confirm(32)
       head = 2131 bytes, overhead with tag and sender_copy = 2195
```

Key schedule:
```
transcript = "PQ1 transcript" || magic || key_id || eph_pk || ct_sntrup || ct_mce || fp_recipient(64)
prk        = HKDF-SHA512-Extract(salt = SHA-512(transcript), ikm = ss_x || ss_sntrup || ss_mce || psk)
k_aead     = HKDF-Expand(prk, "PQ1 aead", 32)
confirm    = HKDF-Expand(prk, "PQ1 confirm", 32)
aead_ciphertext || tag = XChaCha20-Poly1305(k_aead, nonce = 24 zero bytes, aad = head, plaintext = padded)
```
The zero nonce is safe only because every message has a fresh key. Never copy this pattern elsewhere.

`confirm` finds the right PSK and commits the message to one key, which XChaCha20-Poly1305 alone does not. Do not remove it.

`sender_copy` lets the sender reopen the message. `k_self` is 32 random bytes, one for each day on which something is sent with the option on; it stays in the vault with that day and has its own timer (§8).
```
h          = SHA-512("PQ1 sent" || head || aead_ciphertext || tag)
option on:  XChaCha20-Poly1305(k_self, nonce = h[0..24], aad = h, plaintext = k_aead)     (32 + 16 bytes)
option off: 48 random bytes (same length, so the setting does not show)
```
The recipient ignores it. It covers the whole message, so nobody, not even a recipient who knows k_aead, can make the sender's app show different content.

Plaintext:
```
padded = u32(len(inner)) || inner || zero bytes
inner  = kind(1) || sent_at(u64, Unix seconds) || body
  kind 1 text     body = UTF-8
  kind 2 file     body = u8 name_len || name || content
  kind 3 new key  body = a .pqk file (§4)
```
- sent_at ≤ 253402300799
- name: 1 to 255 bytes of UTF-8, not `.` or `..`, no `/` or `\`, no control characters (U+0000–001F, U+007F–009F), no bidirectional controls (U+061C, 200E, 200F, 202A–202E, 2066–2069)
- kind 3 body: a `.pqk` that passes the format check (§4)

len(padded):
- text carrier (kind 1 only; seal refuses it for kinds 2 and 3): smallest of 256, 512, 864 that fits; otherwise use the file carrier
- file carrier (any kind): smallest multiple of 4096 that fits
- len(inner) ≤ 33554432; receivers accept any allowed size, not only the smallest

**seal** refuses anything `open` would refuse, and aborts if ss_x is all zero. Before sealing a file the app removes forbidden characters from its name and cuts it to 255 bytes on a character boundary. With the sender copy on, the blob is returned only after its k_self is committed to the vault.

**open**, in this order:
1. Magic and length: len(blob) ≥ 2451, and len(blob) - 2195 is 256, 512, 864 or 4096·k with 1 ≤ k ≤ 8193; else ERR_FORMAT.
2. key_id: a current or retained own identity → step 3. A retired own one → ERR_RETIRED. Any other → sender path.
3. X25519 (all zero → ERR_OPEN), decapsulate sntrup and McEliece. Both use implicit rejection: never branch on their result.
4. For every contact PSK, current, receive-only and blocked, without early exit: derive, compare confirm in constant time.
5. No match → ERR_OPEN. A blocked PSK and a message not in that contact's opened memory → ERR_BLOCKED.
6. AEAD open, failure → ERR_OPEN.
7. Parse: 9 ≤ len(inner) ≤ min(len(padded) - 4, 33554432), padding all zero, known kind, the rules above; otherwise ERR_OPEN.

Return contact, whether its PSK is current, receive-only or blocked, kind, sent_at, body, and the day this blob was first opened if it was.

**Sender path**: for each retained k_self, open sender_copy with the nonce and aad above. On success, open the AEAD with the returned k_aead, do step 7 (any failure → ERR_OPEN) and return it as "sent by you", to the contact whose current or earlier key_id matches, else unknown. A kind 3 seen this way is never applied. No k_self works → ERR_NOT_FOR_ME.

Errors follow from these steps only; do not guess whether input was damaged.

**The UI always shows** the contact and the full date and time of sent_at, and warns when: the PSK is receive-only or blocked; the blob was already opened (with the first day); sent_at is more than a day in the future. Opened messages are remembered per contact as h[0..32], with h as for sender_copy (the bytes a recipient authenticates; sender_copy is not one of them), last 500, and forgotten with the identity they were addressed to. The record is committed before the message is shown; if that write fails, show the message and say that a repeat will not be noticed. These warnings are the replay defence; re-reading stays allowed. ERR_RETIRED tells the user: send that contact your current key (§8), then ask them to send again. The file name is untrusted: never use it as a path.

## 6. Carriers

**Text**: `"PQ1:" + base64(blob) + "."`
- never base64url: Telegram turns `__…__` into italics and removes the underscores
- decode: refuse input over 65536 bytes of UTF-8 (ERR_INCOMPLETE). Every occurrence of `PQ1:` is a candidate: read base64 characters and whitespace (bytes 09 0A 0C 0D 20) up to `.`; any other byte rejects it. Well-formed: at most 4079 base64 characters, strict decoding, 2451, 2707 or 3059 bytes starting with the magic. Return all well-formed frames in order (the input cap bounds their number); none → ERR_INCOMPLETE. The app opens each one.
- at most 4084 characters (Telegram limit 4096), at most 851 bytes of user text

**File**: raw blob, extension `.pq1`, MIME application/octet-stream. Public keys: `.pqk`. The name of a shared file is random: never taken from the content, the original file or the contact.

## 7. Android

- I1 PQ1 never asks to compose in another app. Plaintext and passphrase fields: no suggestions, spell check, TextClassifier or autofill; "no personalised learning"; no Cut, Copy, Share or process-text actions.
- I2 Decrypted content never leaves our window: not selectable, no setResult, share or clipboard. PROCESS_TEXT is read-only. Only exception: an explicit "save" through the system file picker, with a warning; the sender's name is only a suggestion. Text over 64 KiB is offered as a file.
- I3 No plaintext or passphrase in storage, logs, recents or saved view state, except that explicit save: setSaveEnabled(false) on every classic field that holds one; in Compose neither rememberSaveable nor rememberTextFieldState. Secrets on disk only inside the vault or the Keystore.
- I4 No INTERNET permission in the merged manifest (the build fails otherwise). No Google Play services, no ML Kit. QR with ZXing core.
- I5 Exported components only receive input and do nothing without a tap in our UI. All input is hostile: read one byte past the cap and reject (65536 bytes of text, 1359931 `.pqk`, 33560723 `.pq1`, 16 MiB vault), whatever size is declared; content:// only; tell `.pq1` from `.pqk` by magic, not by name or MIME type.
- I6 FLAG_SECURE on every window and dialog. Vault and `.pqk` files in getNoBackupFilesDir(); allowBackup=false, fullBackupContent=false and data extraction rules excluding everything from cloud backup and device-to-device transfer.
- I7 Private keys, PSKs and k_self live in Rust memory; Kotlin holds opaque handles. k_hw and the passphrase cross Kotlin only as ByteArray or CharArray, wiped after use; the passphrase field is a classic EditText.
- I8 minSdk 30.

Inputs: PROCESS_TEXT, SEND (text, octet-stream), VIEW (.pq1, .pqk), an in-app file picker, the camera for the pairing QR, and a Quick Settings tile that only launches a non-exported activity (PendingIntent overload from API 34, Intent overload on API 30–33), which reads the clipboard once unlocked and focused. Output: share or copy of ciphertext and of your own `.pqk`, the pairing QR on screen, the explicit save. (Final entry points depend on task M0.)

Sender copy setting, off by default. UI text, verbatim:
> **Rileggi i messaggi inviati (opzione meno sicura)**
>
> Allega a ogni messaggio inviato una copia della sua chiave, che solo il tuo telefono può aprire. È meno sicura: chi riesce ad aprire la tua cassaforte leggerà anche quello che hai inviato, non solo quello che hai ricevuto, e la copia è protetta da una sola chiave, non dai tre metodi matematici. Chi intercetta la chat non ne ricava nulla. Vale solo per i messaggi inviati mentre è attiva. Le copie si cancellano da sole dopo il tempo scelto (30 giorni, se non lo cambi); fino ad allora restano leggibili anche se il destinatario ha cancellato le sue chiavi.
>
> **Cancella le copie dopo:** 7 giorni · 30 giorni (predefinito) · 90 giorni · Mai

Turning it off offers to destroy every k_self and rekey at once (the weekly limit of §8 does not apply), so the messages already sent become unreadable.

## 8. Vault, rotation, expiry

### Format
```
header       = "PQV1" || pw_salt(16) || salt(16) || alias_id(16) || gcm_iv(12) || wrapped_k_hw(48)    (112 bytes)
pw           = argon2id(passphrase, pw_salt, version 0x13, m = 65536 KiB, t = 3, p = 1, 32 bytes, no secret, no associated data)
K            = HKDF-SHA512(salt, ikm = k_hw || pw, info = "PQ1 vault", 32)
wrapped_k_hw = AES-256-GCM(Keystore key "pq1-" + hex(alias_id), gcm_iv, k_hw(32),
                           aad = "PQV1" || pw_salt || salt || alias_id)                             (ciphertext || tag 16)
vault        = header || nonce(24, random on EVERY write) || XChaCha20-Poly1305(K, nonce, aad = header, state)
```
k_hw, salt and alias_id are fresh random at setup and at every rekey; pw_salt only with a new passphrase. gcm_iv is chosen by the Keystore (`Cipher.getIV()`); randomised encryption stays on. `pw` stays in Rust memory while unlocked, so a rekey needs one prompt and no passphrase.

### Keystore key
- `setUserAuthenticationRequired(true)` and `setUserAuthenticationParameters(0, AUTH_BIOMETRIC_STRONG | AUTH_DEVICE_CREDENTIAL)`; BiometricPrompt with the same authenticators, a CryptoObject, no negative button
- require a secure screen lock; StrongBox, and on StrongBoxUnavailableException the TEE
- after generation verify hardware backing (API 31+ `getSecurityLevel()`, API 30 `isInsideSecureHardware()`) and that authentication is required; otherwise delete and fail. Release builds never use software keys
- no recovery: removing the screen lock, or a forced reset by a device administrator, destroys the vault. Say so at setup

### Passphrase
- at least 10 Unicode code points, at most 1024 bytes; no unpaired surrogates; UTF-8 as typed, no trimming or normalisation
- the device PIN passes the Keystore step, so this is the barrier against someone who knows it
- the failure count is kept in its own file outside the vault. Each attempt adds one, durably, before argon2 runs; success sets it to zero; a wrong passphrase also wipes k_hw (a new prompt per attempt). From the fifth failure in a row the next attempt waits min(30 s × 2^(count−5), 1 h), measured with elapsedRealtime from the failure or from process start, whichever is later. An elapsedRealtime value is never stored
- a new passphrase, at setup or at a change, is typed twice. A change is one rekey (new pw_salt, pw, salt, alias_id, k_hw and Keystore key) and one vault write; until that write is durable the old passphrase stays and the app says the change did not happen

### Files and writes
- every vault or `.pqk` write: temporary file, fsync, rename, fsync the directory. Success is reported only after that
- one vault object per process, one writer at a time; after a lock nothing is committed (session counter)
- `.pqk` files (own current one and contacts') are separate files in a key directory: random 16-byte hex name, XChaCha20-Poly1305, every write with a fresh random key and nonce kept in that file's vault record, aad "PQ1 pqk". The vault also keeps each fp (64 bytes); old own identities need only their fp. A file is written before the vault write that refers to it
- a missing or bad `.pqk` disables sealing to that contact (or sharing your key) and is reported; it does not block the vault
- cleanup runs once after the vault has opened, holding the one-writer lock, before any other vault operation: delete the files of the key directory and the `pq1-` Keystore keys that the vault does not refer to
- every setting that affects keys is part of `state`
- encoding of `state`: implementer's choice, documented in core/VAULT.md, versioned, bounded

### Unlock, rekey, lock
- unlock: open the vault, check the date, remove everything expired and commit, and only then process input
- date: the vault keeps the highest day seen. This check runs at unlock and before anything is given a date, and only it moves that day. Timers, and the day of a new k_self or replacement, use the later of that day and today. If today is more than 7 days past it, show the date and what would be deleted, and do nothing else until the user confirms; a rejected date is not recorded. If today is more than 1 day before it, show both dates; if the user confirms today, it becomes the highest day and everything dated later is re-dated to today. A date before the app was built is never accepted
- rekey (new salt, alias_id, k_hw and Keystore key): owed after removing identity keys, PSKs or sent-copy keys. "Owed" is set in the same write as the removal and retried at the next unlock if cancelled. When only expired sent-copy keys are owed, it waits until 7 days after the last rekey (the vault keeps that day); a rekey the user asks for (turning the copy off, shortening a timer) never waits. The old Keystore key is deleted only after the new vault is durable
- lock: screen off, or 5 minutes without input in PQ1. A cached app is not told when the screen goes off, so a foreground service (type specialUse) runs from unlock to lock, with a notification and a "lock now" action. While PQ1 is in front a timer enforces the 5 minutes, which are also checked on resume and before any use of a secret (elapsedRealtime). Locking zeroizes keys and remove every view and dialog showing decrypted content. A draft may stay in memory, hidden

### Rotation (manual, since the app has no network; reminder interval selectable, default 90 days)
- create the identity with epoch + 1 and commit it before any notice can be produced; never two keys for one epoch
- "Send my key" (kind 3 under the current PSK) is available for every contact at any time, and is offered when a message arrives on an old identity
- per contact the vault keeps the newest own epoch they are known to have: set at pairing, raised only when a message opens under that contact's current PSK on a newer identity. A contact behind the current epoch is flagged, and the app warns before an old key expires
- `open` returns a kind 3 like any message. Applying it is a separate core call, after a tap: the message must have opened under that contact's PSK, which must still be current, and the key must pass the peer check. Greater epoch → replace; same epoch and fp → rewrite the contact's .pqk if it is missing or bad, otherwise nothing; same epoch, other fp → ERR_KEY_CONFLICT (pair again); lower → ERR_STALE_KEY

### Timers
- old keys and old PSKs (one setting): delete 7, 30 or 90 days after replacement or block, or never. Default and recommended: 30
- sent copies (a second setting): delete 7, 30 or 90 days after sending, or never. Default: 30
- "never" shows a warning. Something of day d goes once today > d + R
- the current setting applies to everything stored; choosing a shorter one says how many keys will go, asks, then applies at once
- a removed identity keeps its key_id as retired; nobody can open messages sent to it, the owner included
- without a rotation no identity key is ever deleted. If both sides miss each other's notice until after deletion, they must pair again

### Reset
In settings and on the lock screen. It says what will be lost and takes a second, deliberate action: delete the vault file and fsync the directory, then every other file, cache copy and `pq1-` Keystore key, and wipe memory. At start, with no vault file, delete leftovers.

## 9. Required tests

- round trips: kind 1 text (256, 512, 864; 851 / 852 bytes), kind 1 file, kind 2, kind 3; seal refuses what open refuses
- one bit flipped in every byte of a small blob, truncation, extension → error, never a panic (the recipient path ignores changes inside sender_copy; the sender path rejects every change)
- sender path: a message re-encrypted with the right k_aead but the old sender_copy is rejected; with the option off the sender cannot reopen
- wrong PSK, wrong identity, retired key, low-order X25519, bad base64, missing `.`, non-zero padding, len(inner) 33554432 / 33554433
- text decoder: decoys before and after a real frame, whitespace bytes, 4079 / 4080 characters, 65536 / 65537 bytes
- notices never applied when older, replayed, same epoch with another key, pending across a re-pairing or block, or under a receive-only PSK
- a crash after any write, fsync, rename or delete of send, pairing, rotation, expiry, rekey and reset leaves a usable state
- clock: a forward jump of more than 7 days asks first (a smaller one can cost up to a week of retention); a backward one changes retention only after confirmation
- a blob that differs only in sender_copy is reported as already opened; a blocked contact's new messages are refused while already opened ones still open
- a pairing saved on one side only leaves the other unchanged; passphrase attempts are counted across process kill and reboot; a cancelled passphrase change keeps the old one
- instrumented: with PQ1 behind two other apps, screen off locks at once; after typing, saved instance state holds no field text
- instrumented: without authentication wrapped_k_hw cannot be decrypted; after lock no view shows plaintext
- KEM interop against libntruprime and libmceliece (tools/interop): 0 failures on x86_64 and arm64
- format vectors: `reference/pqref.py` (written from this file by a model that had not seen the Rust code) reproduces the blobs byte for byte. Inputs: recipient x25519_pk and fp, psk, ephemeral secret, ct_sntrup, ss_sntrup, ct_mce, ss_mce, kind, sent_at, body, carrier, and k_self or the 48 filler bytes (sender_copy), all hex, body as {"hex": …}. KEM correctness is the interop test's job
- fuzz: text decoder, open, `.pqk` parser, vault reader
