#!/usr/bin/env python3
"""Independent PQ1 format reference encoder (SPEC.md draft 5, 2026-12-27).

This file implements the message encoding of SPEC.md section 5, producing the
binary blob `head || aead_ciphertext || tag || sender_copy` from a JSON
format vector.  KEM operations are deliberately not implemented here: the
vector supplies the sntrup1277 and McEliece ciphertexts and shared secrets.

Usage:
    python pqref.py vector.json > blob.bin
    python pqref.py - < vector.json > blob.bin
    python pqref.py --hex vector.json

The default output is the raw blob bytes, with nothing else on stdout.
`--hex` writes lowercase hex followed by a newline; `--base64` writes standard
base64 without `=` followed by a newline.

Canonical vector schema (binary values are hex strings unless wrapped):
{
  "x25519_pk": "<64 hex chars>",          # recipient X25519 public key (32 B)
  "fp": "<128 hex chars>",                # recipient full fingerprint (64 B)
  "psk": "<64 hex chars>",                # 32 B
  "ephemeral_secret": "<64 hex chars>",   # ephemeral X25519 secret (32 B)
  "ct_sntrup": "<3694 hex chars>",        # 1847 B
  "ss_sntrup": "<64 hex chars>",          # 32 B
  "ct_mce": "<416 hex chars>",            # 208 B
  "ss_mce": "<64 hex chars>",             # 32 B
  "kind": 1,                              # 1, 2 or 3
  "sent_at": 1700000000,                  # Unix seconds, u64
  "body": {"hex": "..."},                 # kind-dependent, see below
  "carrier": "text",                      # "text" or "file"
  "k_self": "<64 hex chars>"              # option on (32 B); OR sender_copy
  # "sender_copy": "<96 hex chars>"       # option off, 48 filler bytes
}

`body` representations:
  kind 1: a JSON string is UTF-8 text; a binary wrapper/list/bytes is used as
          the UTF-8 bytes.
  kind 2: {"name": "...", "content": ...} builds u8(name_len) || name ||
          content (string content is UTF-8; other content is binary), or a
          binary wrapper/list/bytes is taken as an already-built body.
  kind 3: binary wrapper/list/bytes/hex-or-base64 string of the .pqk file.

Binary values may also be {"base64": "..."}, {"hex": "..."}, a JSON array of
byte values, a string prefixed with "hex:", "base64:" or "b64:", or a plain
string (hex if it looks like hex, otherwise standard base64).  When imported
from Python, bytes/bytearray values are accepted for binary fields as well.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import hashlib
import json
import struct
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, Optional, Tuple

from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDFExpand
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt


MAGIC = bytes((0x50, 0x51, 0x31, 0x01))  # 50 51 31 01
ZERO_NONCE = bytes(24)
HEAD_LEN = 4 + 8 + 32 + 1847 + 208 + 32  # 2131
MAX_INNER_LEN = 33554432
MAX_SENT_AT = 253402300799
SENDER_COPY_LEN = 48

_MISSING = object()
_HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
_BIDI_CONTROLS = frozenset(
    [0x061C, 0x200E, 0x200F]
    + list(range(0x202A, 0x202F))
    + list(range(0x2066, 0x206A))
)


# ---------------------------------------------------------------------------
# Vector parsing helpers


def _pick(vector: Dict[str, Any], *names: str) -> Tuple[Optional[str], Any]:
    for name in names:
        if name in vector and vector[name] is not None:
            return name, vector[name]
    return None, _MISSING


def _required(vector: Dict[str, Any], *names: str) -> Tuple[str, Any]:
    name, value = _pick(vector, *names)
    if value is _MISSING:
        raise ValueError(f"missing required field: {' / '.join(names)}")
    return name, value


def _try_hex(text: str) -> Optional[bytes]:
    s = text.strip()
    if s.startswith(("0x", "0X")):
        s = s[2:]
    if len(s) % 2 != 0 or not all(c in _HEX_DIGITS for c in s):
        return None
    try:
        return bytes.fromhex(s)
    except ValueError:
        return None


def _try_base64(text: str) -> Optional[bytes]:
    compression = "".join(text.split())
    if not compression or len(compression) % 4 == 1:
        return None
    padded = compression + ("=" * ((-len(compression)) % 4))
    try:
        return base64.b64decode(padded, validate=True)
    except (binascii.Error, ValueError):
        return None


def _decode_string_bytes(text: str, field: str, length: Optional[int]) -> bytes:
    stripped = text.strip()
    lowered = stripped.lower()
    if lowered.startswith("hex:"):
        raw = _try_hex(stripped[4:])
        if raw is None:
            raise ValueError(f"{field}: invalid hex string")
    elif lowered.startswith(("base64:", "b64:")):
        raw = _try_base64(stripped.split(":", 1)[1])
        if raw is None:
            raise ValueError(f"{field}: invalid base64 string")
    else:
        hex_value = _try_hex(stripped)
        b64_value = _try_base64(stripped)
        if length is not None:
            matches = [
                value
                for value in (hex_value, b64_value)
                if value is not None and len(value) == length
            ]
            unique: list[bytes] = []
            for value in matches:
                if all(value != seen for seen in unique):
                    unique.append(value)
            if len(unique) == 1:
                raw = unique[0]
            elif len(unique) == 0:
                raise ValueError(f"{field}: cannot decode as {length} bytes")
            else:
                raise ValueError(
                    f"{field}: ambiguous hex/base64 encoding; use "
                    '{"hex": "..."} or {"base64": "..."}'
                )
        elif hex_value is not None:
            raw = hex_value
        elif b64_value is not None:
            raw = b64_value
        else:
            raise ValueError(f"{field}: invalid hex/base64 string")
    if length is not None and len(raw) != length:
        raise ValueError(f"{field}: expected {length} bytes, got {len(raw)}")
    return raw


def _as_bytes(value: Any, field: str, length: Optional[int] = None) -> bytes:
    if isinstance(value, (bytes, bytearray, memoryview)):
        raw = bytes(value)
    elif isinstance(value, str):
        raw = _decode_string_bytes(value, field, length)
        return raw
    elif isinstance(value, list):
        out = bytearray()
        for index, item in enumerate(value):
            if isinstance(item, bool) or not isinstance(item, int) or not 0 <= item <= 255:
                raise ValueError(f"{field}[{index}]: expected byte 0..255")
            out.append(item)
        raw = bytes(out)
    elif isinstance(value, dict):
        if set(value.keys()) == {"hex"}:
            item = value["hex"]
            if not isinstance(item, str):
                raise ValueError(f"{field}.hex: expected string")
            raw = _try_hex(item)
            if raw is None:
                raise ValueError(f"{field}.hex: invalid hex string")
        elif set(value.keys()) in ({"base64"}, {"b64"}):
            key = next(iter(value))
            item = value[key]
            if not isinstance(item, str):
                raise ValueError(f"{field}.{key}: expected string")
            raw = _try_base64(item)
            if raw is None:
                raise ValueError(f"{field}.{key}: invalid base64 string")
        else:
            raise ValueError(
                f"{field}: expected {bytes.__name__}, byte list, string, "
                '{"hex": ...} or {"base64": ...}'
            )
    else:
        raise ValueError(f"{field}: unsupported binary value")
    if length is not None and len(raw) != length:
        raise ValueError(f"{field}: expected {length} bytes, got {len(raw)}")
    return raw


def _as_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{field}: expected integer")
    return value


# ---------------------------------------------------------------------------
# SPEC section 5 helpers


def _validate_name(name: bytes) -> None:
    if not 1 <= len(name) <= 255:
        raise ValueError("file name: byte length must be 1..255")
    try:
        text = name.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("file name: invalid UTF-8") from exc
    if text in (".", ".."):
        raise ValueError("file name: '.' and '..' are forbidden")
    if "/" in text or "\\" in text:
        raise ValueError("file name: '/' and '\\\\' are forbidden")
    for char in text:
        cp = ord(char)
        if cp <= 0x001F or 0x007F <= cp <= 0x009F or cp in _BIDI_CONTROLS:
            raise ValueError("file name: forbidden control character")


def _body_bytes(kind: int, body: Any) -> bytes:
    if kind == 1:
        if isinstance(body, str):
            return body.encode("utf-8")
        raw = _as_bytes(body, "body")
        try:
            raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise ValueError("body: kind 1 text is not valid UTF-8") from exc
        return raw

    if kind == 2:
        if isinstance(body, dict) and "name" in body and "content" in body:
            name_value = body["name"]
            if not isinstance(name_value, str):
                raise ValueError("body.name: expected string")
            name = name_value.encode("utf-8")
            _validate_name(name)
            content_value = body["content"]
            if isinstance(content_value, str):
                content = content_value.encode("utf-8")
            else:
                content = _as_bytes(content_value, "body.content")
            return bytes((len(name),)) + name + content
        raw = _as_bytes(body, "body")
        if len(raw) < 1:
            raise ValueError("body: kind 2 body is missing name_len")
        name_len = raw[0]
        if len(raw) < 1 + name_len:
            raise ValueError("body: kind 2 body is shorter than its name")
        _validate_name(raw[1 : 1 + name_len])
        return raw

    if kind == 3:
        # The task asks for an encoder; the .pqk body is opaque here.  Full
        # section 4 key validation needs the sntrup and McEliece libraries,
        # which are intentionally outside this reference's dependencies.
        return _as_bytes(body, "body")

    raise ValueError(f"kind: unsupported kind {kind}")


def _padded_length(inner_len: int, kind: int, carrier: str) -> int:
    if inner_len > MAX_INNER_LEN:
        raise ValueError(f"len(inner) exceeds {MAX_INNER_LEN}")
    needed = 4 + inner_len
    if carrier == "text":
        if kind != 1:
            raise ValueError("carrier 'text' is only valid for kind 1")
        for bucket in (256, 512, 864):
            if needed <= bucket:
                return bucket
        # Fall through to the file carrier, as SPEC section 5 says.
    k = (needed + 4095) // 4096
    if k < 1:
        k = 1
    if k > 8193:
        raise ValueError("padded length exceeds the 4096 * 8193 bound")
    return 4096 * k


def _build_padded(kind: int, sent_at: int, body: Any, carrier: str) -> bytes:
    if sent_at < 0 or sent_at > MAX_SENT_AT:
        raise ValueError(f"sent_at must be in 0..{MAX_SENT_AT}")
    body_bytes = _body_bytes(kind, body)
    inner = bytes((kind,)) + struct.pack(">Q", sent_at) + body_bytes
    padded_len = _padded_length(len(inner), kind, carrier)
    header = struct.pack(">I", len(inner))
    zeros = padded_len - len(header) - len(inner)
    return header + inner + (b"\x00" * zeros)


# ---------------------------------------------------------------------------
# Encoding


def seal(vector: Dict[str, Any]) -> bytes:
    """Encode one JSON-style PQ1 vector and return the binary blob."""
    if not isinstance(vector, dict):
        raise ValueError("vector must be a JSON object")

    _, x25519_pk_value = _required(
        vector, "x25519_pk", "recipient_x25519_pk", "recipient_x25519_public_key"
    )
    _, fp_value = _required(vector, "fp", "recipient_fp", "fp_recipient")
    _, psk_value = _required(vector, "psk")
    _, ephemeral_value = _required(
        vector,
        "ephemeral_secret",
        "eph_secret",
        "ephemeral_x25519_secret",
        "x25519_secret",
        "x25519_sk",
        "eph_x25519_secret",
        "eph_sk",
        "ephemeral_sk",
        "eph_private",
        "ephemeral_private",
    )
    _, ct_sntrup_value = _required(vector, "ct_sntrup")
    _, ss_sntrup_value = _required(vector, "ss_sntrup")
    _, ct_mce_value = _required(vector, "ct_mce")
    _, ss_mce_value = _required(vector, "ss_mce")
    _, kind_value = _required(vector, "kind")
    _, sent_at_value = _required(vector, "sent_at")
    _, body_value = _required(vector, "body")
    _, carrier_value = _required(vector, "carrier")

    x25519_pk = _as_bytes(x25519_pk_value, "x25519_pk", 32)
    fp = _as_bytes(fp_value, "fp", 64)
    psk = _as_bytes(psk_value, "psk", 32)
    ephemeral_secret = _as_bytes(ephemeral_value, "ephemeral_secret", 32)
    ct_sntrup = _as_bytes(ct_sntrup_value, "ct_sntrup", 1847)
    ss_sntrup = _as_bytes(ss_sntrup_value, "ss_sntrup", 32)
    ct_mce = _as_bytes(ct_mce_value, "ct_mce", 208)
    ss_mce = _as_bytes(ss_mce_value, "ss_mce", 32)

    kind = _as_int(kind_value, "kind")
    if kind not in (1, 2, 3):
        raise ValueError("kind must be 1, 2 or 3")
    sent_at = _as_int(sent_at_value, "sent_at")
    if sent_at < 0 or sent_at > MAX_SENT_AT:
        raise ValueError(f"sent_at must be in 0..{MAX_SENT_AT}")
    if not isinstance(carrier_value, str):
        raise ValueError("carrier must be a string")
    carrier = carrier_value.strip().lower()
    if carrier not in ("text", "file"):
        raise ValueError("carrier must be 'text' or 'file'")

    k_self_name, k_self_value = _pick(vector, "k_self")
    filler_name, filler_value = _pick(
        vector,
        "sender_copy",
        "filler",
        "sender_copy_filler",
        "sender_copy_bytes",
        "sender_copy_random",
        "sender_copy_off",
    )
    if k_self_value is not _MISSING and filler_value is not _MISSING:
        raise ValueError("provide either k_self or 48 filler bytes, not both")
    if k_self_value is _MISSING and filler_value is _MISSING:
        raise ValueError("missing k_self or 48 filler bytes for sender_copy")

    k_self: Optional[bytes] = None
    filler: Optional[bytes] = None
    if k_self_value is not _MISSING:
        k_self = _as_bytes(k_self_value, k_self_name or "k_self", 32)
    else:
        filler = _as_bytes(filler_value, filler_name or "sender_copy", SENDER_COPY_LEN)

    # X25519 ephemeral public key and shared secret.
    eph_private = X25519PrivateKey.from_private_bytes(ephemeral_secret)
    eph_pk = eph_private.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw
    )
    try:
        recipient_public = X25519PublicKey.from_public_bytes(x25519_pk)
        ss_x = eph_private.exchange(recipient_public)
    except ValueError as exc:
        raise ValueError(
            "seal aborted: X25519 shared secret is all zero (or public key rejected)"
        ) from exc
    if ss_x == bytes(32):
        raise ValueError("seal aborted: X25519 shared secret is all zero")

    key_id = fp[:8]
    transcript = (
        b"PQ1 transcript"
        + MAGIC
        + key_id
        + eph_pk
        + ct_sntrup
        + ct_mce
        + fp
    )
    salt = hashlib.sha512(transcript).digest()
    ikm = ss_x + ss_sntrup + ss_mce + psk

    prk_hmac = hmac.HMAC(salt, hashes.SHA512())
    prk_hmac.update(ikm)
    prk = prk_hmac.finalize()

    k_aead = HKDFExpand(hashes.SHA512(), 32, b"PQ1 aead").derive(prk)
    confirm = HKDFExpand(hashes.SHA512(), 32, b"PQ1 confirm").derive(prk)

    head = MAGIC + key_id + eph_pk + ct_sntrup + ct_mce + confirm
    if len(head) != HEAD_LEN:
        raise ValueError("internal error: bad head length")

    padded = _build_padded(kind, sent_at, body_value, carrier)
    aead_ciphertext_and_tag = crypto_aead_xchacha20poly1305_ietf_encrypt(
        padded, head, ZERO_NONCE, k_aead
    )
    if len(aead_ciphertext_and_tag) != len(padded) + 16:
        raise ValueError("internal error: bad AEAD output length")

    h = hashlib.sha512(
        b"PQ1 sent" + head + aead_ciphertext_and_tag
    ).digest()
    if k_self is not None:
        sender_copy = crypto_aead_xchacha20poly1305_ietf_encrypt(
            k_aead, h, h[:24], k_self
        )
        if len(sender_copy) != SENDER_COPY_LEN:
            raise ValueError("internal error: bad sender_copy length")
    else:
        if filler is None or len(filler) != SENDER_COPY_LEN:
            raise ValueError("internal error: bad sender_copy filler length")
        sender_copy = filler

    blob = head + aead_ciphertext_and_tag + sender_copy
    expected_len = 2195 + len(padded)
    if len(blob) != expected_len:
        raise ValueError("internal error: bad blob length")
    return blob


def build_blob(vector: Dict[str, Any]) -> bytes:
    """Alias for seal(vector)."""
    return seal(vector)


def main(argv: Optional[Iterable[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Encode one PQ1 JSON format vector as a binary blob."
    )
    parser.add_argument(
        "vector",
        nargs="?",
        default="-",
        help="path to the JSON vector, or '-' / omitted for stdin",
    )
    output = parser.add_mutually_exclusive_group()
    output.add_argument(
        "--hex",
        action="store_true",
        help="write lowercase hex followed by a newline instead of raw bytes",
    )
    output.add_argument(
        "--base64",
        action="store_true",
        help="write standard base64 without padding followed by a newline",
    )
    args = parser.parse_args(list(argv) if argv is not None else None)

    if args.vector == "-":
        text = sys.stdin.read()
    else:
        text = Path(args.vector).read_text(encoding="utf-8")
    vector = json.loads(text)
    blob = seal(vector)

    if args.hex:
        sys.stdout.write(blob.hex() + "\n")
    elif args.base64:
        sys.stdout.write(
            base64.b64encode(blob).decode("ascii").rstrip("=") + "\n"
        )
    else:
        sys.stdout.buffer.write(blob)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, json.JSONDecodeError) as exc:
        print(f"pqref: error: {exc}", file=sys.stderr)
        sys.exit(2)
