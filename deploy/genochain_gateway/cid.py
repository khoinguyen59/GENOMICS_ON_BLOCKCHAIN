"""GenoChain gateway — Base58btc / uvarint / CIDv0-CIDv1 canonical multihash parsing and validation.

Mechanically split from the original single-file `deploy/ipfs_access_gateway.py`
(Wave 10 RC4); every top-level definition is AST-identical to the original
(see scripts/audit/verify_gateway_split_ast.py).
"""
import base64
from ._common import (
    ALLOWED_CID_V1_CODECS,
    CID_V0_RE,
    CID_V1_RE,
    _BASE58_MAP,
)


def _decode_base58btc(text: str) -> bytes:
    """Strictly decode a Base58btc string into raw bytes."""
    n = 0
    for ch in text:
        val = _BASE58_MAP.get(ch)
        if val is None:
            raise ValueError(f"Invalid Base58btc character: {ch!r}")
        n = n * 58 + val
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    leading_zeros = len(text) - len(text.lstrip("1"))
    return (b"\x00" * leading_zeros) + raw


def _read_uvarint(buf: bytes, pos: int) -> tuple[int, int]:
    """Decode a canonical unsigned LEB128 varint (rejecting non-minimal/overflow encodings)."""
    val = 0
    shift = 0
    start = pos
    while pos < len(buf):
        b = buf[pos]
        pos += 1
        if pos - start > 1 and b == 0:
            raise ValueError("Non-canonical overlong uvarint encoding in CID.")
        val |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return val, pos
        shift += 7
        if shift > 63:
            raise ValueError("uvarint overflow in CID.")
    raise ValueError("Truncated uvarint in CID.")


def _parse_cid_components(cid: str) -> tuple[int, str]:
    """
    Strictly parse CIDv0 (Base58btc dag-pb 0x70, 0x12 0x20 || 32B digest) OR CIDv1
    (lowercase RFC 4648 Base32 multibase 'b' + version 1 + allowed IPLD codec {0x55, 0x70, 0x71} + multihash)
    returning (codec_int, 'mh:<hash_func_code_hex>:<digest_len>:<digest_hex>').
    Matches GenomicNFT.sol validateCid allowlist strictly (F63) and exposes codec for F54 parity checks.
    """
    clean = str(cid or "").strip()
    if not clean or "/" in clean or "\\" in clean or ".." in clean:
        raise ValueError("Invalid CID: path separators or traversal sequences forbidden.")
    if CID_V0_RE.match(clean):
        raw = _decode_base58btc(clean)
        if len(raw) != 34 or raw[0] != 0x12 or raw[1] != 0x20:
            raise ValueError(f"Invalid CIDv0 multihash payload: '{clean[:64]}'")
        return 0x70, f"mh:12:32:{raw[2:].hex()}"
    if CID_V1_RE.match(clean):
        b32_body = clean[1:].upper()
        rem = len(b32_body) % 8
        if rem in (1, 3, 6):
            raise ValueError(f"Invalid CIDv1 Base32 length: '{clean[:64]}'")
        padded = b32_body + ("=" * ((8 - rem) % 8))
        try:
            raw = base64.b32decode(padded, casefold=False)
        except Exception as err:
            raise ValueError(f"Invalid CIDv1 Base32 encoding: '{clean[:64]}'") from err
        # Reject non-canonical trailing padding bits in Base32 encoding
        if base64.b32encode(raw).decode("ascii").rstrip("=") != b32_body:
            raise ValueError(f"Non-canonical CIDv1 Base32 trailing bits: '{clean[:64]}'")
        version, pos = _read_uvarint(raw, 0)
        if version != 1:
            raise ValueError(f"Unsupported CIDv1 version {version}: '{clean[:64]}'")
        codec, pos = _read_uvarint(raw, pos)
        if codec not in ALLOWED_CID_V1_CODECS:
            raise ValueError(
                f"Unsupported CIDv1 codec 0x{codec:x} (allowed: raw 0x55, dag-pb 0x70, dag-cbor 0x71): '{clean[:64]}'"
            )
        mh_code, pos = _read_uvarint(raw, pos)
        if mh_code <= 0:
            raise ValueError(f"Invalid CIDv1 multihash function code: '{clean[:64]}'")
        mh_len, pos = _read_uvarint(raw, pos)
        digest = raw[pos:]
        if mh_len < 16 or mh_len > 128 or len(digest) != mh_len:
            raise ValueError(f"Invalid CIDv1 multihash digest length ({len(digest)} != {mh_len}): '{clean[:64]}'")
        return codec, f"mh:{mh_code:x}:{mh_len}:{digest.hex()}"
    raise ValueError(f"Invalid IPFS CID format: '{clean[:64]}'")


def extract_canonical_multihash(cid: str) -> str:
    """
    Strictly decode CIDv0 (Base58btc 0x12 0x20 || 32B digest) OR CIDv1 (lowercase RFC 4648 Base32
    multibase 'b' + version 1 + allowed IPLD codec {0x55, 0x70, 0x71} + multihash) down to canonical
    'mh:<hash_func_code_hex>:<digest_len>:<digest_hex>'.
    Immune to CIDv0 <-> CIDv1 and IPLD codec (raw/dag-pb/dag-cbor) aliasing.
    """
    _, mh = _parse_cid_components(cid)
    return mh


def extract_cid_codec(cid: str) -> int:
    """Return IPLD codec integer (0x70 for CIDv0 or dag-pb CIDv1, 0x55 for raw, 0x71 for dag-cbor)."""
    codec, _ = _parse_cid_components(cid)
    return codec


def _try_canonical_multihash(cid: str | None) -> str | None:
    clean = str(cid or "").strip()
    if not clean:
        return None
    try:
        return extract_canonical_multihash(clean)
    except ValueError:
        return None


def _try_cid_mh_and_codec(cid: str | None) -> tuple[str, int] | None:
    clean = str(cid or "").strip()
    if not clean:
        return None
    try:
        codec, mh = _parse_cid_components(clean)
        return mh, codec
    except ValueError:
        return None


ZERO_SHA256_HEX = "0" * 64


def _normalize_sha256_hex(val) -> str:
    """Normalize a 32-byte SHA-256 hex digest (0x-prefixed str or bytes) to lowercase 64-hex, or '' if empty/zero/invalid."""
    if val is None:
        return ""
    if isinstance(val, (bytes, bytearray)):
        s = val.hex().lower()
    else:
        s = str(val).strip().lower()
        if s.startswith("0x"):
            s = s[2:]
    if len(s) == 64 and s != ZERO_SHA256_HEX and all(c in "0123456789abcdef" for c in s):
        return s
    return ""


def validate_cid(cid: str) -> str:
    """Strictly validate IPFS CIDv0/CIDv1 multihash string, rejecting path traversal or malformed encodings."""
    clean = str(cid or "").strip()
    extract_canonical_multihash(clean)
    return clean
