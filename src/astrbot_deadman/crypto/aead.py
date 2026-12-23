"""Streaming AEAD authenticated encryption for optional encrypted archive mode.

Implements the ``ADME1`` self-describing binary envelope format using
AES-256-GCM chunked authenticated encryption and scrypt key derivation.

Envelope binary layout::

    [8 bytes]   Magic: b"ADME1\\x00\\x00\\x00"
    [4 bytes]   Header length: uint32 big-endian
    [N bytes]   UTF-8 JSON header (non-secret metadata + KDF params + base nonce)
    [frames...] Repeated until EOF:
                  [4 bytes]  chunk_ct_len: uint32 big-endian (plaintext_len + 16)
                  [L bytes]  AES-256-GCM ciphertext + 16-byte authentication tag

Security properties:
- Constant-memory streaming for multi-gigabyte archives.
- Deterministic per-chunk 96-bit nonce ``base_nonce XOR chunk_index`` (zero reuse).
- Per-chunk AAD ``header_bytes || uint64_be(chunk_index) || uint8(is_final)``
  authenticating the entire header, chunk ordering, completeness, and finality.
- Rejects header tampering, ciphertext tampering, chunk reordering/duplication/
  deletion, truncation, and trailing garbage bytes.
- Verifies final decrypted SHA-256 and byte length against the authenticated header.
- Atomic temp-file writes + ``os.replace`` so failed calls never leave partial output.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import os
import struct
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Tuple

from astrbot_deadman.core.interfaces import ArchiveCipher

MAGIC: bytes = b"ADME1\x00\x00\x00"
FORMAT_VERSION: int = 1
SCHEME_ID: str = "aes256gcm-scrypt-v1"
KDF_NAME: str = "scrypt"

KEY_SIZE: int = 32  # 256-bit AES key
SALT_SIZE: int = 32  # 256-bit random salt
NONCE_SIZE: int = 12  # 96-bit GCM nonce
GCM_TAG_SIZE: int = 16  # 128-bit GCM authentication tag

DEFAULT_CHUNK_SIZE: int = 1024 * 1024  # 1 MiB
MIN_CHUNK_SIZE: int = 64
MAX_CHUNK_SIZE: int = 64 * 1024 * 1024  # 64 MiB

DEFAULT_SCRYPT_N: int = 131072  # 2^17 (~128 MiB with r=8)
DEFAULT_SCRYPT_R: int = 8
DEFAULT_SCRYPT_P: int = 1

MIN_SCRYPT_N: int = 1024  # 2^10
MAX_SCRYPT_N: int = 1 << 20  # 2^20
MIN_SCRYPT_R: int = 1
MAX_SCRYPT_R: int = 64
MIN_SCRYPT_P: int = 1
MAX_SCRYPT_P: int = 16
MAX_SCRYPT_MEMORY_BYTES: int = 1024 * 1024 * 1024  # 1 GiB DoS cap

MAX_HEADER_BYTES: int = 64 * 1024  # 64 KiB
MAX_CHUNKS: int = 1 << 32  # NIST SP 800-38D single-key invocation bound
MIN_PASSPHRASE_LENGTH: int = 8

_COMMON_WEAK_LOWER: frozenset[str] = frozenset(
    {
        "12345678",
        "123456789",
        "1234567890",
        "87654321",
        "abcdefgh",
        "admin123",
        "changeme",
        "iloveyou",
        "letmein1",
        "passw0rd",
        "password",
        "password1",
        "password123",
        "qwerty123",
        "qwertyui",
        "welcome1",
    }
)


class CryptoError(Exception):
    """Base error for archive encryption/decryption failures."""


class DecryptionError(CryptoError):
    """Raised when decryption fails due to wrong passphrase or corrupted/tampered archive."""


class EnvelopeFormatError(DecryptionError):
    """Raised when an encrypted archive has an invalid or unsupported envelope header."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


def _validate_scrypt_params(n: int, r: int, p: int, *, exc_cls: type[Exception]) -> None:
    if not (_is_strict_int(n) and _is_strict_int(r) and _is_strict_int(p)):
        raise exc_cls("Invalid scrypt parameters: n, r, and p must be integers.")
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or not _is_power_of_two(n):
        raise exc_cls(
            f"Invalid scrypt cost parameter n={n}: must be a power of 2 in "
            f"[{MIN_SCRYPT_N}, {MAX_SCRYPT_N}]."
        )
    if r < MIN_SCRYPT_R or r > MAX_SCRYPT_R:
        raise exc_cls(
            f"Invalid scrypt block size r={r}: must be in [{MIN_SCRYPT_R}, {MAX_SCRYPT_R}]."
        )
    if p < MIN_SCRYPT_P or p > MAX_SCRYPT_P:
        raise exc_cls(
            f"Invalid scrypt parallelization p={p}: must be in [{MIN_SCRYPT_P}, {MAX_SCRYPT_P}]."
        )
    estimated_mem = 128 * r * n
    if estimated_mem > MAX_SCRYPT_MEMORY_BYTES:
        raise exc_cls(
            f"scrypt parameters (n={n}, r={r}) exceed memory safety limit "
            f"({estimated_mem} > {MAX_SCRYPT_MEMORY_BYTES} bytes)."
        )


def _validate_chunk_size(chunk_size: int, *, exc_cls: type[Exception]) -> None:
    if not _is_strict_int(chunk_size) or chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise exc_cls(
            f"Invalid chunk_size={chunk_size}: must be an integer in "
            f"[{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}]."
        )


def _load_crypto_primitives() -> Tuple[Any, Any, type[Exception]]:
    """Lazily load AESGCM, Scrypt, and InvalidTag from the optional cryptography package."""
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError as exc:
        raise CryptoError(
            "Optional 'cryptography' package is required for encrypted archive mode. "
            "Install it with: pip install 'astrbot-deadman[crypto]'"
        ) from exc
    return AESGCM, Scrypt, InvalidTag


def _derive_key(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    _, scrypt_cls, _ = _load_crypto_primitives()
    kdf = scrypt_cls(salt=salt, length=KEY_SIZE, n=n, r=r, p=p)
    return bytes(kdf.derive(passphrase.encode("utf-8")))


def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    if len(base_nonce) != NONCE_SIZE:
        raise ValueError(f"base_nonce must be exactly {NONCE_SIZE} bytes.")
    if chunk_index < 0 or chunk_index >= MAX_CHUNKS:
        raise ValueError(f"chunk_index out of supported range [0, {MAX_CHUNKS}).")
    nonce_int = int.from_bytes(base_nonce, "big") ^ chunk_index
    return nonce_int.to_bytes(NONCE_SIZE, "big")


def _build_chunk_aad(header_bytes: bytes, chunk_index: int, is_final: int) -> bytes:
    return header_bytes + struct.pack(">QB", chunk_index, is_final)


def _read_exact(fh: BinaryIO, size: int) -> bytes:
    if size <= 0:
        return b""
    parts: List[bytes] = []
    remaining = size
    while remaining > 0:
        buf = fh.read(remaining)
        if not buf:
            break
        parts.append(buf)
        remaining -= len(buf)
    return b"".join(parts)


def _hash_and_measure_file(src: Path, block_size: int = DEFAULT_CHUNK_SIZE) -> Tuple[int, str]:
    hasher = hashlib.sha256()
    total_size = 0
    read_size = max(block_size, 65536)
    with src.open("rb") as fh:
        while True:
            buf = fh.read(read_size)
            if not buf:
                break
            hasher.update(buf)
            total_size += len(buf)
    return total_size, hasher.hexdigest()


def _decode_b64_field(header: Dict[str, Any], key: str) -> bytes:
    raw = header.get(key)
    if not isinstance(raw, str) or not raw:
        raise EnvelopeFormatError(f"Encrypted archive header is missing valid '{key}'.")
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise EnvelopeFormatError(
            f"Encrypted archive header has malformed base64 in '{key}'."
        ) from exc


def _parse_and_validate_header(fh: BinaryIO) -> Tuple[bytes, Dict[str, Any], bytes, bytes]:
    """Read and validate the ADME1 header from an open binary stream.

    Returns ``(header_bytes, header_dict, salt, base_nonce)``.
    """
    magic = _read_exact(fh, len(MAGIC))
    if magic != MAGIC:
        raise EnvelopeFormatError(
            "Not a valid astrbot-deadman encrypted archive (magic header mismatch)."
        )

    header_len_raw = _read_exact(fh, 4)
    if len(header_len_raw) != 4:
        raise EnvelopeFormatError("Encrypted archive is truncated: incomplete header length.")
    (header_len,) = struct.unpack(">I", header_len_raw)
    if header_len == 0 or header_len > MAX_HEADER_BYTES:
        raise EnvelopeFormatError(
            f"Encrypted archive header length ({header_len} bytes) is out of allowed bounds."
        )

    header_bytes = _read_exact(fh, header_len)
    if len(header_bytes) != header_len:
        raise EnvelopeFormatError("Encrypted archive is truncated: incomplete JSON header.")

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise EnvelopeFormatError("Encrypted archive header is not valid UTF-8 JSON.") from exc

    if not isinstance(header, dict):
        raise EnvelopeFormatError("Encrypted archive header must be a JSON object.")

    version = header.get("v")
    if not _is_strict_int(version) or version != FORMAT_VERSION:
        raise EnvelopeFormatError(f"Unsupported encrypted archive format version: {version!r}.")

    scheme = header.get("scheme")
    if scheme != SCHEME_ID:
        raise EnvelopeFormatError(f"Unsupported encryption scheme: {scheme!r}.")

    kdf = header.get("kdf")
    if kdf != KDF_NAME:
        raise EnvelopeFormatError(f"Unsupported KDF: {kdf!r}.")

    n = header.get("n")
    r = header.get("r")
    p = header.get("p")
    _validate_scrypt_params(n, r, p, exc_cls=EnvelopeFormatError)

    chunk_size = header.get("chunk_size")
    _validate_chunk_size(chunk_size, exc_cls=EnvelopeFormatError)

    salt = _decode_b64_field(header, "salt_b64")
    if not (16 <= len(salt) <= 64):
        raise EnvelopeFormatError(f"Invalid salt length ({len(salt)} bytes) in archive header.")

    base_nonce = _decode_b64_field(header, "base_nonce_b64")
    if len(base_nonce) != NONCE_SIZE:
        raise EnvelopeFormatError(
            f"Invalid base nonce length ({len(base_nonce)} bytes; expected {NONCE_SIZE})."
        )

    orig_name = header.get("orig_name")
    if not isinstance(orig_name, str):
        raise EnvelopeFormatError("Encrypted archive header is missing valid 'orig_name'.")

    orig_size = header.get("orig_size")
    if not _is_strict_int(orig_size) or orig_size < 0:
        raise EnvelopeFormatError("Encrypted archive header is missing valid 'orig_size'.")

    orig_sha256 = header.get("orig_sha256")
    if (
        not isinstance(orig_sha256, str)
        or len(orig_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in orig_sha256.lower())
    ):
        raise EnvelopeFormatError("Encrypted archive header is missing valid 'orig_sha256'.")

    return header_bytes, header, salt, base_nonce


def is_encrypted_envelope(path: Path) -> bool:
    """Return True if ``path`` starts with the ADME1 encrypted envelope magic."""
    target = Path(path)
    try:
        with target.open("rb") as fh:
            return fh.read(len(MAGIC)) == MAGIC
    except OSError:
        return False


def inspect_envelope(path: Path) -> Dict[str, Any]:
    """Read and validate non-secret header metadata without needing the passphrase."""
    target = Path(path)
    with target.open("rb") as fh:
        _, header, _, _ = _parse_and_validate_header(fh)
    meta = dict(header)
    meta["encrypted_size"] = target.stat().st_size
    return meta


def assess_passphrase_strength(passphrase: str) -> Dict[str, Any]:
    """Evaluate passphrase length and estimated entropy (non-blocking guidance).

    Rejects empty, whitespace-only, or short (``< 8`` character) passphrases by
    returning ``ok=False`` and ``level="rejected"``.
    """
    if not isinstance(passphrase, str) or not passphrase or not passphrase.strip():
        return {
            "ok": False,
            "length": 0 if not isinstance(passphrase, str) else len(passphrase),
            "charset_size": 0,
            "entropy_bits": 0.0,
            "level": "rejected",
            "warnings": ["Passphrase must not be empty."],
        }

    length = len(passphrase)
    has_lower = any("a" <= ch <= "z" for ch in passphrase)
    has_upper = any("A" <= ch <= "Z" for ch in passphrase)
    has_digit = any("0" <= ch <= "9" for ch in passphrase)
    has_ascii_sym = any(
        ord(ch) < 128 and not ch.isalnum() for ch in passphrase
    )
    has_non_ascii = any(ord(ch) >= 128 for ch in passphrase)

    charset_size = 0
    class_count = 0
    if has_lower:
        charset_size += 26
        class_count += 1
    if has_upper:
        charset_size += 26
        class_count += 1
    if has_digit:
        charset_size += 10
        class_count += 1
    if has_ascii_sym:
        charset_size += 33
        class_count += 1
    if has_non_ascii:
        charset_size += 128
        class_count += 1

    unique_chars = len(set(passphrase))
    if unique_chars <= 1:
        entropy_bits = 0.0
    else:
        pool_bits = length * math.log2(max(charset_size, 2))
        diversity_factor = min(1.0, (unique_chars / length) * 1.5)
        entropy_bits = round(pool_bits * diversity_factor, 1)
        if unique_chars <= 2:
            entropy_bits = min(entropy_bits, 8.0)

    warnings: List[str] = []
    if length < MIN_PASSPHRASE_LENGTH:
        warnings.append(
            f"Passphrase must be at least {MIN_PASSPHRASE_LENGTH} characters long."
        )
        return {
            "ok": False,
            "length": length,
            "charset_size": charset_size,
            "entropy_bits": entropy_bits,
            "level": "rejected",
            "warnings": warnings,
        }

    lowered = passphrase.strip().lower()
    is_sequential = (
        lowered in "01234567890123456789"
        or lowered in "98765432109876543210"
        or lowered in "abcdefghijklmnopqrstuvwxyz"
        or lowered in "zyxwvutsrqponmlkjihgfedcba"
    )
    is_common = lowered in _COMMON_WEAK_LOWER or is_sequential

    if length < 12:
        warnings.append(
            "Consider using at least 12 characters (or a 4+ word passphrase)."
        )
    if class_count < 2 and length < 16:
        warnings.append(
            "Mix uppercase, lowercase, digits, or symbols, or use a longer multi-word passphrase."
        )
    if unique_chars <= 3 or (unique_chars / length) < 0.4:
        warnings.append("Avoid repeating the same few characters.")
    if is_common:
        warnings.append("Avoid common words or simple character sequences.")

    if is_common or unique_chars <= 2 or entropy_bits < 45.0:
        level = "weak"
    elif entropy_bits < 65.0:
        level = "fair"
    elif entropy_bits < 85.0:
        level = "good"
    else:
        level = "strong"

    return {
        "ok": True,
        "length": length,
        "charset_size": charset_size,
        "entropy_bits": entropy_bits,
        "level": level,
        "warnings": warnings,
    }


class StreamingAeadCipher(ArchiveCipher):
    """Streaming AES-256-GCM + scrypt file cipher implementing the ADME1 envelope."""

    def __init__(
        self,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
        scrypt_n: int = DEFAULT_SCRYPT_N,
        scrypt_r: int = DEFAULT_SCRYPT_R,
        scrypt_p: int = DEFAULT_SCRYPT_P,
    ) -> None:
        _validate_chunk_size(chunk_size, exc_cls=ValueError)
        _validate_scrypt_params(scrypt_n, scrypt_r, scrypt_p, exc_cls=ValueError)
        self._chunk_size = chunk_size
        self._scrypt_n = scrypt_n
        self._scrypt_r = scrypt_r
        self._scrypt_p = scrypt_p

    @property
    def scheme(self) -> str:
        """Cryptographic scheme identifier."""
        return SCHEME_ID

    @property
    def chunk_size(self) -> int:
        """Plaintext chunk size in bytes used when encrypting new archives."""
        return self._chunk_size

    @property
    def scrypt_params(self) -> Tuple[int, int, int]:
        """Configured scrypt ``(n, r, p)`` cost parameters."""
        return (self._scrypt_n, self._scrypt_r, self._scrypt_p)

    def encrypt_file(self, src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
        """Encrypt ``src`` to ``dst`` atomically and return non-secret envelope metadata."""
        src_path = Path(src)
        dst_path = Path(dst)

        if not src_path.is_file():
            raise FileNotFoundError(f"Source file does not exist: {src_path}")
        if (
            not isinstance(passphrase, str)
            or not passphrase.strip()
            or len(passphrase) < MIN_PASSPHRASE_LENGTH
        ):
            raise ValueError(
                f"Passphrase must be a non-empty string of at least "
                f"{MIN_PASSPHRASE_LENGTH} characters."
            )

        aesgcm_cls, _, _ = _load_crypto_primitives()

        orig_size, orig_sha256 = _hash_and_measure_file(src_path, block_size=self._chunk_size)
        salt = os.urandom(SALT_SIZE)
        base_nonce = os.urandom(NONCE_SIZE)
        key = _derive_key(passphrase, salt, self._scrypt_n, self._scrypt_r, self._scrypt_p)
        aesgcm = aesgcm_cls(key)

        header: Dict[str, Any] = {
            "v": FORMAT_VERSION,
            "scheme": SCHEME_ID,
            "kdf": KDF_NAME,
            "n": self._scrypt_n,
            "r": self._scrypt_r,
            "p": self._scrypt_p,
            "salt_b64": base64.b64encode(salt).decode("ascii"),
            "base_nonce_b64": base64.b64encode(base_nonce).decode("ascii"),
            "chunk_size": self._chunk_size,
            "orig_name": src_path.name,
            "orig_size": orig_size,
            "orig_sha256": orig_sha256,
        }
        header_bytes = json.dumps(
            header,
            ensure_ascii=False,
            separators=(",", ":"),
        ).encode("utf-8")
        if len(header_bytes) > MAX_HEADER_BYTES:
            raise CryptoError("Serialized envelope header exceeds maximum permitted size.")

        fd = -1
        tmp_path: Optional[Path] = None
        enc_hasher = hashlib.sha256()
        enc_size = 0
        chunk_count = 0

        try:
            dst_path.parent.mkdir(parents=True, exist_ok=True)
            fd, tmp_name = tempfile.mkstemp(
                prefix=f".{dst_path.name}.",
                suffix=".tmp",
                dir=str(dst_path.parent),
            )
            tmp_path = Path(tmp_name)
            tmp_file = os.fdopen(fd, "wb")
            fd = -1

            def _write_out(fh: BinaryIO, data: bytes) -> None:
                nonlocal enc_size
                fh.write(data)
                enc_hasher.update(data)
                enc_size += len(data)

            actual_hasher = hashlib.sha256()
            actual_size = 0

            with src_path.open("rb") as src_f, tmp_file as dst_f:
                _write_out(dst_f, MAGIC)
                _write_out(dst_f, struct.pack(">I", len(header_bytes)))
                _write_out(dst_f, header_bytes)

                current = _read_exact(src_f, self._chunk_size)
                if not current:
                    nonce = _derive_chunk_nonce(base_nonce, 0)
                    aad = _build_chunk_aad(header_bytes, 0, 1)
                    ct = aesgcm.encrypt(nonce, b"", aad)
                    _write_out(dst_f, struct.pack(">I", len(ct)))
                    _write_out(dst_f, ct)
                    chunk_count = 1
                else:
                    chunk_index = 0
                    while True:
                        if chunk_index >= MAX_CHUNKS:
                            raise CryptoError("Source file exceeds maximum supported chunk count.")
                        nxt = _read_exact(src_f, self._chunk_size)
                        is_final = 1 if not nxt else 0

                        actual_hasher.update(current)
                        actual_size += len(current)

                        nonce = _derive_chunk_nonce(base_nonce, chunk_index)
                        aad = _build_chunk_aad(header_bytes, chunk_index, is_final)
                        ct = aesgcm.encrypt(nonce, current, aad)
                        _write_out(dst_f, struct.pack(">I", len(ct)))
                        _write_out(dst_f, ct)
                        chunk_count += 1

                        if is_final:
                            break
                        current = nxt
                        chunk_index += 1

                if actual_size != orig_size or not hmac.compare_digest(
                    actual_hasher.hexdigest(), orig_sha256
                ):
                    raise CryptoError(
                        "Source file changed during encryption; aborting to prevent a "
                        "corrupted archive."
                    )

                dst_f.flush()
                os.fsync(dst_f.fileno())

            os.replace(tmp_path, dst_path)
            tmp_path = None
        except BaseException:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        meta = dict(header)
        meta["encrypted_size"] = enc_size
        meta["encrypted_sha256"] = enc_hasher.hexdigest()
        meta["chunks"] = chunk_count
        return meta

    def decrypt_file(self, src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
        """Decrypt and authenticate ``src`` to ``dst`` atomically and return metadata."""
        src_path = Path(src)
        dst_path = Path(dst)

        if not src_path.is_file():
            raise FileNotFoundError(f"Encrypted archive does not exist: {src_path}")
        if not isinstance(passphrase, str) or not passphrase:
            raise DecryptionError("Passphrase must not be empty.")

        aesgcm_cls, _, invalid_tag_cls = _load_crypto_primitives()

        fd = -1
        tmp_path: Optional[Path] = None
        chunk_count = 0

        try:
            with src_path.open("rb") as src_f:
                header_bytes, header, salt, base_nonce = _parse_and_validate_header(src_f)
                n = int(header["n"])
                r = int(header["r"])
                p = int(header["p"])
                chunk_size = int(header["chunk_size"])
                expected_size = int(header["orig_size"])
                expected_sha256 = str(header["orig_sha256"]).lower()
                max_ct_len = chunk_size + GCM_TAG_SIZE

                key = _derive_key(passphrase, salt, n, r, p)
                aesgcm = aesgcm_cls(key)

                next_len_raw = _read_exact(src_f, 4)
                if not next_len_raw:
                    raise DecryptionError(
                        "Archive is corrupted or truncated: missing encrypted payload frames."
                    )
                if len(next_len_raw) != 4:
                    raise DecryptionError(
                        "Archive is corrupted or truncated: incomplete frame length header."
                    )

                dst_path.parent.mkdir(parents=True, exist_ok=True)
                fd, tmp_name = tempfile.mkstemp(
                    prefix=f".{dst_path.name}.",
                    suffix=".tmp",
                    dir=str(dst_path.parent),
                )
                tmp_path = Path(tmp_name)
                tmp_file = os.fdopen(fd, "wb")
                fd = -1

                out_hasher = hashlib.sha256()
                out_size = 0

                with tmp_file as dst_f:
                    chunk_index = 0
                    while True:
                        if chunk_index >= MAX_CHUNKS:
                            raise DecryptionError(
                                "Archive is corrupted: chunk count exceeds supported maximum."
                            )

                        (ct_len,) = struct.unpack(">I", next_len_raw)
                        if ct_len < GCM_TAG_SIZE or ct_len > max_ct_len:
                            raise DecryptionError(
                                f"Archive is corrupted: invalid frame length ({ct_len} bytes) "
                                f"at chunk {chunk_index}."
                            )

                        ct = _read_exact(src_f, ct_len)
                        if len(ct) != ct_len:
                            raise DecryptionError(
                                f"Archive is corrupted or truncated: unexpected EOF while "
                                f"reading chunk {chunk_index}."
                            )

                        next_len_raw = _read_exact(src_f, 4)
                        if 0 < len(next_len_raw) < 4:
                            raise DecryptionError(
                                f"Archive is corrupted: unexpected trailing data or truncated "
                                f"frame header after chunk {chunk_index}."
                            )
                        is_final = 1 if len(next_len_raw) == 0 else 0

                        nonce = _derive_chunk_nonce(base_nonce, chunk_index)
                        aad = _build_chunk_aad(header_bytes, chunk_index, is_final)
                        try:
                            pt = aesgcm.decrypt(nonce, ct, aad)
                        except invalid_tag_cls as exc:
                            if chunk_index == 0:
                                raise DecryptionError(
                                    "Decryption failed: wrong passphrase, or archive header / "
                                    "first chunk is corrupted or tampered."
                                ) from exc
                            raise DecryptionError(
                                f"Archive integrity check failed at chunk {chunk_index}: "
                                f"data is corrupted, tampered, reordered, truncated, or has "
                                f"unexpected trailing bytes."
                            ) from exc

                        if pt:
                            dst_f.write(pt)
                            out_hasher.update(pt)
                            out_size += len(pt)
                        chunk_count += 1

                        if is_final:
                            break
                        chunk_index += 1

                    actual_sha256 = out_hasher.hexdigest()
                    if out_size != expected_size or not hmac.compare_digest(
                        actual_sha256, expected_sha256
                    ):
                        raise DecryptionError(
                            "Archive integrity verification failed: decrypted size or SHA-256 "
                            "does not match authenticated header."
                        )

                    dst_f.flush()
                    os.fsync(dst_f.fileno())

            os.replace(tmp_path, dst_path)
            tmp_path = None
        except BaseException:
            if fd != -1:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if tmp_path is not None:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    pass
            raise

        meta = dict(header)
        meta["encrypted_size"] = src_path.stat().st_size
        meta["chunks"] = chunk_count
        return meta


__all__ = [
    "CryptoError",
    "DEFAULT_CHUNK_SIZE",
    "DEFAULT_SCRYPT_N",
    "DEFAULT_SCRYPT_R",
    "DEFAULT_SCRYPT_P",
    "DecryptionError",
    "EnvelopeFormatError",
    "FORMAT_VERSION",
    "GCM_TAG_SIZE",
    "KDF_NAME",
    "KEY_SIZE",
    "MAGIC",
    "MAX_CHUNKS",
    "MAX_CHUNK_SIZE",
    "MAX_HEADER_BYTES",
    "MIN_CHUNK_SIZE",
    "MIN_PASSPHRASE_LENGTH",
    "NONCE_SIZE",
    "SALT_SIZE",
    "SCHEME_ID",
    "StreamingAeadCipher",
    "assess_passphrase_strength",
    "inspect_envelope",
    "is_encrypted_envelope",
]
