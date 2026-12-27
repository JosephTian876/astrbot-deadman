#!/usr/bin/env python3
"""Standalone offline decryptor for astrbot-deadman ADME1 encrypted archives.

This single-file script has ZERO dependency on astrbot-deadman itself. It can be
copied verbatim alongside an encrypted continuity release so a recipient years
later can recover the original archive using only Python 3.10+ and the
``cryptography`` library::

    pip install cryptography
    python decrypt_archive.py backup.zip.enc

The passphrase is read interactively via ``getpass`` (or from piped stdin for
automation) and is NEVER accepted via command-line arguments so it cannot leak
into shell history or process listings.

License: MIT (Copyright (c) 2026 astrbot-deadman contributors)
"""

from __future__ import annotations

import argparse
import base64
import binascii
import getpass
import hashlib
import hmac
import json
import os
import re
import struct
import sys
import tempfile
from pathlib import Path
from typing import Any, BinaryIO, Dict, List, Optional, Sequence, Tuple

MAGIC: bytes = b"ADME1\x00\x00\x00"
FORMAT_VERSION: int = 1
SCHEME_ID: str = "aes256gcm-scrypt-v1"
KDF_NAME: str = "scrypt"

KEY_SIZE: int = 32
NONCE_SIZE: int = 12
GCM_TAG_SIZE: int = 16

MIN_CHUNK_SIZE: int = 64
MAX_CHUNK_SIZE: int = 64 * 1024 * 1024

MIN_SCRYPT_N: int = 1024
MAX_SCRYPT_N: int = 1 << 20
MIN_SCRYPT_R: int = 1
MAX_SCRYPT_R: int = 64
MIN_SCRYPT_P: int = 1
MAX_SCRYPT_P: int = 16
MAX_SCRYPT_MEMORY_BYTES: int = 1024 * 1024 * 1024

MAX_HEADER_BYTES: int = 64 * 1024
MAX_CHUNKS: int = 1 << 32


class DecryptionError(Exception):
    """Raised when decryption fails due to wrong passphrase or corrupted/tampered data."""


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_power_of_two(value: int) -> bool:
    return value > 0 and (value & (value - 1)) == 0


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


def _decode_b64_field(header: Dict[str, Any], key: str) -> bytes:
    raw = header.get(key)
    if not isinstance(raw, str) or not raw:
        raise DecryptionError(f"Encrypted archive header is missing valid '{key}'.")
    try:
        return base64.b64decode(raw.encode("ascii"), validate=True)
    except (UnicodeEncodeError, binascii.Error, ValueError) as exc:
        raise DecryptionError(f"Encrypted archive header has malformed base64 in '{key}'.") from exc


def _parse_header(fh: BinaryIO) -> Tuple[bytes, Dict[str, Any], bytes, bytes]:
    magic = _read_exact(fh, len(MAGIC))
    if magic != MAGIC:
        raise DecryptionError(
            "Not a valid astrbot-deadman encrypted archive (magic header mismatch)."
        )

    header_len_raw = _read_exact(fh, 4)
    if len(header_len_raw) != 4:
        raise DecryptionError("Encrypted archive is truncated: incomplete header length.")
    (header_len,) = struct.unpack(">I", header_len_raw)
    if header_len == 0 or header_len > MAX_HEADER_BYTES:
        raise DecryptionError(
            f"Encrypted archive header length ({header_len} bytes) is out of allowed bounds."
        )

    header_bytes = _read_exact(fh, header_len)
    if len(header_bytes) != header_len:
        raise DecryptionError("Encrypted archive is truncated: incomplete JSON header.")

    try:
        header = json.loads(header_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise DecryptionError("Encrypted archive header is not valid UTF-8 JSON.") from exc

    if not isinstance(header, dict):
        raise DecryptionError("Encrypted archive header must be a JSON object.")

    version = header.get("v")
    if not _is_strict_int(version) or version != FORMAT_VERSION:
        raise DecryptionError(f"Unsupported encrypted archive format version: {version!r}.")

    if header.get("scheme") != SCHEME_ID:
        raise DecryptionError(f"Unsupported encryption scheme: {header.get('scheme')!r}.")

    if header.get("kdf") != KDF_NAME:
        raise DecryptionError(f"Unsupported KDF: {header.get('kdf')!r}.")

    n = header.get("n")
    r = header.get("r")
    p = header.get("p")
    if not (_is_strict_int(n) and _is_strict_int(r) and _is_strict_int(p)):
        raise DecryptionError("Invalid scrypt parameters in archive header.")
    if n < MIN_SCRYPT_N or n > MAX_SCRYPT_N or not _is_power_of_two(n):
        raise DecryptionError(f"Invalid scrypt cost parameter n={n} in archive header.")
    if r < MIN_SCRYPT_R or r > MAX_SCRYPT_R or p < MIN_SCRYPT_P or p > MAX_SCRYPT_P:
        raise DecryptionError(f"Invalid scrypt parameters (r={r}, p={p}) in archive header.")
    if 128 * r * n > MAX_SCRYPT_MEMORY_BYTES:
        raise DecryptionError("Archive scrypt parameters exceed memory safety limit.")

    chunk_size = header.get("chunk_size")
    if not _is_strict_int(chunk_size) or chunk_size < MIN_CHUNK_SIZE or chunk_size > MAX_CHUNK_SIZE:
        raise DecryptionError(f"Invalid chunk_size={chunk_size!r} in archive header.")

    salt = _decode_b64_field(header, "salt_b64")
    if not (16 <= len(salt) <= 64):
        raise DecryptionError(f"Invalid salt length ({len(salt)} bytes) in archive header.")

    base_nonce = _decode_b64_field(header, "base_nonce_b64")
    if len(base_nonce) != NONCE_SIZE:
        raise DecryptionError(
            f"Invalid base nonce length ({len(base_nonce)} bytes; expected {NONCE_SIZE})."
        )

    orig_name = header.get("orig_name")
    if not isinstance(orig_name, str):
        raise DecryptionError("Encrypted archive header is missing valid 'orig_name'.")

    orig_size = header.get("orig_size")
    if not _is_strict_int(orig_size) or orig_size < 0:
        raise DecryptionError("Encrypted archive header is missing valid 'orig_size'.")

    orig_sha256 = header.get("orig_sha256")
    if (
        not isinstance(orig_sha256, str)
        or len(orig_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in orig_sha256.lower())
    ):
        raise DecryptionError("Encrypted archive header is missing valid 'orig_sha256'.")

    return header_bytes, header, salt, base_nonce


def inspect_envelope(path: Path) -> Dict[str, Any]:
    """Inspect non-secret ADME1 header metadata without requiring a passphrase."""
    target = Path(path)
    with target.open("rb") as fh:
        _, header, _, _ = _parse_header(fh)
    meta = dict(header)
    meta["encrypted_size"] = target.stat().st_size
    return meta


def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    nonce_int = int.from_bytes(base_nonce, "big") ^ chunk_index
    return nonce_int.to_bytes(NONCE_SIZE, "big")


def decrypt_file(src: Path, dst: Path, passphrase: str) -> Dict[str, Any]:
    """Decrypt and authenticate an ADME1 encrypted archive atomically."""
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError as exc:
        raise RuntimeError(
            "The 'cryptography' package is required. Install it with: pip install cryptography"
        ) from exc

    src_path = Path(src)
    dst_path = Path(dst)

    if not src_path.is_file():
        raise FileNotFoundError(f"Encrypted archive does not exist: {src_path}")
    if not isinstance(passphrase, str) or not passphrase:
        raise DecryptionError("Passphrase must not be empty.")

    fd = -1
    tmp_path: Optional[Path] = None
    chunk_count = 0

    try:
        with src_path.open("rb") as src_f:
            header_bytes, header, salt, base_nonce = _parse_header(src_f)
            n = int(header["n"])
            r = int(header["r"])
            p = int(header["p"])
            chunk_size = int(header["chunk_size"])
            expected_size = int(header["orig_size"])
            expected_sha256 = str(header["orig_sha256"]).lower()
            max_ct_len = chunk_size + GCM_TAG_SIZE

            key = Scrypt(salt=salt, length=KEY_SIZE, n=n, r=r, p=p).derive(
                passphrase.encode("utf-8")
            )
            aesgcm = AESGCM(key)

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
                    aad = header_bytes + struct.pack(">QB", chunk_index, is_final)
                    try:
                        pt = aesgcm.decrypt(nonce, ct, aad)
                    except InvalidTag as exc:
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


_WIN_ILLEGAL_NAME_RE = re.compile(r'[<>:"|?*\x00-\x1f]')
_WIN_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL"}
    | {f"COM{i}" for i in range(1, 10)}
    | {f"LPT{i}" for i in range(1, 10)}
)


def _sanitize_output_filename(raw_name: str) -> str:
    """Sanitize a header-derived filename against traversal, NTFS ADS, and illegal chars."""
    normalized = raw_name.replace("\\", "/")
    base = normalized.rsplit("/", 1)[-1]
    cleaned = _WIN_ILLEGAL_NAME_RE.sub("_", base).strip().rstrip(". ")
    if not cleaned or cleaned in {".", ".."}:
        return ""
    stem = cleaned.split(".", 1)[0].upper()
    if stem in _WIN_RESERVED_NAMES:
        cleaned = f"_{cleaned}"
    return cleaned


def _safe_default_output(src: Path, header: Dict[str, Any]) -> Path:
    """Derive a safe output path next to ``src`` without trusting directory paths in header."""
    if src.name.lower().endswith(".enc") and len(src.name) > 4:
        return src.with_name(src.name[:-4])

    raw_orig = str(header.get("orig_name") or "")
    candidate = _sanitize_output_filename(raw_orig)
    if candidate and candidate != src.name:
        return src.with_name(candidate)

    return src.with_name(src.name + ".decrypted")


def _prompt_passphrase() -> str:
    if sys.stdin is not None and sys.stdin.isatty():
        return getpass.getpass("Enter archive passphrase: ")
    line = sys.stdin.readline()
    return line.rstrip("\r\n")


_DEFAULT_STDOUT: Any = object()


def _safe_print(text: str = "", *, stream: Any = _DEFAULT_STDOUT) -> None:
    target = sys.stdout if stream is _DEFAULT_STDOUT else stream
    if target is None:
        return
    output = f"{text}\n"
    try:
        target.write(output)
    except UnicodeEncodeError:
        encoding = getattr(target, "encoding", None) or "ascii"
        try:
            safe = output.encode(encoding, errors="replace").decode(encoding, errors="replace")
        except LookupError:
            safe = output.encode("ascii", errors="replace").decode("ascii", errors="replace")
        try:
            target.write(safe)
        except UnicodeEncodeError:
            target.write(
                output.encode("ascii", errors="replace").decode("ascii", errors="replace")
            )


def _emit_json(payload: Any, *, stream: Any = _DEFAULT_STDOUT) -> None:
    target = sys.stdout if stream is _DEFAULT_STDOUT else stream
    if target is None:
        return
    raw = json.dumps(payload, indent=2, ensure_ascii=False)
    encoding = getattr(target, "encoding", None)
    if encoding:
        try:
            raw.encode(encoding)
        except (UnicodeEncodeError, LookupError):
            raw = json.dumps(payload, indent=2, ensure_ascii=True)
    try:
        target.write(f"{raw}\n")
    except UnicodeEncodeError:
        target.write(f"{json.dumps(payload, indent=2, ensure_ascii=True)}\n")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Decrypt an astrbot-deadman ADME1 encrypted archive offline. "
            "Passphrase is read interactively (or from stdin), never via CLI flags."
        )
    )
    parser.add_argument(
        "archive",
        type=Path,
        help="Path to the encrypted archive file (e.g. backup.zip.enc).",
    )
    parser.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Destination path for the decrypted file (defaults to stripping '.enc').",
    )
    parser.add_argument(
        "-f",
        "--force",
        action="store_true",
        help="Overwrite output file if it already exists.",
    )
    parser.add_argument(
        "--inspect",
        action="store_true",
        help="Print non-secret envelope metadata as JSON without decrypting.",
    )
    args = parser.parse_args(argv)

    src: Path = args.archive
    if not src.is_file():
        _safe_print(f"Error: File not found: {src}", stream=sys.stderr)
        return 1

    try:
        header = inspect_envelope(src)
    except (DecryptionError, OSError) as exc:
        _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 1

    if args.inspect:
        _emit_json(header)
        return 0

    try:
        import cryptography  # noqa: F401
    except ImportError:
        _safe_print(
            "Error: The 'cryptography' package is required. "
            "Install it with: pip install cryptography",
            stream=sys.stderr,
        )
        return 2

    dst: Path = args.output if args.output is not None else _safe_default_output(src, header)
    if dst.exists() and not args.force:
        _safe_print(
            f"Error: Output file already exists: {dst} (use --force to overwrite).",
            stream=sys.stderr,
        )
        return 1

    try:
        passphrase = _prompt_passphrase()
    except (EOFError, KeyboardInterrupt):
        _safe_print("\nCancelled.", stream=sys.stderr)
        return 130

    if not passphrase:
        _safe_print("Error: Passphrase cannot be empty.", stream=sys.stderr)
        return 1

    try:
        meta = decrypt_file(src, dst, passphrase)
    except RuntimeError as exc:
        _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 2
    except (DecryptionError, OSError) as exc:
        _safe_print(f"Error: {exc}", stream=sys.stderr)
        return 1

    _safe_print(
        f"OK: decrypted {dst} ({meta['orig_size']} bytes, sha256={meta['orig_sha256']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
