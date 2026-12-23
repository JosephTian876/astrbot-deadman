"""Comprehensive tests for streaming AEAD archive encryption and standalone decryptor."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path
from typing import List, Tuple

import pytest

from astrbot_deadman.core.interfaces import ArchiveCipher
from astrbot_deadman.crypto import (
    DEFAULT_CHUNK_SIZE,
    DEFAULT_SCRYPT_N,
    DEFAULT_SCRYPT_P,
    DEFAULT_SCRYPT_R,
    GCM_TAG_SIZE,
    MAGIC,
    SCHEME_ID,
    DecryptionError,
    EnvelopeFormatError,
    StreamingAeadCipher,
    assess_passphrase_strength,
    inspect_envelope,
    is_encrypted_envelope,
)

FAST_SCRYPT_N = 16384  # 2^14 for fast unit tests
TEST_CHUNK_SIZE = 65536  # 64 KiB
TEST_PASSPHRASE = "correct-horse-battery-staple"


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _parse_raw_envelope(raw: bytes) -> Tuple[bytes, bytes, List[bytes]]:
    """Split raw ADME1 bytes into (prefix_magic_and_len, header_bytes, list_of_raw_frames)."""
    assert raw[: len(MAGIC)] == MAGIC
    (header_len,) = struct.unpack(">I", raw[len(MAGIC) : len(MAGIC) + 4])
    header_start = len(MAGIC) + 4
    header_end = header_start + header_len
    prefix = raw[:header_start]
    header_bytes = raw[header_start:header_end]

    frames: List[bytes] = []
    pos = header_end
    while pos < len(raw):
        (ct_len,) = struct.unpack(">I", raw[pos : pos + 4])
        frame_end = pos + 4 + ct_len
        frames.append(raw[pos:frame_end])
        pos = frame_end
    assert pos == len(raw)
    return prefix, header_bytes, frames


def _assert_no_tmp_files(directory: Path) -> None:
    leftovers = [p.name for p in directory.iterdir() if p.name.endswith(".tmp")]
    assert leftovers == [], f"Unexpected leftover temp files: {leftovers}"


def test_cipher_interface_and_defaults() -> None:
    cipher = StreamingAeadCipher()
    assert isinstance(cipher, ArchiveCipher)
    assert cipher.scheme == SCHEME_ID == "aes256gcm-scrypt-v1"
    assert cipher.chunk_size == DEFAULT_CHUNK_SIZE == 1024 * 1024
    assert cipher.scrypt_params == (DEFAULT_SCRYPT_N, DEFAULT_SCRYPT_R, DEFAULT_SCRYPT_P)
    assert DEFAULT_SCRYPT_N == 131072


@pytest.mark.parametrize(
    "kwargs",
    [
        {"chunk_size": 32},
        {"chunk_size": 128 * 1024 * 1024},
        {"chunk_size": True},
        {"scrypt_n": 1000},
        {"scrypt_n": 15000},  # not a power of 2
        {"scrypt_n": 512},  # below minimum
        {"scrypt_n": True},
        {"scrypt_r": 0},
        {"scrypt_p": 0},
        {"scrypt_n": 1 << 20, "scrypt_r": 64},  # exceeds 1 GiB memory cap
    ],
)
def test_constructor_rejects_invalid_params(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        StreamingAeadCipher(**kwargs)


def test_production_default_scrypt_n_roundtrip(tmp_path: Path) -> None:
    """Verify production defaults (scrypt n=131072, 1 MiB chunks) roundtrip cleanly."""
    cipher = StreamingAeadCipher()
    src = tmp_path / "vault.zip"
    enc = tmp_path / "vault.zip.enc"
    dec = tmp_path / "vault_restored.zip"
    payload = b"PK\x03\x04" + os.urandom(4096)
    src.write_bytes(payload)

    enc_meta = cipher.encrypt_file(src, enc, TEST_PASSPHRASE)
    assert enc_meta["n"] == 131072
    assert enc_meta["r"] == 8
    assert enc_meta["p"] == 1
    assert enc_meta["chunk_size"] == 1048576
    assert enc_meta["orig_name"] == "vault.zip"
    assert enc_meta["orig_size"] == len(payload)
    assert enc_meta["orig_sha256"] == _sha256_bytes(payload)
    assert enc_meta["chunks"] == 1

    dec_meta = cipher.decrypt_file(enc, dec, TEST_PASSPHRASE)
    assert dec.read_bytes() == payload
    assert dec_meta["orig_sha256"] == enc_meta["orig_sha256"]
    _assert_no_tmp_files(tmp_path)


def test_multi_chunk_roundtrip_2_5_mib(tmp_path: Path) -> None:
    """Encrypt and decrypt a 2.5 MiB + odd-tail file using 64 KiB chunks."""
    cipher = StreamingAeadCipher(chunk_size=TEST_CHUNK_SIZE, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "archive-2.5m.zip"
    enc = tmp_path / "archive-2.5m.zip.enc"
    dec = tmp_path / "archive-2.5m.restored.zip"

    size = (2 * 1024 * 1024) + (512 * 1024) + 317  # 2.5 MiB + 317 bytes (41 chunks)
    payload = os.urandom(size)
    src.write_bytes(payload)

    enc_meta = cipher.encrypt_file(src, enc, TEST_PASSPHRASE)
    assert enc_meta["orig_size"] == size
    assert enc_meta["orig_sha256"] == _sha256_bytes(payload)
    assert enc_meta["chunks"] == 41
    assert enc_meta["encrypted_size"] == enc.stat().st_size
    assert enc_meta["encrypted_sha256"] == _sha256_bytes(enc.read_bytes())

    dec_meta = cipher.decrypt_file(enc, dec, TEST_PASSPHRASE)
    assert dec.read_bytes() == payload
    assert dec_meta["chunks"] == 41
    assert dec_meta["orig_size"] == size
    _assert_no_tmp_files(tmp_path)


def test_empty_file_roundtrip_and_wrong_passphrase(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=TEST_CHUNK_SIZE, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "empty.bin"
    enc = tmp_path / "empty.bin.enc"
    dec = tmp_path / "empty.restored.bin"
    src.write_bytes(b"")

    enc_meta = cipher.encrypt_file(src, enc, TEST_PASSPHRASE)
    assert enc_meta["orig_size"] == 0
    assert enc_meta["orig_sha256"] == _sha256_bytes(b"")
    assert enc_meta["chunks"] == 1

    # Single empty final chunk must contain exact 16-byte GCM tag.
    _, _, frames = _parse_raw_envelope(enc.read_bytes())
    assert len(frames) == 1
    assert len(frames[0]) == 4 + GCM_TAG_SIZE

    with pytest.raises(DecryptionError):
        cipher.decrypt_file(enc, dec, "wrong-passphrase-123")
    assert not dec.exists()
    _assert_no_tmp_files(tmp_path)

    cipher.decrypt_file(enc, dec, TEST_PASSPHRASE)
    assert dec.read_bytes() == b""
    _assert_no_tmp_files(tmp_path)


@pytest.mark.parametrize("num_chunks", [1, 3])
def test_exact_chunk_boundary_roundtrip(tmp_path: Path, num_chunks: int) -> None:
    cipher = StreamingAeadCipher(chunk_size=TEST_CHUNK_SIZE, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / f"exact_{num_chunks}.bin"
    enc = tmp_path / f"exact_{num_chunks}.bin.enc"
    dec = tmp_path / f"exact_{num_chunks}.restored.bin"

    payload = os.urandom(num_chunks * TEST_CHUNK_SIZE)
    src.write_bytes(payload)

    enc_meta = cipher.encrypt_file(src, enc, TEST_PASSPHRASE)
    assert enc_meta["chunks"] == num_chunks

    dec_meta = cipher.decrypt_file(enc, dec, TEST_PASSPHRASE)
    assert dec_meta["chunks"] == num_chunks
    assert dec.read_bytes() == payload
    _assert_no_tmp_files(tmp_path)


def test_unicode_passphrase_and_filename_and_nondeterministic_ciphertext(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "归档_vault_テスト.zip"
    enc1 = tmp_path / "out1.enc"
    enc2 = tmp_path / "out2.enc"
    dec = tmp_path / "restored.zip"

    payload = b"sensitive-continuity-payload-" * 100
    src.write_bytes(payload)
    passphrase = "密码-P@ssphrase-安全-2026!"

    meta1 = cipher.encrypt_file(src, enc1, passphrase)
    meta2 = cipher.encrypt_file(src, enc2, passphrase)
    assert meta1["orig_name"] == src.name
    assert meta1["salt_b64"] != meta2["salt_b64"]
    assert meta1["base_nonce_b64"] != meta2["base_nonce_b64"]
    assert enc1.read_bytes() != enc2.read_bytes()

    cipher.decrypt_file(enc1, dec, passphrase)
    assert dec.read_bytes() == payload


def test_inplace_encrypt_and_decrypt(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    target = tmp_path / "inplace.dat"
    payload = os.urandom(3500)
    target.write_bytes(payload)

    cipher.encrypt_file(target, target, TEST_PASSPHRASE)
    assert is_encrypted_envelope(target)
    cipher.decrypt_file(target, target, TEST_PASSPHRASE)
    assert target.read_bytes() == payload
    _assert_no_tmp_files(tmp_path)


def test_wrong_passphrase_leaves_no_partial_file_and_preserves_existing(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=TEST_CHUNK_SIZE, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "secret.zip"
    enc = tmp_path / "secret.zip.enc"
    dst_new = tmp_path / "never_created.zip"
    dst_existing = tmp_path / "existing.zip"
    src.write_bytes(os.urandom(TEST_CHUNK_SIZE * 2 + 123))
    dst_existing.write_bytes(b"original-sentinel-data")

    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    # Wrong passphrase (including short ones) -> DecryptionError, no file created
    for bad_pass in ("wrong-passphrase-value", "short", ""):
        with pytest.raises(DecryptionError):
            cipher.decrypt_file(enc, dst_new, bad_pass)
        assert not dst_new.exists()
        _assert_no_tmp_files(tmp_path)

    # Existing destination file must remain untouched on failed decryption
    with pytest.raises(DecryptionError, match="wrong passphrase"):
        cipher.decrypt_file(enc, dst_existing, "totally-wrong-passphrase")
    assert dst_existing.read_bytes() == b"original-sentinel-data"
    _assert_no_tmp_files(tmp_path)


def test_encrypt_rejects_short_or_empty_passphrase(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "a.bin"
    dst = tmp_path / "a.bin.enc"
    src.write_bytes(b"hello")

    for bad in ("", "       ", "1234567"):
        with pytest.raises(ValueError):
            cipher.encrypt_file(src, dst, bad)
        assert not dst.exists()
        _assert_no_tmp_files(tmp_path)


def test_header_bitflip_tampering_rejected(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "archive_aaaa.zip"
    enc = tmp_path / "archive.zip.enc"
    tampered = tmp_path / "tampered.enc"
    dst = tmp_path / "out.zip"
    src.write_bytes(os.urandom(3000))
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    raw = enc.read_bytes()
    prefix, header_bytes, frames = _parse_raw_envelope(raw)

    # 1. Flip a byte inside orig_name while keeping valid JSON (AAD must catch it!)
    assert b"archive_aaaa.zip" in header_bytes
    mod_header = header_bytes.replace(b"archive_aaaa.zip", b"archive_aaab.zip")
    assert len(mod_header) == len(header_bytes)
    tampered.write_bytes(prefix + mod_header + b"".join(frames))
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)

    # 2. Change JSON whitespace / orig_size while updating header_len (AAD must catch it!)
    header_obj = json.loads(header_bytes.decode("utf-8"))
    header_obj["orig_size"] = 2999
    reencoded = json.dumps(header_obj, separators=(",", ":")).encode("utf-8")
    tampered.write_bytes(MAGIC + struct.pack(">I", len(reencoded)) + reencoded + b"".join(frames))
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # 3. Flip a byte in magic header -> EnvelopeFormatError (subclass of DecryptionError)
    bad_magic = bytearray(raw)
    bad_magic[0] ^= 0x01
    tampered.write_bytes(bytes(bad_magic))
    with pytest.raises(EnvelopeFormatError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # 4. Corrupt JSON syntax in header -> EnvelopeFormatError
    bad_json = bytearray(raw)
    bad_json[len(MAGIC) + 4] = ord("[")
    tampered.write_bytes(bytes(bad_json))
    with pytest.raises(EnvelopeFormatError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


def test_ciphertext_bitflip_rejected(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "data.bin"
    enc = tmp_path / "data.bin.enc"
    tampered = tmp_path / "tampered.enc"
    dst = tmp_path / "out.bin"
    src.write_bytes(os.urandom(4500))  # 5 chunks
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    prefix, header_bytes, frames = _parse_raw_envelope(enc.read_bytes())
    assert len(frames) == 5

    # Flip bit in chunk 0 ciphertext
    f0 = bytearray(frames[0])
    f0[10] ^= 0x80
    tampered.write_bytes(prefix + header_bytes + bytes(f0) + b"".join(frames[1:]))
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # Flip bit in chunk 2 ciphertext (chunk_index > 0 -> explicitly reports integrity error)
    f2 = bytearray(frames[2])
    f2[10] ^= 0x01
    tampered.write_bytes(
        prefix + header_bytes + b"".join(frames[:2]) + bytes(f2) + b"".join(frames[3:])
    )
    with pytest.raises(DecryptionError, match="chunk 2"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # Flip bit in GCM auth tag of final chunk
    f_last = bytearray(frames[-1])
    f_last[-1] ^= 0x01
    tampered.write_bytes(prefix + header_bytes + b"".join(frames[:-1]) + bytes(f_last))
    with pytest.raises(DecryptionError, match="chunk 4"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


def test_chunk_reordering_deletion_and_duplication_rejected(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "multi.bin"
    enc = tmp_path / "multi.bin.enc"
    tampered = tmp_path / "tampered.enc"
    dst = tmp_path / "out.bin"
    src.write_bytes(os.urandom(4500))  # 5 chunks
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    prefix, header_bytes, frames = _parse_raw_envelope(enc.read_bytes())
    assert len(frames) == 5

    # Swap chunk 0 and chunk 1
    swapped_01 = [frames[1], frames[0], frames[2], frames[3], frames[4]]
    tampered.write_bytes(prefix + header_bytes + b"".join(swapped_01))
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # Swap chunk 1 and chunk 2 (chunk 0 authenticates, chunk 1 must fail!)
    swapped_12 = [frames[0], frames[2], frames[1], frames[3], frames[4]]
    tampered.write_bytes(prefix + header_bytes + b"".join(swapped_12))
    with pytest.raises(DecryptionError, match="chunk 1"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # Delete middle chunk 2
    deleted = [frames[0], frames[1], frames[3], frames[4]]
    tampered.write_bytes(prefix + header_bytes + b"".join(deleted))
    with pytest.raises(DecryptionError, match="chunk 2"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # Duplicate chunk 1
    duplicated = [frames[0], frames[1], frames[1], frames[2], frames[3], frames[4]]
    tampered.write_bytes(prefix + header_bytes + b"".join(duplicated))
    with pytest.raises(DecryptionError, match="chunk 2"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


def test_truncation_rejected(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "trunc.bin"
    enc = tmp_path / "trunc.bin.enc"
    tampered = tmp_path / "tampered.enc"
    dst = tmp_path / "out.bin"
    src.write_bytes(os.urandom(3500))  # 4 chunks
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    prefix, header_bytes, frames = _parse_raw_envelope(enc.read_bytes())
    assert len(frames) == 4

    # 1. Drop the entire last chunk (is_final AAD mismatch must catch this!)
    tampered.write_bytes(prefix + header_bytes + b"".join(frames[:-1]))
    with pytest.raises(DecryptionError, match="chunk 2"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # 2. Drop all chunks (header only)
    tampered.write_bytes(prefix + header_bytes)
    with pytest.raises(DecryptionError, match="missing encrypted payload"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # 3. Cut off mid-frame payload
    tampered.write_bytes(prefix + header_bytes + frames[0] + frames[1][:-5])
    with pytest.raises(DecryptionError, match="unexpected EOF"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()

    # 4. Cut off mid-frame-length header (2 bytes trailing after chunk 0)
    tampered.write_bytes(prefix + header_bytes + frames[0] + b"\x00\x01")
    with pytest.raises(DecryptionError, match="trailing data|truncated"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


@pytest.mark.parametrize(
    "garbage",
    [
        b"\x00",
        b"XYZ",
        b"\x00\x00\x00\x10",
        struct.pack(">I", 16) + b"\xaa" * 16,
    ],
)
def test_trailing_garbage_bytes_rejected(tmp_path: Path, garbage: bytes) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "trailing.bin"
    enc = tmp_path / "trailing.bin.enc"
    tampered = tmp_path / "tampered.enc"
    dst = tmp_path / "out.bin"
    src.write_bytes(os.urandom(2500))  # 3 chunks
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    tampered.write_bytes(enc.read_bytes() + garbage)
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


def test_forged_oversized_frame_length_rejected(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "small.bin"
    enc = tmp_path / "small.bin.enc"
    tampered = tmp_path / "forged_len.enc"
    dst = tmp_path / "out.bin"
    src.write_bytes(b"hello world")
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    prefix, header_bytes, _ = _parse_raw_envelope(enc.read_bytes())
    tampered.write_bytes(prefix + header_bytes + struct.pack(">I", 0x7FFFFFFF) + b"\x00" * 32)
    with pytest.raises(DecryptionError, match="invalid frame length"):
        cipher.decrypt_file(tampered, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


def test_inspect_envelope_and_detection(tmp_path: Path) -> None:
    cipher = StreamingAeadCipher(chunk_size=TEST_CHUNK_SIZE, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "backup.zip"
    enc = tmp_path / "backup.zip.enc"
    payload = os.urandom(12345)
    src.write_bytes(payload)

    assert not is_encrypted_envelope(src)
    assert not is_encrypted_envelope(tmp_path / "missing.enc")

    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)
    assert is_encrypted_envelope(enc)

    meta = inspect_envelope(enc)
    assert meta["v"] == 1
    assert meta["scheme"] == SCHEME_ID
    assert meta["kdf"] == "scrypt"
    assert meta["n"] == FAST_SCRYPT_N
    assert meta["r"] == 8
    assert meta["p"] == 1
    assert meta["chunk_size"] == TEST_CHUNK_SIZE
    assert meta["orig_name"] == "backup.zip"
    assert meta["orig_size"] == 12345
    assert meta["orig_sha256"] == _sha256_bytes(payload)
    assert meta["encrypted_size"] == enc.stat().st_size
    assert "passphrase" not in json.dumps(meta).lower()

    with pytest.raises(EnvelopeFormatError):
        inspect_envelope(src)


def test_assess_passphrase_strength() -> None:
    # Rejected cases: empty, whitespace, < 8 chars
    for bad in ("", "        ", "short7!"):
        res = assess_passphrase_strength(bad)
        assert res["ok"] is False
        assert res["level"] == "rejected"
        assert res["warnings"]

    # Weak but accepted (non-blocking guidance)
    for weak in ("aaaaaaaa", "password", "12345678", "abcdefgh"):
        res = assess_passphrase_strength(weak)
        assert res["ok"] is True
        assert res["level"] == "weak"
        assert res["warnings"]

    # Fair
    fair = assess_passphrase_strength("Summer2026")
    assert fair["ok"] is True
    assert fair["level"] == "fair"
    assert fair["entropy_bits"] >= 45.0

    # Good
    good = assess_passphrase_strength("Tr0ub4dor&3!")
    assert good["ok"] is True
    assert good["level"] == "good"
    assert good["entropy_bits"] >= 65.0

    # Strong multi-word & high-entropy passphrases
    for strong_pw in ("correct-horse-battery-staple", "V@ult#2026!SafeArchive"):
        strong = assess_passphrase_strength(strong_pw)
        assert strong["ok"] is True
        assert strong["level"] == "strong"
        assert strong["entropy_bits"] >= 85.0
        assert strong["warnings"] == []


def test_standalone_decrypt_zero_dependency_and_cross_compat(tmp_path: Path) -> None:
    """Copy standalone_decrypt.py outside repo and verify full CLI compatibility."""
    repo_root = Path(__file__).resolve().parent.parent
    standalone_src = repo_root / "src" / "astrbot_deadman" / "crypto" / "standalone_decrypt.py"
    source_text = standalone_src.read_text(encoding="utf-8")
    assert "astrbot_deadman" not in source_text

    # Copy script verbatim into an isolated directory with no PYTHONPATH
    isolated_dir = tmp_path / "recipient_box"
    isolated_dir.mkdir()
    copied_script = isolated_dir / "decrypt_archive.py"
    shutil.copy2(standalone_src, copied_script)

    # Encrypt a multi-chunk archive via StreamingAeadCipher
    cipher = StreamingAeadCipher(chunk_size=TEST_CHUNK_SIZE, scrypt_n=FAST_SCRYPT_N)
    orig = tmp_path / "continuity-backup.zip"
    payload = os.urandom(TEST_CHUNK_SIZE * 5 + 999)
    orig.write_bytes(payload)
    enc = isolated_dir / "continuity-backup.zip.enc"
    cipher.encrypt_file(orig, enc, TEST_PASSPHRASE)

    clean_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}

    # 1. --inspect succeeds without passphrase and outputs valid JSON
    proc_inspect = subprocess.run(
        [sys.executable, str(copied_script), "--inspect", str(enc)],
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_inspect.returncode == 0, proc_inspect.stderr
    inspected = json.loads(proc_inspect.stdout)
    assert inspected["orig_name"] == "continuity-backup.zip"
    assert inspected["orig_sha256"] == _sha256_bytes(payload)

    # 2. Verify CLI rejects passphrase-on-command-line flag (zero argv exposure)
    proc_bad_flag = subprocess.run(
        [sys.executable, str(copied_script), "--passphrase", "secret", str(enc)],
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad_flag.returncode != 0

    # 3. Wrong passphrase via stdin fails cleanly and creates no output file
    default_out = isolated_dir / "continuity-backup.zip"
    proc_wrong = subprocess.run(
        [sys.executable, str(copied_script), str(enc)],
        input="wrong-passphrase\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_wrong.returncode != 0
    assert not default_out.exists()
    _assert_no_tmp_files(isolated_dir)

    # 4. Correct passphrase via stdin decrypts to default output path (strips .enc)
    proc_ok = subprocess.run(
        [sys.executable, str(copied_script), str(enc)],
        input=f"{TEST_PASSPHRASE}\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_ok.returncode == 0, proc_ok.stderr
    assert default_out.is_file()
    assert default_out.read_bytes() == payload
    _assert_no_tmp_files(isolated_dir)

    # 5. Refuses to overwrite existing output unless --force is given
    proc_no_force = subprocess.run(
        [sys.executable, str(copied_script), str(enc)],
        input=f"{TEST_PASSPHRASE}\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_no_force.returncode != 0

    proc_force = subprocess.run(
        [sys.executable, str(copied_script), "--force", str(enc)],
        input=f"{TEST_PASSPHRASE}\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_force.returncode == 0, proc_force.stderr
    assert default_out.read_bytes() == payload

    explicit_out = isolated_dir / "recovered-explicit.zip"
    proc_explicit = subprocess.run(
        [sys.executable, str(copied_script), str(enc), "-o", str(explicit_out)],
        input=f"{TEST_PASSPHRASE}\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_explicit.returncode == 0, proc_explicit.stderr
    assert explicit_out.read_bytes() == payload

    # 6. Empty file cross-compatibility via standalone_decrypt.py
    empty_src = tmp_path / "empty.zip"
    empty_src.write_bytes(b"")
    empty_enc = isolated_dir / "empty.zip.enc"
    cipher.encrypt_file(empty_src, empty_enc, TEST_PASSPHRASE)
    proc_empty = subprocess.run(
        [sys.executable, str(copied_script), str(empty_enc)],
        input=f"{TEST_PASSPHRASE}\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_empty.returncode == 0, proc_empty.stderr
    assert (isolated_dir / "empty.zip").read_bytes() == b""

    # 7. Tampered archive fails cleanly via standalone_decrypt.py
    tampered_enc = isolated_dir / "tampered.zip.enc"
    raw_enc = bytearray(enc.read_bytes())
    raw_enc[-10] ^= 0xFF
    tampered_enc.write_bytes(bytes(raw_enc))
    tampered_out = isolated_dir / "tampered.zip"

    proc_tampered = subprocess.run(
        [sys.executable, str(copied_script), str(tampered_enc)],
        input=f"{TEST_PASSPHRASE}\n",
        cwd=str(isolated_dir),
        env=clean_env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_tampered.returncode != 0
    assert not tampered_out.exists()
    _assert_no_tmp_files(isolated_dir)


@pytest.mark.parametrize(
    "mutation",
    [
        {"v": 2},
        {"scheme": "unknown-scheme"},
        {"kdf": "pbkdf2"},
        {"n": 1 << 25},
        {"n": 12345},
        {"r": 999},
        {"p": 0},
        {"chunk_size": 10},
        {"salt_b64": "!!!not-base64!!!"},
        {"salt_b64": "YWJj"},  # too short (3 bytes)
        {"base_nonce_b64": "YWJj"},  # wrong nonce length
        {"orig_size": -1},
        {"orig_sha256": "not-a-sha256"},
    ],
)
def test_malformed_header_fields_rejected(tmp_path: Path, mutation: dict) -> None:
    cipher = StreamingAeadCipher(chunk_size=1024, scrypt_n=FAST_SCRYPT_N)
    src = tmp_path / "good.bin"
    enc = tmp_path / "good.bin.enc"
    bad = tmp_path / "bad_header.enc"
    dst = tmp_path / "out.bin"
    src.write_bytes(b"payload")
    cipher.encrypt_file(src, enc, TEST_PASSPHRASE)

    _, header_bytes, frames = _parse_raw_envelope(enc.read_bytes())
    header = json.loads(header_bytes.decode("utf-8"))
    header.update(mutation)
    new_header = json.dumps(header, separators=(",", ":")).encode("utf-8")
    bad.write_bytes(MAGIC + struct.pack(">I", len(new_header)) + new_header + b"".join(frames))

    with pytest.raises(EnvelopeFormatError):
        inspect_envelope(bad)
    with pytest.raises(DecryptionError):
        cipher.decrypt_file(bad, dst, TEST_PASSPHRASE)
    assert not dst.exists()
    _assert_no_tmp_files(tmp_path)


def test_standalone_default_output_blocks_header_path_traversal(tmp_path: Path) -> None:
    from astrbot_deadman.crypto import standalone_decrypt

    src = tmp_path / "mystery_vault.dat"
    out = standalone_decrypt._safe_default_output(
        src, {"orig_name": "../../etc/cron.d/pwned.zip"}
    )
    assert out.parent == tmp_path
    assert out.name == "pwned.zip"

    out_win = standalone_decrypt._safe_default_output(
        src, {"orig_name": "C:\\Windows\\System32\\evil.exe"}
    )
    assert out_win.parent == tmp_path
    assert out_win.name == "evil.exe"

