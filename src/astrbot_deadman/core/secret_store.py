"""Cross-platform secret storage backends and log scrubbing helpers.

Provides read-only runtime secret sources (environment variables, Docker secrets),
OS-native credential vaults (Windows DPAPI, macOS Keychain), a cross-platform
encrypted local file fallback (AES-256-GCM with stdlib PBKDF2+HMAC fallback),
and a priority-chained facade (`ChainedSecretStore`).
"""

from __future__ import annotations

import base64
import getpass
import hashlib
import hmac
import json
import logging
import os
import platform as platform_mod
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple, Union

from astrbot_deadman.core.interfaces import SecretStore

logger = logging.getLogger(__name__)

_KEY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")

DEFAULT_ENV_PREFIX = "ASTRBOT_DEADMAN_SECRET_"
DEFAULT_MASTER_KEY_ENV = "ASTRBOT_DEADMAN_MASTER_KEY"
DEFAULT_KEY_ENV_MAP: Mapping[str, Tuple[str, ...]] = {
    "github_pat": ("ASTRBOT_DEADMAN_GITHUB_TOKEN",),
    "archive_passphrase": ("ASTRBOT_DEADMAN_ARCHIVE_PASSPHRASE",),
    "smtp_password": ("ASTRBOT_DEADMAN_SMTP_PASSWORD",),
    "console_auth_token": ("ASTRBOT_DEADMAN_CONSOLE_AUTH_TOKEN",),
    "webhook_keepalive_token": ("ASTRBOT_DEADMAN_WEBHOOK_KEEPALIVE_TOKEN",),
    "astrbot_openapi_key": ("ASTRBOT_DEADMAN_OPENAPI_KEY",),
}

_ALG_AES_GCM = "aes-256-gcm"
_ALG_STDLIB_FALLBACK = "pbkdf2-hmac-sha256-xor-fallback"
_DEFAULT_PBKDF2_ITERATIONS = 200_000
_MAX_PBKDF2_ITERATIONS = 2_000_000
_MASTER_KEY_LOCK = threading.Lock()


class SecretStoreError(RuntimeError):
    """Raised when a secret store operation fails."""


class ReadOnlySecretStoreError(SecretStoreError, PermissionError):
    """Raised when attempting to write or delete on a read-only secret store."""


def _validate_key(key: str) -> str:
    """Validate secret key names to prevent path traversal or unsafe identifiers."""
    if not isinstance(key, str) or not key:
        raise ValueError("Secret key must be a non-empty string.")
    if ".." in key or not _KEY_RE.match(key):
        raise ValueError(
            f"Invalid secret key {key!r}: must match {_KEY_RE.pattern} and contain no '..'."
        )
    return key


def _validate_secret_value(value: str) -> str:
    if not isinstance(value, str):
        raise TypeError("Secret value must be a string.")
    if value == "":
        raise ValueError("Secret value must not be empty; use delete() to remove a secret.")
    return value


def scrub_secret(text: str, *secrets: Optional[str], placeholder: str = "[REDACTED]") -> str:
    """Replace all occurrences of provided secret values in text with a safe placeholder.

    Secrets are matched longest-first and also scrubbed in URL-encoded form when
    long enough (>= 6 chars) so tokens embedded in URLs cannot leak into logs or errors.
    """
    if not isinstance(text, str):
        text = str(text)
    if not text or not secrets:
        return text

    candidates: List[str] = []
    seen = set()
    for raw in secrets:
        if not raw:
            continue
        if not isinstance(raw, str):
            raw = str(raw)
        variants = [raw]
        stripped = raw.strip()
        if stripped and stripped != raw and len(stripped) >= 4:
            variants.append(stripped)
        if len(raw) >= 6:
            encoded = urllib.parse.quote(raw, safe="")
            if encoded and encoded != raw:
                variants.append(encoded)
        for item in variants:
            if item and item not in seen:
                seen.add(item)
                candidates.append(item)

    if not candidates:
        return text

    # Longest-first avoids partial masking when one secret is a substring of another.
    candidates.sort(key=len, reverse=True)
    result = text
    for secret in candidates:
        if secret in result:
            result = result.replace(secret, placeholder)
    return result


_POSIX_CHMOD_ENABLED = os.name != "nt"


def _chmod_owner_only(path: Path, is_dir: bool = False) -> None:
    """Enforce owner-only permissions (0o600 for files, 0o700 for directories) on POSIX."""
    if not _POSIX_CHMOD_ENABLED:
        return
    try:
        os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        logger.debug("Could not chmod %s", path)


def _atomic_write_text(path: Path, content: str, owner_only: bool = True) -> None:
    """Atomically write UTF-8 text (without BOM) using temp file + fsync + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if owner_only:
        _chmod_owner_only(path.parent, is_dir=True)

    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            newline="\n",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as fh:
            tmp_path = Path(fh.name)
            if owner_only:
                _chmod_owner_only(tmp_path, is_dir=False)
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())

        if owner_only:
            _chmod_owner_only(tmp_path, is_dir=False)

        last_exc: Optional[OSError] = None
        for attempt in range(4):
            try:
                os.replace(tmp_path, path)
                last_exc = None
                break
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.015 * (attempt + 1))
        if last_exc is not None:
            raise last_exc
        if owner_only:
            _chmod_owner_only(path, is_dir=False)
    except Exception:
        if tmp_path is not None:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
        raise


def _has_cryptography() -> bool:
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: F401

        return True
    except Exception:
        return False


class EnvSecretStore(SecretStore):
    """Read-only secret store reading credentials from environment variables."""

    def __init__(
        self,
        key_to_env: Optional[Mapping[str, Union[str, Sequence[str]]]] = None,
        *,
        prefix: str = DEFAULT_ENV_PREFIX,
        environ: Optional[Mapping[str, str]] = None,
        include_default_map: bool = True,
    ) -> None:
        self._prefix = prefix
        self._environ = environ
        merged: Dict[str, Tuple[str, ...]] = {}
        if include_default_map:
            for k, v in DEFAULT_KEY_ENV_MAP.items():
                merged[k] = tuple(v)
        if key_to_env:
            for k, v in key_to_env.items():
                if isinstance(v, str):
                    merged[k] = (v,)
                else:
                    merged[k] = tuple(str(item) for item in v if str(item))
        self._key_to_env = merged

    @property
    def name(self) -> str:
        return "env"

    @property
    def writable(self) -> bool:
        return False

    def available(self) -> bool:
        return True

    def _candidate_env_names(self, key: str) -> List[str]:
        names: List[str] = []
        if key in self._key_to_env:
            for env_name in self._key_to_env[key]:
                if env_name not in names:
                    names.append(env_name)
        if self._prefix:
            normalized = re.sub(r"[^A-Za-z0-9]+", "_", key).upper().strip("_")
            prefixed = f"{self._prefix}{normalized}"
            if prefixed not in names:
                names.append(prefixed)
        return names

    def get(self, key: str) -> Optional[str]:
        validated = _validate_key(key)
        env = self._environ if self._environ is not None else os.environ
        for env_name in self._candidate_env_names(validated):
            val = env.get(env_name)
            if val is not None:
                cleaned = val.rstrip("\r\n")
                if cleaned.strip():
                    return cleaned
        return None

    def set(self, key: str, value: str) -> None:
        _validate_key(key)
        raise ReadOnlySecretStoreError("EnvSecretStore is read-only.")

    def delete(self, key: str) -> None:
        _validate_key(key)
        raise ReadOnlySecretStoreError("EnvSecretStore is read-only.")

    def exists(self, key: str) -> bool:
        return self.get(key) is not None


class DockerSecretStore(SecretStore):
    """Read-only secret store backed by Docker/Kubernetes mounted secret files."""

    def __init__(
        self,
        secrets_dir: Union[str, Path] = "/run/secrets",
        key_to_filename: Optional[Mapping[str, str]] = None,
    ) -> None:
        self._secrets_dir = Path(secrets_dir)
        self._key_to_filename: Dict[str, str] = dict(key_to_filename or {})

    @property
    def name(self) -> str:
        return "docker_secret"

    @property
    def writable(self) -> bool:
        return False

    @property
    def secrets_dir(self) -> Path:
        return self._secrets_dir

    def available(self) -> bool:
        try:
            return self._secrets_dir.is_dir()
        except OSError:
            return False

    def _resolve_secret_file(self, key: str) -> Optional[Path]:
        validated = _validate_key(key)
        filename = self._key_to_filename.get(validated, validated)
        _validate_key(filename)
        if not self.available():
            return None
        base = self._secrets_dir.resolve()
        candidate = (base / filename).resolve()
        try:
            candidate.relative_to(base)
        except ValueError as exc:
            raise SecretStoreError("Docker secret path escaped configured directory.") from exc
        return candidate

    def get(self, key: str) -> Optional[str]:
        candidate = self._resolve_secret_file(key)
        if candidate is None or not candidate.is_file():
            return None
        try:
            raw = candidate.read_text(encoding="utf-8")
        except OSError as exc:
            raise SecretStoreError(f"Failed reading Docker secret '{key}': {exc}") from exc
        cleaned = raw.rstrip("\r\n")
        return cleaned if cleaned.strip() else None

    def set(self, key: str, value: str) -> None:
        _validate_key(key)
        raise ReadOnlySecretStoreError("DockerSecretStore is read-only.")

    def delete(self, key: str) -> None:
        _validate_key(key)
        raise ReadOnlySecretStoreError("DockerSecretStore is read-only.")

    def exists(self, key: str) -> bool:
        try:
            return self.get(key) is not None
        except SecretStoreError:
            return False


class WindowsDpapiSecretStore(SecretStore):
    """Windows-only DPAPI secret store saving base64-encoded blobs in `<secrets_dir>/<key>.dpapi`.

    Win32 APIs are imported lazily only on Windows so non-Windows platforms never fail on import.
    """

    def __init__(
        self,
        secrets_dir: Union[str, Path],
        *,
        entropy: Optional[bytes] = None,
        platform_override: Optional[str] = None,
    ) -> None:
        self._secrets_dir = Path(secrets_dir)
        self._entropy = entropy
        self._platform_override = platform_override

    @property
    def name(self) -> str:
        return "windows_dpapi"

    @property
    def writable(self) -> bool:
        return True

    @property
    def secrets_dir(self) -> Path:
        return self._secrets_dir

    def _is_windows(self) -> bool:
        plat = self._platform_override if self._platform_override is not None else sys.platform
        return plat == "win32"

    def available(self) -> bool:
        if not self._is_windows():
            return False
        try:
            import ctypes

            windll_cls = getattr(ctypes, "WinDLL", None)
            if windll_cls is None:
                return False
            crypt32 = windll_cls("crypt32", use_last_error=True)
            kernel32 = windll_cls("kernel32", use_last_error=True)
            _ = crypt32.CryptProtectData
            _ = crypt32.CryptUnprotectData
            _ = kernel32.LocalFree
            return True
        except Exception:
            return False

    def _secret_path(self, key: str) -> Path:
        validated = _validate_key(key)
        return self._secrets_dir / f"{validated}.dpapi"

    def _dpapi_protect(self, plaintext: bytes) -> bytes:
        import ctypes

        class _DataBlob(ctypes.Structure):
            _fields_ = [
                ("cbData", ctypes.c_uint32),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
            ]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        crypt32.CryptProtectData.argtypes = [
            ctypes.POINTER(_DataBlob),
            ctypes.c_wchar_p,
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptProtectData.restype = ctypes.c_int

        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        in_buf = ctypes.create_string_buffer(plaintext, max(len(plaintext), 1))
        in_blob = _DataBlob(
            len(plaintext),
            ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_ubyte)),
        )

        entropy_buf = None
        entropy_ptr = None
        if self._entropy:
            entropy_buf = ctypes.create_string_buffer(self._entropy, len(self._entropy))
            entropy_blob = _DataBlob(
                len(self._entropy),
                ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_ubyte)),
            )
            entropy_ptr = ctypes.byref(entropy_blob)

        out_blob = _DataBlob()
        cryptprotect_ui_forbidden = 0x01
        ok = crypt32.CryptProtectData(
            ctypes.byref(in_blob),
            "astrbot-deadman",
            entropy_ptr,
            None,
            None,
            cryptprotect_ui_forbidden,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise SecretStoreError(f"Windows DPAPI CryptProtectData failed (error={err}).")

        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                kernel32.LocalFree(out_blob.pbData)

    def _dpapi_unprotect(self, ciphertext: bytes) -> bytes:
        import ctypes

        class _DataBlob(ctypes.Structure):
            _fields_ = [
                ("cbData", ctypes.c_uint32),
                ("pbData", ctypes.POINTER(ctypes.c_ubyte)),
            ]

        crypt32 = ctypes.WinDLL("crypt32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        crypt32.CryptUnprotectData.argtypes = [
            ctypes.POINTER(_DataBlob),
            ctypes.POINTER(ctypes.c_wchar_p),
            ctypes.POINTER(_DataBlob),
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(_DataBlob),
        ]
        crypt32.CryptUnprotectData.restype = ctypes.c_int

        kernel32.LocalFree.argtypes = [ctypes.c_void_p]
        kernel32.LocalFree.restype = ctypes.c_void_p

        in_buf = ctypes.create_string_buffer(ciphertext, max(len(ciphertext), 1))
        in_blob = _DataBlob(
            len(ciphertext),
            ctypes.cast(in_buf, ctypes.POINTER(ctypes.c_ubyte)),
        )

        entropy_buf = None
        entropy_ptr = None
        if self._entropy:
            entropy_buf = ctypes.create_string_buffer(self._entropy, len(self._entropy))
            entropy_blob = _DataBlob(
                len(self._entropy),
                ctypes.cast(entropy_buf, ctypes.POINTER(ctypes.c_ubyte)),
            )
            entropy_ptr = ctypes.byref(entropy_blob)

        out_blob = _DataBlob()
        cryptprotect_ui_forbidden = 0x01
        ok = crypt32.CryptUnprotectData(
            ctypes.byref(in_blob),
            None,
            entropy_ptr,
            None,
            None,
            cryptprotect_ui_forbidden,
            ctypes.byref(out_blob),
        )
        if not ok:
            err = ctypes.get_last_error()
            raise SecretStoreError(f"Windows DPAPI CryptUnprotectData failed (error={err}).")

        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            if out_blob.pbData:
                kernel32.LocalFree(out_blob.pbData)

    def get(self, key: str) -> Optional[str]:
        path = self._secret_path(key)
        if not self.available():
            return None
        if not path.is_file():
            return None
        try:
            encoded = path.read_text(encoding="utf-8").strip()
            if not encoded:
                return None
            raw_blob = base64.b64decode(encoded.encode("ascii"), validate=True)
            plaintext = self._dpapi_unprotect(raw_blob).decode("utf-8")
            return plaintext if plaintext else None
        except SecretStoreError:
            raise
        except Exception as exc:
            raise SecretStoreError(f"Failed to read DPAPI secret '{key}': {exc}") from exc

    def set(self, key: str, value: str) -> None:
        validated_value = _validate_secret_value(value)
        path = self._secret_path(key)
        if not self.available():
            raise SecretStoreError("Windows DPAPI secret store is not available on this platform.")
        try:
            protected = self._dpapi_protect(validated_value.encode("utf-8"))
            encoded = base64.b64encode(protected).decode("ascii") + "\n"
            _atomic_write_text(path, encoded, owner_only=False)
        except SecretStoreError:
            raise
        except Exception as exc:
            safe_msg = scrub_secret(str(exc), validated_value)
            raise SecretStoreError(f"Failed to store DPAPI secret '{key}': {safe_msg}") from exc

    def delete(self, key: str) -> None:
        path = self._secret_path(key)
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise SecretStoreError(f"Failed to delete DPAPI secret '{key}': {exc}") from exc

    def exists(self, key: str) -> bool:
        if not self.available():
            return False
        try:
            return self.get(key) is not None
        except SecretStoreError:
            return False


class MacOSKeychainSecretStore(SecretStore):
    """macOS Keychain secret store wrapping the built-in `security` CLI."""

    def __init__(
        self,
        *,
        service: str = "astrbot-deadman",
        account_prefix: str = "",
        platform_override: Optional[str] = None,
        runner: Optional[Callable[..., subprocess.CompletedProcess[str]]] = None,
        security_bin: Optional[str] = None,
    ) -> None:
        self._service = service
        self._account_prefix = account_prefix
        self._platform_override = platform_override
        self._runner = runner
        self._security_bin = security_bin

    @property
    def name(self) -> str:
        return "macos_keychain"

    @property
    def writable(self) -> bool:
        return True

    def _is_macos(self) -> bool:
        plat = self._platform_override if self._platform_override is not None else sys.platform
        return plat == "darwin"

    def _resolve_binary(self) -> Optional[str]:
        if self._security_bin:
            return self._security_bin
        if self._runner is not None:
            return "security"
        return shutil.which("security")

    def available(self) -> bool:
        return self._is_macos() and self._resolve_binary() is not None

    def _account_for(self, key: str) -> str:
        validated = _validate_key(key)
        return f"{self._account_prefix}{validated}"

    @staticmethod
    def _escape_interactive_arg(value: str) -> str:
        """Escape an argument for macOS `security -i` interactive stdin commands."""
        escaped = value.replace("\\", "\\\\").replace('"', '\\"')
        return f'"{escaped}"'

    def _run(
        self, args: List[str], *, input_text: Optional[str] = None
    ) -> subprocess.CompletedProcess[str]:
        runner = self._runner or subprocess.run
        kwargs: Dict[str, object] = {
            "capture_output": True,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
            "timeout": 10,
            "check": False,
        }
        if input_text is not None:
            kwargs["input"] = input_text
        return runner(args, **kwargs)

    def get(self, key: str) -> Optional[str]:
        account = self._account_for(key)
        if not self.available():
            return None
        binary = self._resolve_binary()
        assert binary is not None
        proc = self._run(
            [binary, "find-generic-password", "-s", self._service, "-a", account, "-w"]
        )
        if proc.returncode == 0:
            val = proc.stdout.rstrip("\r\n")
            return val if val else None
        # macOS errSecItemNotFound == 44
        if proc.returncode == 44 or "could not be found" in (proc.stderr or "").lower():
            return None
        raise SecretStoreError(
            f"macOS Keychain lookup failed for '{key}' (exit={proc.returncode}): "
            f"{(proc.stderr or '').strip()}"
        )

    def set(self, key: str, value: str) -> None:
        validated_value = _validate_secret_value(value)
        account = self._account_for(key)
        if any(ch in self._service for ch in ("\r", "\n", "\x00")):
            raise ValueError("macOS Keychain service name must not contain CR, LF, or NUL.")
        if not self.available():
            raise SecretStoreError("macOS Keychain secret store is not available on this platform.")
        binary = self._resolve_binary()
        assert binary is not None
        # Feed `add-generic-password` over `security -i` stdin so the secret never
        # appears in process argv (`ps`). Use hex `-X` if the secret contains CR/LF/NUL.
        hex_value: Optional[str] = None
        if any(ch in validated_value for ch in ("\r", "\n", "\x00")):
            hex_value = validated_value.encode("utf-8").hex()
            pw_clause = f"-X {hex_value}"
        else:
            pw_clause = f"-w {self._escape_interactive_arg(validated_value)}"
        stdin_cmd = (
            "add-generic-password -U "
            f"-s {self._escape_interactive_arg(self._service)} "
            f"-a {self._escape_interactive_arg(account)} "
            f"{pw_clause}\n"
        )
        proc = self._run([binary, "-i"], input_text=stdin_cmd)
        if proc.returncode != 0:
            safe_err = scrub_secret((proc.stderr or "").strip(), validated_value, hex_value)
            raise SecretStoreError(
                f"macOS Keychain write failed for '{key}' (exit={proc.returncode}): {safe_err}"
            )

    def delete(self, key: str) -> None:
        account = self._account_for(key)
        if not self.available():
            return
        binary = self._resolve_binary()
        assert binary is not None
        proc = self._run(
            [binary, "delete-generic-password", "-s", self._service, "-a", account]
        )
        if proc.returncode in (0, 44) or "could not be found" in (proc.stderr or "").lower():
            return
        raise SecretStoreError(
            f"macOS Keychain delete failed for '{key}' (exit={proc.returncode}): "
            f"{(proc.stderr or '').strip()}"
        )

    def exists(self, key: str) -> bool:
        if not self.available():
            return False
        try:
            return self.get(key) is not None
        except SecretStoreError:
            return False


class EncryptedFileSecretStore(SecretStore):
    """Cross-platform encrypted file store (`<secrets_dir>/<key>.sec`, 0o600 permissions).

    Uses AES-256-GCM via `cryptography` when installed, with a clearly marked
    stdlib PBKDF2-HMAC-SHA256 + CTR-XOR + Encrypt-then-MAC fallback when `cryptography`
    is unavailable.
    """

    def __init__(
        self,
        secrets_dir: Union[str, Path],
        *,
        master_key: Optional[str] = None,
        master_key_env: str = DEFAULT_MASTER_KEY_ENV,
        environ: Optional[Mapping[str, str]] = None,
        iterations: int = _DEFAULT_PBKDF2_ITERATIONS,
        prefer_cryptography: bool = True,
    ) -> None:
        self._secrets_dir = Path(secrets_dir)
        self._master_key = master_key
        self._master_key_env = master_key_env
        self._environ = environ
        self._iterations = min(_MAX_PBKDF2_ITERATIONS, max(10_000, int(iterations)))
        self._prefer_cryptography = prefer_cryptography
        self._warned_fallback = False

    @property
    def name(self) -> str:
        return "encrypted_file"

    @property
    def writable(self) -> bool:
        return True

    @property
    def secrets_dir(self) -> Path:
        return self._secrets_dir

    @property
    def uses_cryptography(self) -> bool:
        return self._prefer_cryptography and _has_cryptography()

    def available(self) -> bool:
        return True

    def _secret_path(self, key: str) -> Path:
        validated = _validate_key(key)
        return self._secrets_dir / f"{validated}.sec"

    def _keyfile_path(self) -> Path:
        return self._secrets_dir / ".master.key"

    @staticmethod
    def _is_container_env(environ: Optional[Mapping[str, str]] = None) -> bool:
        env = environ if environ is not None else os.environ
        if str(env.get("CONTAINER", "") or "").strip():
            return True
        try:
            return Path("/.dockerenv").exists()
        except OSError:
            return False

    @classmethod
    def _machine_fingerprint(
        cls, *, environ: Optional[Mapping[str, str]] = None
    ) -> bytes:
        parts: List[str] = []
        for candidate in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
            try:
                if candidate.is_file():
                    mid = candidate.read_text(encoding="utf-8", errors="ignore").strip()
                    if mid:
                        parts.append(f"mid:{mid}")
                        break
            except OSError:
                continue
        if not cls._is_container_env(environ):
            parts.append(f"node:{platform_mod.node() or socket.gethostname()}")
        try:
            parts.append(f"user:{getpass.getuser()}")
        except Exception:
            parts.append(f"uid:{getattr(os, 'getuid', lambda: 0)()}")
        parts.append(f"sys:{sys.platform}")
        return hashlib.sha256("|".join(parts).encode("utf-8")).digest()

    @staticmethod
    def _read_keyfile_bytes(keyfile: Path) -> bytes:
        last_exc: Optional[Exception] = None
        for attempt in range(4):
            try:
                raw_hex = keyfile.read_text(encoding="utf-8").strip()
                if not raw_hex and attempt < 3:
                    time.sleep(0.02)
                    continue
                key_bytes = bytes.fromhex(raw_hex)
                if not key_bytes:
                    raise ValueError("empty master keyfile")
                return key_bytes
            except Exception as exc:
                last_exc = exc
                if attempt < 3:
                    time.sleep(0.02)
        raise SecretStoreError(f"Corrupted local master keyfile: {last_exc}") from last_exc

    def _load_or_create_master_material(self, create_keyfile: bool) -> Optional[bytes]:
        if self._master_key:
            return b"explicit:" + self._master_key.encode("utf-8")

        env = self._environ if self._environ is not None else os.environ
        if self._master_key_env:
            env_val = env.get(self._master_key_env, "")
            if env_val.strip():
                return b"env:" + env_val.strip().encode("utf-8")

        keyfile = self._keyfile_path()
        with _MASTER_KEY_LOCK:
            if keyfile.is_file():
                key_bytes = self._read_keyfile_bytes(keyfile)
            elif create_keyfile:
                keyfile.parent.mkdir(parents=True, exist_ok=True)
                _chmod_owner_only(keyfile.parent, is_dir=True)
                new_key_bytes = os.urandom(32)
                flags = os.O_CREAT | os.O_EXCL | os.O_WRONLY
                if hasattr(os, "O_BINARY"):
                    flags |= os.O_BINARY
                try:
                    fd = os.open(str(keyfile), flags, 0o600)
                except FileExistsError:
                    key_bytes = self._read_keyfile_bytes(keyfile)
                else:
                    try:
                        with os.fdopen(fd, "wb") as fh:
                            fh.write((new_key_bytes.hex() + "\n").encode("ascii"))
                            fh.flush()
                            os.fsync(fh.fileno())
                        _chmod_owner_only(keyfile, is_dir=False)
                        key_bytes = new_key_bytes
                    except BaseException:
                        try:
                            keyfile.unlink(missing_ok=True)
                        except OSError:
                            pass
                        raise
            else:
                return None

        return b"local:" + key_bytes + b":" + self._machine_fingerprint(environ=self._environ)

    @staticmethod
    def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
        out = bytearray(len(data))
        offset = 0
        counter = 0
        while offset < len(data):
            block = hmac.new(
                enc_key,
                nonce + struct.pack(">I", counter),
                hashlib.sha256,
            ).digest()
            take = min(len(block), len(data) - offset)
            for idx in range(take):
                out[offset + idx] = data[offset + idx] ^ block[idx]
            offset += take
            counter += 1
        return bytes(out)

    def _encrypt_payload(
        self,
        key: str,
        plaintext: bytes,
        master_material: bytes,
    ) -> Dict[str, object]:
        salt = os.urandom(16)
        aad = key.encode("utf-8")

        if self.uses_cryptography:
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            dk = hashlib.pbkdf2_hmac(
                "sha256",
                master_material,
                salt,
                self._iterations,
                dklen=32,
            )
            nonce = os.urandom(12)
            ct = AESGCM(dk).encrypt(nonce, plaintext, aad)
            return {
                "version": 1,
                "alg": _ALG_AES_GCM,
                "kdf": "pbkdf2-hmac-sha256",
                "iterations": self._iterations,
                "salt": base64.b64encode(salt).decode("ascii"),
                "nonce": base64.b64encode(nonce).decode("ascii"),
                "ciphertext": base64.b64encode(ct).decode("ascii"),
            }

        if not self._warned_fallback:
            logger.warning(
                "cryptography package not active; using stdlib PBKDF2-HMAC-SHA256 fallback cipher "
                "for EncryptedFileSecretStore."
            )
            self._warned_fallback = True

        dk = hashlib.pbkdf2_hmac(
            "sha256",
            master_material,
            salt,
            self._iterations,
            dklen=64,
        )
        enc_key, mac_key = dk[:32], dk[32:]
        nonce = os.urandom(16)
        ct = self._xor_keystream(enc_key, nonce, plaintext)
        tag = hmac.new(
            mac_key,
            b"v1|" + aad + b"|" + salt + nonce + ct,
            hashlib.sha256,
        ).digest()
        return {
            "version": 1,
            "alg": _ALG_STDLIB_FALLBACK,
            "kdf": "pbkdf2-hmac-sha256",
            "iterations": self._iterations,
            "salt": base64.b64encode(salt).decode("ascii"),
            "nonce": base64.b64encode(nonce).decode("ascii"),
            "ciphertext": base64.b64encode(ct).decode("ascii"),
            "tag": base64.b64encode(tag).decode("ascii"),
        }

    def _decrypt_payload(
        self,
        key: str,
        payload: Mapping[str, object],
        master_material: bytes,
    ) -> bytes:
        alg = str(payload.get("alg", ""))
        raw_iterations = payload.get("iterations", self._iterations)
        if isinstance(raw_iterations, bool):
            raise SecretStoreError("Invalid KDF iteration count in secret file.")
        iterations = int(raw_iterations)  # type: ignore[arg-type]
        if iterations < 1 or iterations > _MAX_PBKDF2_ITERATIONS:
            raise SecretStoreError(
                f"Invalid KDF iteration count in secret file "
                f"({iterations}; allowed 1..{_MAX_PBKDF2_ITERATIONS})."
            )
        salt = base64.b64decode(str(payload["salt"]).encode("ascii"), validate=True)
        nonce = base64.b64decode(str(payload["nonce"]).encode("ascii"), validate=True)
        ct = base64.b64decode(str(payload["ciphertext"]).encode("ascii"), validate=True)
        aad = key.encode("utf-8")

        if alg == _ALG_AES_GCM:
            if not _has_cryptography():
                raise SecretStoreError(
                    "Encrypted secret uses AES-256-GCM and requires the 'cryptography' package."
                )
            from cryptography.hazmat.primitives.ciphers.aead import AESGCM

            dk = hashlib.pbkdf2_hmac("sha256", master_material, salt, iterations, dklen=32)
            try:
                return AESGCM(dk).decrypt(nonce, ct, aad)
            except Exception as exc:
                raise SecretStoreError(
                    f"Failed to authenticate/decrypt secret '{key}' (wrong master key or tampered)."
                ) from exc

        if alg == _ALG_STDLIB_FALLBACK:
            tag = base64.b64decode(str(payload["tag"]).encode("ascii"), validate=True)
            dk = hashlib.pbkdf2_hmac("sha256", master_material, salt, iterations, dklen=64)
            enc_key, mac_key = dk[:32], dk[32:]
            expected_tag = hmac.new(
                mac_key,
                b"v1|" + aad + b"|" + salt + nonce + ct,
                hashlib.sha256,
            ).digest()
            if not hmac.compare_digest(expected_tag, tag):
                raise SecretStoreError(
                    f"Failed to authenticate secret '{key}' (wrong master key or tampered)."
                )
            return self._xor_keystream(enc_key, nonce, ct)

        raise SecretStoreError(f"Unsupported secret envelope algorithm: {alg!r}")

    def get(self, key: str) -> Optional[str]:
        path = self._secret_path(key)
        if not path.is_file():
            return None
        master_material = self._load_or_create_master_material(create_keyfile=False)
        if master_material is None:
            raise SecretStoreError(
                f"Secret file '{path.name}' exists, but local master key material is missing."
            )
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(payload, dict):
                raise SecretStoreError("Secret file JSON payload must be an object.")
            plaintext = self._decrypt_payload(key, payload, master_material).decode("utf-8")
            return plaintext if plaintext else None
        except SecretStoreError:
            raise
        except Exception as exc:
            raise SecretStoreError(f"Failed to read encrypted secret '{key}': {exc}") from exc

    def set(self, key: str, value: str) -> None:
        validated_value = _validate_secret_value(value)
        path = self._secret_path(key)
        master_material = self._load_or_create_master_material(create_keyfile=True)
        assert master_material is not None
        try:
            payload = self._encrypt_payload(key, validated_value.encode("utf-8"), master_material)
            raw_json = json.dumps(payload, indent=2, sort_keys=True) + "\n"
            _atomic_write_text(path, raw_json, owner_only=True)
        except SecretStoreError:
            raise
        except Exception as exc:
            safe_msg = scrub_secret(str(exc), validated_value)
            raise SecretStoreError(
                f"Failed to store encrypted secret '{key}': {safe_msg}"
            ) from exc

    def delete(self, key: str) -> None:
        path = self._secret_path(key)
        try:
            path.unlink(missing_ok=True)
        except OSError as exc:
            raise SecretStoreError(f"Failed to delete encrypted secret '{key}': {exc}") from exc

    def exists(self, key: str) -> bool:
        try:
            return self.get(key) is not None
        except SecretStoreError:
            return False


class ChainedSecretStore(SecretStore):
    """Priority-ordered secret store facade.

    Default priority:
      Env -> DockerSecret -> OS native (DPAPI / Keychain) -> EncryptedFileSecretStore

    Reads return the highest-priority available value; writes target the highest-priority
    available writable store; deletes clear from all available writable stores.
    """

    def __init__(self, stores: Iterable[SecretStore]) -> None:
        self._stores: Tuple[SecretStore, ...] = tuple(stores)

    @property
    def name(self) -> str:
        return "chained"

    @property
    def stores(self) -> Tuple[SecretStore, ...]:
        return self._stores

    @staticmethod
    def _is_writable(store: SecretStore) -> bool:
        return bool(getattr(store, "writable", True))

    @property
    def writable_store(self) -> Optional[SecretStore]:
        for store in self._stores:
            if store.available() and self._is_writable(store):
                return store
        return None

    def available(self) -> bool:
        return any(store.available() for store in self._stores)

    def get(self, key: str) -> Optional[str]:
        _validate_key(key)
        for store in self._stores:
            if not store.available():
                continue
            try:
                value = store.get(key)
            except SecretStoreError as exc:
                logger.warning("Secret store '%s' failed reading '%s': %s", store.name, key, exc)
                continue
            if value is not None and value != "":
                return value
        return None

    def source_of(self, key: str) -> str:
        """Return the name of the highest-priority store holding key, or 'none'."""
        _validate_key(key)
        for store in self._stores:
            if not store.available():
                continue
            try:
                value = store.get(key)
            except SecretStoreError:
                continue
            if value is not None and value != "":
                return store.name
        return "none"

    def set(self, key: str, value: str) -> None:
        _validate_key(key)
        validated_value = _validate_secret_value(value)
        target = self.writable_store
        if target is None:
            raise ReadOnlySecretStoreError("No writable secret store is available in chain.")
        target.set(key, validated_value)

    def delete(self, key: str) -> None:
        _validate_key(key)
        writable_targets = [
            store for store in self._stores if store.available() and self._is_writable(store)
        ]
        if not writable_targets:
            raise ReadOnlySecretStoreError("No writable secret store is available in chain.")
        for store in writable_targets:
            store.delete(key)

    def exists(self, key: str) -> bool:
        return self.source_of(key) != "none"


def create_default_secret_store(
    secrets_dir: Union[str, Path],
    *,
    key_to_env: Optional[Mapping[str, Union[str, Sequence[str]]]] = None,
    docker_secrets_dir: Union[str, Path] = "/run/secrets",
    environ: Optional[Mapping[str, str]] = None,
    master_key: Optional[str] = None,
) -> ChainedSecretStore:
    """Create the standard cross-platform priority-chained SecretStore."""
    resolved_dir = Path(secrets_dir)
    return ChainedSecretStore(
        [
            EnvSecretStore(key_to_env=key_to_env, environ=environ),
            DockerSecretStore(secrets_dir=docker_secrets_dir),
            WindowsDpapiSecretStore(secrets_dir=resolved_dir),
            MacOSKeychainSecretStore(),
            EncryptedFileSecretStore(
                secrets_dir=resolved_dir,
                master_key=master_key,
                environ=environ,
            ),
        ]
    )


__all__ = [
    "ChainedSecretStore",
    "DEFAULT_ENV_PREFIX",
    "DEFAULT_KEY_ENV_MAP",
    "DEFAULT_MASTER_KEY_ENV",
    "DockerSecretStore",
    "EncryptedFileSecretStore",
    "EnvSecretStore",
    "MacOSKeychainSecretStore",
    "ReadOnlySecretStoreError",
    "SecretStoreError",
    "WindowsDpapiSecretStore",
    "create_default_secret_store",
    "scrub_secret",
]
