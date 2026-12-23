"""Production GitHub synchronization, proxy, PAT monitoring, atomic release & bootstrap client.

Provides cross-platform proxy resolution with strict loopback bypass, GitHub PAT
expiration header monitoring, resilient REST inspection with thread-safe 403 scope
caching, atomic upload-before-delete Release asset synchronization with streaming I/O,
and pure-API private repository bootstrap + libsodium SealedBox secret encryption.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import (
    Any,
    BinaryIO,
    Callable,
    Dict,
    List,
    Mapping,
    Optional,
    Protocol,
    Sequence,
    Set,
    Tuple,
    Union,
)

from astrbot_deadman.core.models import (
    CloudState,
    HeartbeatState,
    PatExpiryInfo,
    PatExpiryStage,
    ReleaseSyncResult,
    RemoteRepoSnapshot,
    SyncResult,
    format_utc_datetime,
    parse_utc_datetime,
    utc_now,
)

GITHUB_API_VERSION = "2022-11-28"
DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_UPLOAD_API_BASE = "https://uploads.github.com"
DEFAULT_TIMEOUT_SECONDS = 25.0
TRANSIENT_RETRY_BACKOFF_SECONDS = 0.4
STREAM_CHUNK_SIZE = 256 * 1024

LOOPBACK_HOSTS: Tuple[str, ...] = ("127.0.0.1", "localhost", "::1")
VALID_PROXY_MODES: Set[str] = {"system", "custom", "direct"}
SUPPORTED_PROXY_SCHEMES: Set[str] = {
    "http",
    "https",
    "socks5",
    "socks5h",
    "socks4",
    "socks4a",
}
SOCKS_PROXY_SCHEMES: Set[str] = {"socks5", "socks5h", "socks4", "socks4a"}

SECRET_RELEASE_TOKEN = "DEADMAN_RELEASE_TOKEN"
SECRET_CLOUD_NOTIFY = "DEADMAN_CLOUD_NOTIFY_JSON"
SECRET_POST_RELEASE = "DEADMAN_POST_RELEASE_JSON"

_REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_TIMESTAMP_TAG_RE = re.compile(r"\d{8}-\d{6}")
_ARCHIVE_SUFFIX_RE = re.compile(
    r"((?:\.tar\.gz|\.tgz|\.zip|\.7z)?(?:\.enc)?(?:\.part\d+)?)$",
    re.IGNORECASE,
)
_ARCHIVE_ASSET_NAME_RE = re.compile(
    r"(?:\.zip|\.tar\.gz|\.tgz|\.7z|\.enc|\.part\d+)$",
    re.IGNORECASE,
)
_CANONICAL_METADATA_NAMES: frozenset[str] = frozenset(
    {
        "standalone_decrypt.py",
        "decrypt_archive.py",
        "sha256sums.txt",
        "restore-guide.md",
        "audit-report.json",
    }
)

# Thread-safe cache of (repo_lower, sha256(token)[:16]) pairs known to receive HTTP 403
# on /actions/secrets so narrow Fine-Grained PATs skip redundant failing REST calls.
# Raw tokens are NEVER stored in memory inside this cache.
_PAT_NO_SECRETS_SCOPE_LOCK = threading.Lock()
_PAT_NO_SECRETS_SCOPE: Set[Tuple[str, str]] = set()


class ProxyConfigurationError(RuntimeError):
    """Raised when a configured proxy scheme or dependency is invalid/unavailable."""


class SecretEncryptionUnavailableError(RuntimeError):
    """Raised when PyNaCl SealedBox encryption is unavailable."""


@dataclass
class HttpResponse:
    """Normalized HTTP response with lowercased header keys."""

    status: int
    body: bytes
    headers: Dict[str, str]


class HttpTransport(Protocol):
    """Injectable HTTP transport protocol for zero-network unit testing."""

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Optional[Union[bytes, BinaryIO]] = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        proxy_url: str = "",
    ) -> HttpResponse: ...


TransportCallable = Callable[
    [str, str, Mapping[str, str], Optional[Union[bytes, BinaryIO]], float, str],
    HttpResponse,
]


@dataclass
class SubprocessOutcome:
    """Normalized subprocess execution result."""

    returncode: int
    stdout: str = ""
    stderr: str = ""


SubprocessRunner = Callable[
    [Sequence[str], Optional[str], Optional[Mapping[str, str]], float],
    SubprocessOutcome,
]


@dataclass
class ConnectivityResult:
    """Structured result of GitHubSyncClient.test_connectivity()."""

    ok: bool
    latency_ms: float
    proxy_used: str
    http_status: Optional[int]
    is_private: Optional[bool]
    pat_expiry: Optional[PatExpiryInfo] = None
    auth_source: str = "none"
    repo: str = ""
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "ok": self.ok,
            "latency_ms": self.latency_ms,
            "proxy_used": self.proxy_used,
            "http_status": self.http_status,
            "is_private": self.is_private,
            "pat_expiry": self.pat_expiry.to_dict() if self.pat_expiry else None,
            "auth_source": self.auth_source,
            "repo": self.repo,
            "detail": self.detail,
        }


@dataclass
class GitHubClientSettings:
    """Explicit settings for GitHubSyncClient with duck-typed config adapter."""

    repo: str = ""
    branch: str = "main"
    heartbeat_path: str = "state/heartbeat.json"
    cloud_state_path: str = "state/cloud_state.json"
    workflow_filename: str = "deadman-watch.yml"
    release_tag: str = "latest-backup"
    release_name: str = "Latest Sanitized Continuity Archive"
    token_env_var: str = "ASTRBOT_DEADMAN_GITHUB_TOKEN"
    token_secret_key: str = "github_pat"
    api_base: str = DEFAULT_API_BASE
    upload_api_base: str = DEFAULT_UPLOAD_API_BASE
    timeout_seconds: float = DEFAULT_TIMEOUT_SECONDS
    proxy_mode: str = "system"
    proxy_url: str = ""
    allow_gh_cli_fallback: bool = True

    @classmethod
    def from_config(cls, cfg: Any) -> GitHubClientSettings:
        """Build settings from a GitHubClientSettings, DeadmanConfig, github section, or dict."""
        if isinstance(cfg, cls):
            return cls(
                repo=cfg.repo,
                branch=cfg.branch,
                heartbeat_path=cfg.heartbeat_path,
                cloud_state_path=cfg.cloud_state_path,
                workflow_filename=cfg.workflow_filename,
                release_tag=cfg.release_tag,
                release_name=cfg.release_name,
                token_env_var=cfg.token_env_var,
                token_secret_key=cfg.token_secret_key,
                api_base=cfg.api_base.rstrip("/"),
                upload_api_base=cfg.upload_api_base.rstrip("/"),
                timeout_seconds=max(1.0, float(cfg.timeout_seconds)),
                proxy_mode=cfg.proxy_mode,
                proxy_url=cfg.proxy_url,
                allow_gh_cli_fallback=bool(cfg.allow_gh_cli_fallback),
            )

        src: Any = cfg
        if isinstance(cfg, Mapping):
            maybe_nested = cfg.get("github")
            if isinstance(maybe_nested, Mapping):
                src = maybe_nested
        elif hasattr(cfg, "github") and cfg.github is not None:
            src = cfg.github

        def _get(name: str, default: Any) -> Any:
            if isinstance(src, Mapping):
                val = src.get(name, default)
            else:
                val = getattr(src, name, default)
            return default if val is None else val

        api_base = str(_get("api_base", DEFAULT_API_BASE)).strip().rstrip("/") or DEFAULT_API_BASE
        upload_base_raw = str(_get("upload_api_base", "")).strip().rstrip("/")
        if upload_base_raw:
            upload_api_base = upload_base_raw
        elif api_base == DEFAULT_API_BASE:
            upload_api_base = DEFAULT_UPLOAD_API_BASE
        else:
            upload_api_base = api_base

        # Honor configured timeout strictly; never silently clamp down.
        raw_timeout = float(_get("timeout_seconds", DEFAULT_TIMEOUT_SECONDS))
        timeout_seconds = max(1.0, raw_timeout)

        proxy_mode = str(_get("proxy_mode", "system")).strip().lower() or "system"
        if proxy_mode not in VALID_PROXY_MODES:
            raise ValueError(
                f"Invalid proxy_mode {proxy_mode!r}; expected one of {sorted(VALID_PROXY_MODES)}"
            )

        return cls(
            repo=str(_get("repo", "")).strip(),
            branch=str(_get("branch", "main")).strip() or "main",
            heartbeat_path=str(_get("heartbeat_path", "state/heartbeat.json")).strip()
            or "state/heartbeat.json",
            cloud_state_path=str(_get("cloud_state_path", "state/cloud_state.json")).strip()
            or "state/cloud_state.json",
            workflow_filename=str(_get("workflow_filename", "deadman-watch.yml")).strip()
            or "deadman-watch.yml",
            release_tag=str(_get("release_tag", "latest-backup")).strip() or "latest-backup",
            release_name=str(
                _get("release_name", "Latest Sanitized Continuity Archive")
            ).strip()
            or "Latest Sanitized Continuity Archive",
            token_env_var=str(_get("token_env_var", "ASTRBOT_DEADMAN_GITHUB_TOKEN")).strip(),
            token_secret_key=str(_get("token_secret_key", "github_pat")).strip() or "github_pat",
            api_base=api_base,
            upload_api_base=upload_api_base,
            timeout_seconds=timeout_seconds,
            proxy_mode=proxy_mode,
            proxy_url=str(_get("proxy_url", "")).strip(),
            allow_gh_cli_fallback=bool(_get("allow_gh_cli_fallback", True)),
        )


# ---------------------------------------------------------------------------
# Sensitive-data scrubbing & PAT scope cache helpers
# ---------------------------------------------------------------------------


def _scrub_sensitive(text: str, *secrets: Optional[str]) -> str:
    """Replace any non-empty secret value in text with [REDACTED]."""
    cleaned = text
    for secret in secrets:
        if secret and len(secret) >= 4:
            cleaned = cleaned.replace(secret, "[REDACTED]")
    return cleaned


def _token_fingerprint(token: str) -> str:
    """Return a short non-reversible SHA-256 prefix for token identity keying."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()[:16]


def _token_cache_key(repo: str, token: str) -> Tuple[str, str]:
    """Build cache key (repo_lower, sha256(token)[:16]) without retaining raw tokens."""
    return (repo.strip().lower(), _token_fingerprint(token))


def _is_pat_known_no_secrets_scope(repo: str, token: str) -> bool:
    key = _token_cache_key(repo, token)
    with _PAT_NO_SECRETS_SCOPE_LOCK:
        return key in _PAT_NO_SECRETS_SCOPE


def _mark_pat_no_secrets_scope(repo: str, token: str) -> None:
    key = _token_cache_key(repo, token)
    with _PAT_NO_SECRETS_SCOPE_LOCK:
        _PAT_NO_SECRETS_SCOPE.add(key)


def clear_pat_no_secrets_scope_cache() -> None:
    """Clear the in-memory PAT 403 secrets-scope cache (for tests or forced re-probe)."""
    with _PAT_NO_SECRETS_SCOPE_LOCK:
        _PAT_NO_SECRETS_SCOPE.clear()


def validate_repo_slug(repo: str) -> str:
    """Validate and normalize an 'owner/repo' GitHub repository identifier."""
    cleaned = repo.strip()
    if not cleaned or not _REPO_SLUG_RE.match(cleaned) or ".." in cleaned:
        raise ValueError(f"Invalid GitHub repository slug: {repo!r} (expected 'owner/repo')")
    return cleaned


# ---------------------------------------------------------------------------
# 1. Cross-Platform Proxy Resolution (Always Bypass Loopback)
# ---------------------------------------------------------------------------


def is_loopback_host(host: Optional[str]) -> bool:
    """Return True if host refers to localhost, 127.0.0.0/8, or ::1."""
    if not host:
        return False
    raw = host.strip().lower()
    if not raw:
        return False

    # Handle bracketed IPv6 with optional port (e.g. "[::1]:8080")
    if raw.startswith("["):
        end_bracket = raw.find("]")
        if end_bracket != -1:
            raw = raw[1:end_bracket]
    else:
        # Strip ":port" for IPv4 or hostname (not bare IPv6 like "::1")
        if raw.count(":") == 1:
            raw = raw.split(":", 1)[0]

    raw = raw.rstrip(".")
    if raw in ("localhost", "127.0.0.1", "::1"):
        return True
    try:
        ip = ipaddress.ip_address(raw)
        return ip.is_loopback
    except ValueError:
        return False


def is_loopback_url(url: str) -> bool:
    """Return True if the target host of url is a loopback address."""
    try:
        parsed = urllib.parse.urlsplit(url)
    except ValueError:
        return False
    return is_loopback_host(parsed.hostname)


def normalize_proxy_url(raw: str) -> str:
    """Normalize a proxy specification into a canonical URL string.

    Supports standard URLs (http/https/socks5/socks5h/socks4/socks4a), bare
    'host:port' strings, and Windows multi-protocol ProxyServer strings like
    'http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891'.
    """
    text = (raw or "").strip()
    if not text:
        return ""

    # Parse Windows Internet Settings multi-protocol syntax: "http=...;https=...;socks=..."
    if "=" in text and "://" not in text.split("=", 1)[0]:
        mapping: Dict[str, str] = {}
        for part in text.split(";"):
            item = part.strip()
            if "=" not in item:
                continue
            proto, addr = item.split("=", 1)
            proto_key = proto.strip().lower()
            addr_val = addr.strip()
            if proto_key and addr_val:
                mapping[proto_key] = addr_val
        if "https" in mapping:
            chosen = mapping["https"]
            text = chosen if "://" in chosen else f"http://{chosen}"
        elif "http" in mapping:
            chosen = mapping["http"]
            text = chosen if "://" in chosen else f"http://{chosen}"
        elif "socks" in mapping:
            chosen = mapping["socks"]
            text = chosen if "://" in chosen else f"socks5h://{chosen}"
        elif mapping:
            first_key = next(iter(mapping))
            chosen = mapping[first_key]
            text = chosen if "://" in chosen else f"http://{chosen}"
        else:
            return ""

    if "://" not in text:
        text = f"http://{text}"

    parsed = urllib.parse.urlsplit(text)
    scheme = (parsed.scheme or "").lower()
    if scheme not in SUPPORTED_PROXY_SCHEMES:
        raise ValueError(
            f"Unsupported proxy scheme {scheme!r}; expected one of "
            f"{sorted(SUPPORTED_PROXY_SCHEMES)}"
        )
    if not parsed.hostname:
        raise ValueError(f"Malformed proxy URL (missing host): {raw!r}")

    # Validate port if present
    _ = parsed.port

    # Reconstruct cleanly without trailing path slash
    netloc = parsed.netloc
    return f"{scheme}://{netloc}"


def _read_windows_registry_proxy() -> str:
    """Read proxy configuration from Windows HKCU Internet Settings (Windows only)."""
    if sys.platform != "win32":
        return ""
    try:
        import winreg  # type: ignore[import-not-found]
    except ImportError:
        return ""

    reg_path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            if not int(enabled):
                return ""
            server, _ = winreg.QueryValueEx(key, "ProxyServer")
            return str(server or "").strip()
    except OSError:
        return ""


def _parse_macos_scutil_proxy(output: str) -> str:
    """Parse `scutil --proxy` stdout into a normalized proxy URL or empty string."""
    entries: Dict[str, str] = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        entries[key.strip()] = val.strip()

    if entries.get("HTTPSEnable") == "1" and entries.get("HTTPSProxy"):
        host = entries["HTTPSProxy"]
        port = entries.get("HTTPSPort", "")
        raw = f"http://{host}:{port}" if port else f"http://{host}"
        return normalize_proxy_url(raw)
    if entries.get("HTTPEnable") == "1" and entries.get("HTTPProxy"):
        host = entries["HTTPProxy"]
        port = entries.get("HTTPPort", "")
        raw = f"http://{host}:{port}" if port else f"http://{host}"
        return normalize_proxy_url(raw)
    if entries.get("SOCKSEnable") == "1" and entries.get("SOCKSProxy"):
        host = entries["SOCKSProxy"]
        port = entries.get("SOCKSPort", "")
        raw = f"socks5h://{host}:{port}" if port else f"socks5h://{host}"
        return normalize_proxy_url(raw)
    return ""


def _default_subprocess_runner(
    cmd: Sequence[str],
    stdin_text: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    timeout: float = 15.0,
) -> SubprocessOutcome:
    """Execute a subprocess safely without invoking a shell."""
    creationflags = 0
    if sys.platform == "win32":
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    try:
        proc = subprocess.run(
            list(cmd),
            input=stdin_text,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=dict(env) if env is not None else None,
            timeout=timeout,
            check=False,
            creationflags=creationflags,
        )
        return SubprocessOutcome(
            returncode=proc.returncode,
            stdout=proc.stdout or "",
            stderr=proc.stderr or "",
        )
    except FileNotFoundError as exc:
        return SubprocessOutcome(returncode=127, stdout="", stderr=str(exc))
    except subprocess.TimeoutExpired as exc:
        return SubprocessOutcome(returncode=124, stdout="", stderr=f"Command timed out: {exc}")
    except OSError as exc:
        return SubprocessOutcome(returncode=1, stdout="", stderr=str(exc))


def detect_system_proxy(
    env: Optional[Mapping[str, str]] = None,
    platform: Optional[str] = None,
    *,
    winreg_reader: Optional[Callable[[], str]] = None,
    subprocess_runner: Optional[SubprocessRunner] = None,
) -> str:
    """Detect the active system proxy across env vars, Windows registry, and macOS scutil.

    Priority:
      1. Environment variables: HTTPS_PROXY / HTTP_PROXY / ALL_PROXY (and lowercase variants)
      2. Windows HKCU Internet Settings (ProxyEnable == 1)
      3. macOS `scutil --proxy`
    """
    env_map = os.environ if env is None else env
    for key in (
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ):
        val = str(env_map.get(key, "") or "").strip()
        if val:
            try:
                normalized = normalize_proxy_url(val)
                if normalized:
                    return normalized
            except ValueError:
                continue

    active_platform = sys.platform if platform is None else platform
    if active_platform == "win32":
        reader = _read_windows_registry_proxy if winreg_reader is None else winreg_reader
        raw_reg = reader()
        if raw_reg:
            try:
                return normalize_proxy_url(raw_reg)
            except ValueError:
                return ""
    elif active_platform == "darwin":
        runner = _default_subprocess_runner if subprocess_runner is None else subprocess_runner
        outcome = runner(["scutil", "--proxy"], None, None, 5.0)
        if outcome.returncode == 0 and outcome.stdout:
            try:
                return _parse_macos_scutil_proxy(outcome.stdout)
            except ValueError:
                return ""

    return ""


def resolve_github_proxy(
    proxy_mode: str = "system",
    proxy_url: str = "",
    *,
    env: Optional[Mapping[str, str]] = None,
    platform: Optional[str] = None,
    winreg_reader: Optional[Callable[[], str]] = None,
    subprocess_runner: Optional[SubprocessRunner] = None,
) -> str:
    """Resolve the effective proxy URL for GitHub requests according to proxy_mode."""
    mode = (proxy_mode or "system").strip().lower()
    if mode not in VALID_PROXY_MODES:
        raise ValueError(
            f"Invalid proxy_mode {proxy_mode!r}; expected one of {sorted(VALID_PROXY_MODES)}"
        )
    if mode == "direct":
        return ""
    if mode == "custom":
        return normalize_proxy_url(proxy_url)
    return detect_system_proxy(
        env=env,
        platform=platform,
        winreg_reader=winreg_reader,
        subprocess_runner=subprocess_runner,
    )


def _merge_no_proxy(existing: str) -> str:
    """Merge loopback hosts into a comma-separated NO_PROXY list without duplicates."""
    items: List[str] = []
    seen: Set[str] = set()
    for raw in existing.split(","):
        cleaned = raw.strip()
        if cleaned and cleaned.lower() not in seen:
            items.append(cleaned)
            seen.add(cleaned.lower())
    for host in LOOPBACK_HOSTS:
        if host.lower() not in seen:
            items.append(host)
            seen.add(host.lower())
    return ",".join(items)


def build_github_subprocess_env(
    proxy_mode: str = "system",
    proxy_url: str = "",
    *,
    base_env: Optional[Mapping[str, str]] = None,
    platform: Optional[str] = None,
    winreg_reader: Optional[Callable[[], str]] = None,
    subprocess_runner: Optional[SubprocessRunner] = None,
) -> Dict[str, str]:
    """Build an environment dict for GitHub CLI subprocesses with loopback NO_PROXY."""
    env = dict(os.environ if base_env is None else base_env)
    resolved = resolve_github_proxy(
        proxy_mode=proxy_mode,
        proxy_url=proxy_url,
        env=env,
        platform=platform,
        winreg_reader=winreg_reader,
        subprocess_runner=subprocess_runner,
    )

    proxy_keys = (
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
    )
    if resolved:
        scheme = urllib.parse.urlsplit(resolved).scheme.lower()
        env["HTTP_PROXY"] = resolved
        env["HTTPS_PROXY"] = resolved
        env["http_proxy"] = resolved
        env["https_proxy"] = resolved
        if scheme in SOCKS_PROXY_SCHEMES:
            env["ALL_PROXY"] = resolved
            env["all_proxy"] = resolved
    elif (proxy_mode or "").strip().lower() == "direct":
        for key in proxy_keys:
            env.pop(key, None)

    existing_no_proxy = env.get("NO_PROXY") or env.get("no_proxy") or ""
    merged_no_proxy = _merge_no_proxy(existing_no_proxy)
    env["NO_PROXY"] = merged_no_proxy
    env["no_proxy"] = merged_no_proxy
    return env


class _LoopbackBypassProxyHandler(urllib.request.ProxyHandler):
    """ProxyHandler that unconditionally bypasses 127.0.0.1, localhost, and ::1."""

    def proxy_open(self, req: urllib.request.Request, proxy: str, type: str) -> Any:
        if is_loopback_url(req.full_url) or is_loopback_host(req.host):
            return None
        return super().proxy_open(req, proxy, type)


def _create_socks_handlers(
    proxy_url: str,
    socks_module: Any,
    ssl_context: Optional[ssl.SSLContext] = None,
) -> Tuple[urllib.request.HTTPHandler, urllib.request.HTTPSHandler]:
    """Create HTTP/HTTPS urllib handlers routing non-loopback traffic through PySocks."""
    parsed = urllib.parse.urlsplit(proxy_url)
    scheme = parsed.scheme.lower()
    if scheme in ("socks5", "socks5h"):
        proxy_type = socks_module.SOCKS5
        rdns = scheme == "socks5h"
    else:
        proxy_type = socks_module.SOCKS4
        rdns = scheme == "socks4a"

    proxy_host = parsed.hostname
    proxy_port = parsed.port or 1080
    proxy_user = urllib.parse.unquote(parsed.username) if parsed.username else None
    proxy_pass = urllib.parse.unquote(parsed.password) if parsed.password else None

    class _SocksHTTPConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            if is_loopback_host(self.host):
                super().connect()
                return
            sock = socks_module.socksocket()
            sock.set_proxy(
                proxy_type=proxy_type,
                addr=proxy_host,
                port=proxy_port,
                rdns=rdns,
                username=proxy_user,
                password=proxy_pass,
            )
            if self.timeout is not None and self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            self.sock = sock

    class _SocksHTTPSConnection(http.client.HTTPSConnection):
        def connect(self) -> None:
            if is_loopback_host(self.host):
                super().connect()
                return
            sock = socks_module.socksocket()
            sock.set_proxy(
                proxy_type=proxy_type,
                addr=proxy_host,
                port=proxy_port,
                rdns=rdns,
                username=proxy_user,
                password=proxy_pass,
            )
            if self.timeout is not None and self.timeout is not socket._GLOBAL_DEFAULT_TIMEOUT:
                sock.settimeout(self.timeout)
            sock.connect((self.host, self.port))
            server_hostname = self._tunnel_host if self._tunnel_host else self.host
            self.sock = self._context.wrap_socket(sock, server_hostname=server_hostname)

    class _SocksHTTPHandler(urllib.request.HTTPHandler):
        def http_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_SocksHTTPConnection, req)

    class _SocksHTTPSHandler(urllib.request.HTTPSHandler):
        def __init__(self, context: Optional[ssl.SSLContext] = None) -> None:
            super().__init__(context=context)

        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(_SocksHTTPSConnection, req, context=self._context)

    return _SocksHTTPHandler(), _SocksHTTPSHandler(context=ssl_context)


def build_github_opener(
    proxy_url: str = "",
    *,
    ssl_context: Optional[ssl.SSLContext] = None,
    socks_module: Optional[Any] = None,
) -> urllib.request.OpenerDirector:
    """Build a urllib OpenerDirector supporting HTTP/HTTPS/SOCKS proxies with loopback bypass.

    When proxy_url is empty, installs ProxyHandler({}) so urllib never silently reads
    OS proxy settings in direct mode. Loopback targets (127.0.0.1, localhost, ::1)
    ALWAYS bypass any configured proxy.
    """
    normalized = normalize_proxy_url(proxy_url) if proxy_url else ""
    if not normalized:
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            urllib.request.HTTPHandler(),
            urllib.request.HTTPSHandler(context=ssl_context),
        )

    scheme = urllib.parse.urlsplit(normalized).scheme.lower()
    if scheme in SOCKS_PROXY_SCHEMES:
        mod = socks_module
        if mod is None:
            try:
                import socks as imported_socks  # type: ignore[import-not-found]

                mod = imported_socks
            except ImportError as exc:
                raise ProxyConfigurationError(
                    f"SOCKS proxy {normalized!r} requires optional package 'PySocks' "
                    "(install with `pip install PySocks`) or switch to an HTTP/HTTPS proxy."
                ) from exc
        http_handler, https_handler = _create_socks_handlers(
            normalized, mod, ssl_context=ssl_context
        )
        return urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            http_handler,
            https_handler,
        )

    return urllib.request.build_opener(
        _LoopbackBypassProxyHandler({"http": normalized, "https": normalized}),
        urllib.request.HTTPHandler(),
        urllib.request.HTTPSHandler(context=ssl_context),
    )


# ---------------------------------------------------------------------------
# 2. PAT Expiration Header Parsing
# ---------------------------------------------------------------------------


def _parse_github_expiry_timestamp(raw: str) -> Optional[datetime]:
    """Parse GitHub token expiration timestamp formats into a UTC datetime."""
    cleaned = raw.strip()
    if not cleaned:
        return None

    # Format 1: GitHub standard "YYYY-MM-DD HH:MM:SS UTC"
    for fmt in (
        "%Y-%m-%d %H:%M:%S UTC",
        "%Y-%m-%d %H:%M:%S %Z",
        "%Y-%m-%d %H:%M:%S %z",
        "%Y-%m-%d %H:%M:%S",
    ):
        try:
            parsed = datetime.strptime(cleaned, fmt)
            if parsed.tzinfo is None:
                return parsed.replace(tzinfo=timezone.utc)
            return parsed.astimezone(timezone.utc)
        except ValueError:
            continue

    # Format 2: ISO-8601 (with Z, +00:00, timezone offset, or date-only)
    try:
        return parse_utc_datetime(cleaned)
    except (ValueError, TypeError):
        return None


def parse_pat_expiry_header(
    raw_header: Optional[str],
    now: Optional[datetime] = None,
) -> PatExpiryInfo:
    """Parse GitHub's 'GitHub-Authentication-Token-Expiration' response header.

    Stage boundaries:
      - missing / unparseable -> "unknown"
      - days_remaining <= 0   -> "expired"
      - days_remaining <= 1   -> "1d"
      - days_remaining <= 7   -> "7d"
      - days_remaining <= 30  -> "30d"
      - days_remaining > 30   -> "ok"
    """
    raw = (raw_header or "").strip()
    if not raw:
        return PatExpiryInfo(
            expires_at_utc=None,
            days_remaining=None,
            stage="unknown",
            raw_header="",
        )

    expires_at = _parse_github_expiry_timestamp(raw)
    if expires_at is None:
        return PatExpiryInfo(
            expires_at_utc=None,
            days_remaining=None,
            stage="unknown",
            raw_header=raw,
        )

    now_utc = parse_utc_datetime(now) if now is not None else utc_now()
    assert now_utc is not None
    delta_days = (expires_at - now_utc).total_seconds() / 86400.0

    stage: PatExpiryStage
    if delta_days <= 0.0:
        stage = "expired"
    elif delta_days <= 1.0:
        stage = "1d"
    elif delta_days <= 7.0:
        stage = "7d"
    elif delta_days <= 30.0:
        stage = "30d"
    else:
        stage = "ok"

    return PatExpiryInfo(
        expires_at_utc=expires_at,
        days_remaining=round(delta_days, 4),
        stage=stage,
        raw_header=raw,
    )


# ---------------------------------------------------------------------------
# Streaming upload body & default urllib HTTP transport
# ---------------------------------------------------------------------------


class _StreamingFileReader:
    """Constant-memory file-like wrapper with upload progress reporting."""

    def __init__(
        self,
        path: Path,
        asset_name: str,
        *,
        chunk_size: int = STREAM_CHUNK_SIZE,
        progress_cb: Optional[Callable[[str, int, int], None]] = None,
    ) -> None:
        self.path = path
        self.asset_name = asset_name
        self.total_bytes = path.stat().st_size
        self.bytes_read = 0
        self._chunk_size = max(8192, chunk_size)
        self._progress_cb = progress_cb
        self._fh: Optional[BinaryIO] = None

    def __enter__(self) -> _StreamingFileReader:
        self._fh = self.path.open("rb")
        self.bytes_read = 0
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def close(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def __len__(self) -> int:
        return self.total_bytes

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        if self._fh is None:
            self._fh = self.path.open("rb")
        pos = self._fh.seek(offset, whence)
        self.bytes_read = pos
        return pos

    def tell(self) -> int:
        if self._fh is None:
            return self.bytes_read
        return self._fh.tell()

    def read(self, size: int = -1) -> bytes:
        if self._fh is None:
            self._fh = self.path.open("rb")
        if size is None or size < 0:
            chunks: List[bytes] = []
            while True:
                chunk = self._fh.read(self._chunk_size)
                if not chunk:
                    break
                self.bytes_read += len(chunk)
                if self._progress_cb is not None:
                    self._progress_cb(self.asset_name, self.bytes_read, self.total_bytes)
                chunks.append(chunk)
            return b"".join(chunks)

        data = self._fh.read(size)
        if data:
            self.bytes_read += len(data)
            if self._progress_cb is not None:
                self._progress_cb(self.asset_name, self.bytes_read, self.total_bytes)
        return data


class UrllibHttpTransport:
    """Default stdlib urllib HTTP transport honoring exact timeout and loopback-safe proxies."""

    def __init__(self, ssl_context: Optional[ssl.SSLContext] = None) -> None:
        self._ssl_context = ssl_context

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Optional[Union[bytes, BinaryIO]] = None,
        timeout: float = DEFAULT_TIMEOUT_SECONDS,
        proxy_url: str = "",
    ) -> HttpResponse:
        opener = build_github_opener(proxy_url, ssl_context=self._ssl_context)
        req = urllib.request.Request(
            url=url,
            data=body,  # type: ignore[arg-type]
            headers=dict(headers),
            method=method.upper(),
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                raw_headers = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResponse(
                    status=int(getattr(resp, "status", resp.getcode())),
                    body=resp.read(),
                    headers=raw_headers,
                )
        except urllib.error.HTTPError as exc:
            err_body = b""
            try:
                err_body = exc.read()
            except Exception:
                err_body = b""
            raw_headers = (
                {k.lower(): v for k, v in exc.headers.items()} if exc.headers is not None else {}
            )
            return HttpResponse(
                status=int(exc.code),
                body=err_body,
                headers=raw_headers,
            )


# ---------------------------------------------------------------------------
# 5a. Pure-API SealedBox Secret Encryption Helper
# ---------------------------------------------------------------------------


def encrypt_github_secret(
    public_key_b64: str,
    secret_value: str,
    *,
    _nacl_public_module: Optional[Any] = None,
    _nacl_encoding_module: Optional[Any] = None,
) -> str:
    """Encrypt a GitHub Actions secret value using libsodium SealedBox (PyNaCl)."""
    if not public_key_b64 or not public_key_b64.strip():
        raise ValueError("public_key_b64 must be a non-empty base64-encoded NaCl public key")

    pub_mod = _nacl_public_module
    enc_mod = _nacl_encoding_module
    if pub_mod is None or enc_mod is None:
        try:
            from nacl import encoding as nacl_encoding
            from nacl import public as nacl_public

            pub_mod = nacl_public
            enc_mod = nacl_encoding
        except ImportError as exc:
            raise SecretEncryptionUnavailableError(
                "PyNaCl is required for pure-API GitHub Actions secret encryption "
                "(install with `pip install PyNaCl`)."
            ) from exc

    public_key = pub_mod.PublicKey(
        public_key_b64.strip().encode("utf-8"),
        enc_mod.Base64Encoder(),
    )
    sealed_box = pub_mod.SealedBox(public_key)
    encrypted: bytes = sealed_box.encrypt(secret_value.encode("utf-8"))
    return base64.b64encode(encrypted).decode("ascii")


# ---------------------------------------------------------------------------
# File / asset helpers
# ---------------------------------------------------------------------------


def _sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest of a file in streaming chunks."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        while chunk := fh.read(STREAM_CHUNK_SIZE):
            digest.update(chunk)
    return digest.hexdigest()


def _guess_content_type(filename: str) -> str:
    lower = filename.lower()
    if lower.endswith(".zip"):
        return "application/zip"
    if lower.endswith(".txt"):
        return "text/plain; charset=utf-8"
    if lower.endswith(".md"):
        return "text/markdown; charset=utf-8"
    if lower.endswith(".json"):
        return "application/json"
    if lower.endswith(".py"):
        return "text/x-python; charset=utf-8"
    return "application/octet-stream"


def _versioned_archive_name(
    local_name: str,
    timestamp_tag: str,
    reserved_names: Set[str],
) -> str:
    """Produce a unique versioned release asset filename without colliding with existing assets."""
    match = _ARCHIVE_SUFFIX_RE.search(local_name)
    if match and match.group(1):
        suffix = match.group(1)
        stem = local_name[: match.start()]
    else:
        suffix = ""
        stem = local_name

    if _TIMESTAMP_TAG_RE.search(stem):
        candidate = local_name
    else:
        candidate = f"{stem}-{timestamp_tag}{suffix}"

    if candidate not in reserved_names:
        return candidate

    counter = 2
    base_stem = stem if _TIMESTAMP_TAG_RE.search(stem) else f"{stem}-{timestamp_tag}"
    while True:
        alt = f"{base_stem}-{counter}{suffix}"
        if alt not in reserved_names:
            return alt
        counter += 1


def _rewrite_checksums_for_remote_names(
    checksums_bytes: bytes,
    name_map: Mapping[str, str],
) -> bytes:
    """Update local artifact filenames inside SHA256SUMS.txt content to match uploaded names."""
    if not any(local != remote for local, remote in name_map.items()):
        return checksums_bytes
    text = checksums_bytes.decode("utf-8", errors="replace")
    updated_lines: List[str] = []
    for line in text.splitlines(keepends=True):
        stripped = line.rstrip("\r\n")
        eol = line[len(stripped) :]
        replaced = stripped
        for local_name, remote_name in name_map.items():
            if local_name == remote_name:
                continue
            for sep in ("  ", " *", " "):
                token = f"{sep}{local_name}"
                if replaced.endswith(token):
                    replaced = replaced[: -len(local_name)] + remote_name
                    break
        updated_lines.append(replaced + eol)
    return "".join(updated_lines).encode("utf-8")


def _strip_upload_url_template(upload_url: str) -> str:
    return re.sub(r"\{[^}]*\}$", "", upload_url.strip())


def _is_superseded_archive_asset(asset_name: str, archive_stems: Set[str]) -> bool:
    """Return True if an older release asset is a continuity archive eligible for cleanup."""
    if ".staging-" in asset_name:
        return True
    if _ARCHIVE_ASSET_NAME_RE.search(asset_name):
        return True
    lower = asset_name.lower()
    return any(lower.startswith(stem) for stem in archive_stems if stem)


def _extract_archive_stem(filename: str) -> str:
    match = _ARCHIVE_SUFFIX_RE.search(filename)
    stem = filename[: match.start()] if (match and match.group(1)) else filename
    # Strip trailing timestamp suffix like -20261223-085204
    stem = re.sub(r"-\d{8}-\d{6}(?:-\d+)?$", "", stem)
    return stem.lower()


def _sanitize_repo_file_path(path: str) -> str:
    cleaned = path.strip().replace("\\", "/").lstrip("/")
    if not cleaned:
        raise ValueError("Repository file path cannot be empty")
    parts = cleaned.split("/")
    if any(part in ("", ".", "..") for part in parts):
        raise ValueError(f"Unsafe repository file path: {path!r}")
    return cleaned


def _decode_json_bytes(data: bytes) -> Optional[Any]:
    if not data:
        return None
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None


def _extract_api_error_detail(status: int, body: bytes) -> str:
    parsed = _decode_json_bytes(body)
    if isinstance(parsed, Mapping):
        msg = str(parsed.get("message", "")).strip()
        if msg:
            return f"HTTP {status}: {msg}"
    text = body.decode("utf-8", errors="replace").strip()
    if text:
        return f"HTTP {status}: {text[:240]}"
    return f"HTTP {status}"


# ---------------------------------------------------------------------------
# Main GitHubSyncClient
# ---------------------------------------------------------------------------


class GitHubSyncClient:
    """Resilient GitHub synchronization, release, bootstrap, and PAT monitoring client."""

    def __init__(
        self,
        cfg: Any,
        *,
        token: Optional[str] = None,
        secret_store: Optional[Any] = None,
        transport: Optional[Union[HttpTransport, TransportCallable]] = None,
        subprocess_runner: Optional[SubprocessRunner] = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        clock_fn: Callable[[], datetime] = utc_now,
        env: Optional[Mapping[str, str]] = None,
        platform: Optional[str] = None,
    ) -> None:
        self.settings = GitHubClientSettings.from_config(cfg)
        self._explicit_token = token.strip() if isinstance(token, str) and token.strip() else None
        self._secret_store = secret_store
        self._transport: Union[HttpTransport, TransportCallable] = (
            UrllibHttpTransport() if transport is None else transport
        )
        self._subprocess_runner: SubprocessRunner = (
            _default_subprocess_runner if subprocess_runner is None else subprocess_runner
        )
        self._sleep_fn = sleep_fn
        self._clock_fn = clock_fn
        self._env = env
        self._platform = platform

        self._pat_lock = threading.Lock()
        self._last_pat_expiry: Optional[PatExpiryInfo] = None
        self._last_pat_fingerprint: Optional[str] = None

    @property
    def last_pat_expiry(self) -> Optional[PatExpiryInfo]:
        """Return the latest observed PAT expiration metadata."""
        with self._pat_lock:
            return self._last_pat_expiry

    def _effective_proxy_url(self) -> str:
        return resolve_github_proxy(
            proxy_mode=self.settings.proxy_mode,
            proxy_url=self.settings.proxy_url,
            env=self._env,
            platform=self._platform,
            subprocess_runner=self._subprocess_runner,
        )

    def _effective_subprocess_env(self) -> Dict[str, str]:
        return build_github_subprocess_env(
            proxy_mode=self.settings.proxy_mode,
            proxy_url=self.settings.proxy_url,
            base_env=self._env,
            platform=self._platform,
            subprocess_runner=self._subprocess_runner,
        )

    def _get_gh_cli_token(self) -> Optional[str]:
        """Attempt to fetch an auth token from `gh auth token` if fallback is allowed."""
        if not self.settings.allow_gh_cli_fallback:
            return None
        outcome = self._subprocess_runner(
            ["gh", "auth", "token"],
            None,
            self._effective_subprocess_env(),
            min(15.0, self.settings.timeout_seconds),
        )
        if outcome.returncode == 0:
            tok = outcome.stdout.strip()
            if tok:
                return tok
        return None

    def resolve_token(self) -> Tuple[Optional[str], str]:
        """Resolve GitHub auth token and its source label."""
        if self._explicit_token:
            return (self._explicit_token, "explicit")

        env_map = os.environ if self._env is None else self._env
        if self.settings.token_env_var:
            env_val = str(env_map.get(self.settings.token_env_var, "") or "").strip()
            if env_val:
                return (env_val, f"env:{self.settings.token_env_var}")

        if self._secret_store is not None:
            stored = self._secret_store.get(self.settings.token_secret_key)
            if isinstance(stored, str) and stored.strip():
                source = "secret_store"
                if hasattr(self._secret_store, "source_of"):
                    try:
                        resolved_src = self._secret_store.source_of(self.settings.token_secret_key)
                        if resolved_src:
                            source = str(resolved_src)
                    except Exception:
                        source = "secret_store"
                return (stored.strip(), source)

        gh_tok = self._get_gh_cli_token()
        if gh_tok:
            return (gh_tok, "gh_cli")

        return (None, "none")

    def _record_pat_expiry_from_headers(
        self,
        headers: Mapping[str, str],
        token: Optional[str],
        *,
        status: int,
        mark_unknown_if_absent: bool = False,
    ) -> Optional[PatExpiryInfo]:
        """Extract and store PAT expiration metadata from response headers."""
        if not token:
            return None
        fp = _token_fingerprint(token)
        raw_hdr = ""
        for k, v in headers.items():
            if k.lower() == "github-authentication-token-expiration":
                raw_hdr = str(v or "").strip()
                break

        with self._pat_lock:
            if self._last_pat_fingerprint != fp:
                self._last_pat_fingerprint = fp
                self._last_pat_expiry = None

            if raw_hdr:
                parsed = parse_pat_expiry_header(raw_hdr, now=self._clock_fn())
                self._last_pat_expiry = parsed
                return parsed

            if mark_unknown_if_absent and 200 <= status < 300 and self._last_pat_expiry is None:
                unknown = PatExpiryInfo(
                    expires_at_utc=None,
                    days_remaining=None,
                    stage="unknown",
                    raw_header="",
                )
                self._last_pat_expiry = unknown
                return unknown

            return self._last_pat_expiry

    def _dispatch_transport(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Optional[Union[bytes, BinaryIO]],
        timeout: float,
        proxy_url: str,
    ) -> HttpResponse:
        if callable(self._transport):
            return self._transport(method, url, headers, body, timeout, proxy_url)
        return self._transport.request(
            method=method,
            url=url,
            headers=headers,
            body=body,
            timeout=timeout,
            proxy_url=proxy_url,
        )

    def _request_with_headers(
        self,
        method: str,
        url: str,
        *,
        token: Optional[str] = None,
        json_body: Any = None,
        raw_body: Optional[Union[bytes, BinaryIO]] = None,
        extra_headers: Optional[Mapping[str, str]] = None,
        timeout: Optional[float] = None,
        retry_transient: bool = True,
        track_pat_expiry: bool = True,
        mark_unknown_pat_if_absent: bool = False,
    ) -> Tuple[int, bytes, Dict[str, str]]:
        """Execute an HTTP request, capturing headers, PAT expiry, and 1x transient retry.

        Always honors the configured timeout_seconds without silent clamping.
        Retries at most once (0.4s backoff) on transient network exceptions
        (URLError/TimeoutError/OSError/HTTPException) and NEVER retries HTTP 4xx.
        """
        effective_timeout = (
            self.settings.timeout_seconds if timeout is None else max(1.0, float(timeout))
        )
        proxy_url = self._effective_proxy_url()

        headers: Dict[str, str] = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": "astrbot-deadman/1.0",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"

        body: Optional[Union[bytes, BinaryIO]] = raw_body
        if json_body is not None:
            body = json.dumps(json_body, ensure_ascii=False).encode("utf-8")
            headers["Content-Type"] = "application/json; charset=utf-8"
            headers["Content-Length"] = str(len(body))
        elif isinstance(body, (bytes, bytearray)):
            headers.setdefault("Content-Length", str(len(body)))

        if extra_headers:
            for k, v in extra_headers.items():
                headers[k] = v

        max_attempts = 2 if retry_transient else 1
        last_exc: Optional[BaseException] = None

        for attempt in range(max_attempts):
            if attempt > 0 and body is not None and not isinstance(body, (bytes, bytearray)):
                if hasattr(body, "seek"):
                    body.seek(0)
                else:
                    break
            try:
                resp = self._dispatch_transport(
                    method=method.upper(),
                    url=url,
                    headers=headers,
                    body=body,
                    timeout=effective_timeout,
                    proxy_url=proxy_url,
                )
            except (
                urllib.error.URLError,
                TimeoutError,
                OSError,
                http.client.HTTPException,
            ) as exc:
                last_exc = exc
                if attempt + 1 < max_attempts:
                    self._sleep_fn(TRANSIENT_RETRY_BACKOFF_SECONDS)
                    continue
                raise

            lowered_headers = {k.lower(): v for k, v in resp.headers.items()}
            if track_pat_expiry:
                self._record_pat_expiry_from_headers(
                    lowered_headers,
                    token,
                    status=resp.status,
                    mark_unknown_if_absent=mark_unknown_pat_if_absent,
                )
            # Never retry HTTP 4xx (or any received HTTP response).
            return (resp.status, resp.body, lowered_headers)

        assert last_exc is not None
        raise last_exc

    # -----------------------------------------------------------------------
    # 3. Resilient Remote Inspection & Workflow Control
    # -----------------------------------------------------------------------

    def _list_actions_secrets_via_rest(
        self,
        repo: str,
        token: str,
        *,
        track_pat_expiry: bool = True,
    ) -> Tuple[Optional[Set[str]], int, str]:
        """List Actions secret names via REST API."""
        url = f"{self.settings.api_base}/repos/{repo}/actions/secrets?per_page=100"
        try:
            status, body, _headers = self._request_with_headers(
                "GET",
                url,
                token=token,
                track_pat_expiry=track_pat_expiry,
            )
        except Exception as exc:
            return (None, 0, _scrub_sensitive(str(exc), token))

        if status == 200:
            payload = _decode_json_bytes(body)
            if isinstance(payload, Mapping):
                names = {
                    str(item.get("name", "")).strip()
                    for item in (payload.get("secrets") or [])
                    if isinstance(item, Mapping) and item.get("name")
                }
                return (names, 200, "ok")
            return (set(), 200, "ok")

        return (None, status, _scrub_sensitive(_extract_api_error_detail(status, body), token))

    def _list_actions_secrets_via_gh_cli(self, repo: str) -> Tuple[Optional[Set[str]], str]:
        """Fallback: list Actions secret names using `gh secret list --repo <repo>`."""
        if not self.settings.allow_gh_cli_fallback:
            return (None, "gh_cli_fallback_disabled")
        outcome = self._subprocess_runner(
            ["gh", "secret", "list", "--repo", repo, "--json", "name"],
            None,
            self._effective_subprocess_env(),
            self.settings.timeout_seconds,
        )
        if outcome.returncode == 0:
            try:
                parsed = json.loads(outcome.stdout or "[]")
                if isinstance(parsed, list):
                    names = {
                        str(entry.get("name", "")).strip()
                        for entry in parsed
                        if isinstance(entry, Mapping) and entry.get("name")
                    }
                    return (names, "gh_cli_subprocess")
            except json.JSONDecodeError:
                # Fallback for older gh versions that output tab-delimited rows
                names = {
                    line.split()[0].strip()
                    for line in outcome.stdout.splitlines()
                    if line.strip()
                }
                return (names, "gh_cli_subprocess")
        return (None, outcome.stderr.strip() or f"gh secret list failed ({outcome.returncode})")

    def list_actions_secrets(
        self,
        *,
        token: Optional[str] = None,
        auth_source: str = "none",
    ) -> Tuple[Optional[Set[str]], str]:
        """List Actions secret names with 403 hash-cache and gh CLI fallback."""
        repo = validate_repo_slug(self.settings.repo)
        active_token = token
        active_source = auth_source
        if active_token is None:
            active_token, active_source = self.resolve_token()

        # Primary PAT REST check unless cached as lacking secrets scope
        if active_token and not _is_pat_known_no_secrets_scope(repo, active_token):
            names, status, detail = self._list_actions_secrets_via_rest(
                repo,
                active_token,
                track_pat_expiry=(active_source != "gh_cli"),
            )
            if names is not None:
                return (names, "pat_rest")
            if status == 403:
                _mark_pat_no_secrets_scope(repo, active_token)
            elif status != 404:
                # Transient or auth error; still attempt fallback if enabled
                pass

        # Fallback 1: gh CLI token via REST API (if distinct from primary PAT)
        if self.settings.allow_gh_cli_fallback:
            gh_tok = self._get_gh_cli_token()
            if gh_tok and gh_tok != active_token and not _is_pat_known_no_secrets_scope(
                repo, gh_tok
            ):
                names, status, _detail = self._list_actions_secrets_via_rest(
                    repo,
                    gh_tok,
                    track_pat_expiry=False,
                )
                if names is not None:
                    return (names, "gh_token_rest")
                if status == 403:
                    _mark_pat_no_secrets_scope(repo, gh_tok)

            # Fallback 2: `gh secret list` subprocess
            names, gh_detail = self._list_actions_secrets_via_gh_cli(repo)
            if names is not None:
                return (names, gh_detail)
            return (None, gh_detail)

        return (None, "secrets_scope_unavailable")

    def _fetch_repo_file_content(
        self,
        repo: str,
        file_path: str,
        token: Optional[str],
    ) -> Tuple[Optional[str], Optional[str], int, str]:
        """Fetch UTF-8 file content and blob SHA via GitHub Contents API."""
        quoted = urllib.parse.quote(_sanitize_repo_file_path(file_path), safe="/")
        ref = urllib.parse.quote(self.settings.branch, safe="")
        url = f"{self.settings.api_base}/repos/{repo}/contents/{quoted}?ref={ref}"
        try:
            status, body, _headers = self._request_with_headers("GET", url, token=token)
        except Exception as exc:
            return (None, None, 0, _scrub_sensitive(str(exc), token))

        if status == 404:
            return (None, None, 404, "not_found")
        if status != 200:
            return (
                None,
                None,
                status,
                _scrub_sensitive(_extract_api_error_detail(status, body), token),
            )

        payload = _decode_json_bytes(body)
        if not isinstance(payload, Mapping):
            return (None, None, status, "invalid_contents_payload")

        sha = str(payload.get("sha", "")).strip() or None
        raw_content = str(payload.get("content", "") or "")
        encoding_name = str(payload.get("encoding", "base64") or "base64").lower()
        try:
            if encoding_name == "base64":
                decoded = base64.b64decode(raw_content).decode("utf-8")
            else:
                decoded = raw_content
        except Exception as exc:
            return (None, sha, status, f"decode_error: {exc}")

        return (decoded, sha, 200, "ok")

    def fetch_heartbeat(
        self,
        token: Optional[str] = None,
    ) -> Tuple[Optional[HeartbeatState], Optional[str]]:
        """Fetch and deserialize remote state/heartbeat.json along with its blob SHA."""
        repo = validate_repo_slug(self.settings.repo)
        tok = token if token is not None else self.resolve_token()[0]
        content, sha, status, _detail = self._fetch_repo_file_content(
            repo, self.settings.heartbeat_path, tok
        )
        if status != 200 or content is None:
            return (None, sha)
        try:
            data = json.loads(content)
            if isinstance(data, Mapping):
                return (HeartbeatState.from_dict(data), sha)
        except (json.JSONDecodeError, ValueError, TypeError):
            return (None, sha)
        return (None, sha)

    def fetch_cloud_state(
        self,
        token: Optional[str] = None,
    ) -> Tuple[Optional[CloudState], Optional[str]]:
        """Fetch and deserialize remote state/cloud_state.json along with its blob SHA."""
        repo = validate_repo_slug(self.settings.repo)
        tok = token if token is not None else self.resolve_token()[0]
        content, sha, status, _detail = self._fetch_repo_file_content(
            repo, self.settings.cloud_state_path, tok
        )
        if status != 200 or content is None:
            return (None, sha)
        try:
            data = json.loads(content)
            if isinstance(data, Mapping):
                return (CloudState.from_dict(data), sha)
        except (json.JSONDecodeError, ValueError, TypeError):
            return (None, sha)
        return (None, sha)

    def _probe_workflow_state(
        self,
        repo: str,
        token: Optional[str],
    ) -> Tuple[str, Optional[str], str]:
        """Inspect workflow active/disabled state and latest run UTC timestamp."""
        wf = urllib.parse.quote(self.settings.workflow_filename, safe="")
        wf_url = f"{self.settings.api_base}/repos/{repo}/actions/workflows/{wf}"
        state = "unknown"
        last_run_utc: Optional[str] = None
        note = ""

        try:
            status, body, _headers = self._request_with_headers("GET", wf_url, token=token)
            if status == 200:
                payload = _decode_json_bytes(body)
                if isinstance(payload, Mapping) and payload.get("state"):
                    state = str(payload["state"]).strip()
            elif status == 404:
                state = "missing"
            else:
                note = _scrub_sensitive(_extract_api_error_detail(status, body), token)
        except Exception as exc:
            note = _scrub_sensitive(str(exc), token)
            return (state, last_run_utc, note)

        if state != "missing":
            runs_url = (
                f"{self.settings.api_base}/repos/{repo}/actions/workflows/{wf}/runs?per_page=1"
            )
            try:
                r_status, r_body, _r_headers = self._request_with_headers(
                    "GET", runs_url, token=token
                )
                if r_status == 200:
                    r_payload = _decode_json_bytes(r_body)
                    if isinstance(r_payload, Mapping):
                        runs = r_payload.get("workflow_runs") or []
                        if isinstance(runs, list) and runs and isinstance(runs[0], Mapping):
                            raw_ts = runs[0].get("updated_at") or runs[0].get("created_at")
                            if raw_ts:
                                last_run_utc = format_utc_datetime(str(raw_ts))
            except Exception:
                pass

        return (state, last_run_utc, note)

    def inspect_remote(self) -> RemoteRepoSnapshot:
        """Concurrently inspect repo reachability, privacy, secrets, state files, and workflow."""
        if not self.settings.repo:
            return RemoteRepoSnapshot(
                reachable=False,
                github_auth_source="none",
                detail="GitHub repository is not configured",
            )
        try:
            repo = validate_repo_slug(self.settings.repo)
        except ValueError as exc:
            return RemoteRepoSnapshot(
                reachable=False,
                github_auth_source="none",
                detail=str(exc),
            )

        token, auth_source = self.resolve_token()
        details: List[str] = []

        def _probe_repo() -> Tuple[bool, Optional[bool], str]:
            url = f"{self.settings.api_base}/repos/{repo}"
            try:
                status, body, _headers = self._request_with_headers(
                    "GET",
                    url,
                    token=token,
                    mark_unknown_pat_if_absent=(auth_source != "gh_cli"),
                )
            except Exception as exc:
                return (False, None, f"repo: {_scrub_sensitive(str(exc), token)}")
            if status == 200:
                payload = _decode_json_bytes(body)
                if isinstance(payload, Mapping) and "private" in payload:
                    return (True, bool(payload["private"]), "")
                return (True, None, "repo: missing private flag")
            err_detail = _scrub_sensitive(_extract_api_error_detail(status, body), token)
            return (False, None, f"repo: {err_detail}")

        def _probe_secrets() -> Tuple[Optional[Set[str]], str]:
            return self.list_actions_secrets(token=token, auth_source=auth_source)

        def _probe_heartbeat() -> Optional[HeartbeatState]:
            hb, _sha = self.fetch_heartbeat(token=token)
            return hb

        def _probe_cloud_state() -> Optional[CloudState]:
            cs, _sha = self.fetch_cloud_state(token=token)
            return cs

        def _probe_workflow() -> Tuple[str, Optional[str], str]:
            return self._probe_workflow_state(repo, token)

        with ThreadPoolExecutor(max_workers=5) as executor:
            fut_repo = executor.submit(_probe_repo)
            fut_secrets = executor.submit(_probe_secrets)
            fut_hb = executor.submit(_probe_heartbeat)
            fut_cs = executor.submit(_probe_cloud_state)
            fut_wf = executor.submit(_probe_workflow)

            reachable, is_private, repo_note = fut_repo.result()
            if repo_note:
                details.append(repo_note)

            secret_names, secret_note = fut_secrets.result()
            if secret_names is None and secret_note:
                details.append(f"secrets: {secret_note}")

            cloud_hb = fut_hb.result()
            cloud_state = fut_cs.result()
            workflow_state, last_wf_run_utc, wf_note = fut_wf.result()
            if wf_note:
                details.append(f"workflow: {wf_note}")

        secret_set = secret_names or set()
        return RemoteRepoSnapshot(
            reachable=reachable,
            is_private=is_private,
            has_cloud_release_secret=(SECRET_RELEASE_TOKEN in secret_set),
            has_cloud_notify_secret=(SECRET_CLOUD_NOTIFY in secret_set),
            has_post_release_secret=(SECRET_POST_RELEASE in secret_set),
            github_auth_source=auth_source,
            cloud_heartbeat=cloud_hb,
            cloud_state=cloud_state,
            pat_expiry=self.last_pat_expiry,
            workflow_state=workflow_state,
            last_workflow_run_utc=last_wf_run_utc,
            detail="; ".join(details),
        )

    def enable_workflow(self, workflow_filename: Optional[str] = None) -> SyncResult:
        """One-click re-enable a GitHub Actions workflow (e.g. after 60-day inactivity)."""
        repo = validate_repo_slug(self.settings.repo)
        token, _source = self.resolve_token()
        if not token:
            return SyncResult(
                ok=False,
                action="enable_workflow",
                detail="No GitHub authentication token available",
            )

        wf = urllib.parse.quote(workflow_filename or self.settings.workflow_filename, safe="")
        url = f"{self.settings.api_base}/repos/{repo}/actions/workflows/{wf}/enable"
        try:
            status, body, _headers = self._request_with_headers("PUT", url, token=token)
        except Exception as exc:
            return SyncResult(
                ok=False,
                action="enable_workflow",
                detail=_scrub_sensitive(str(exc), token),
                pat_expiry=self.last_pat_expiry,
            )

        if status in (200, 204):
            return SyncResult(
                ok=True,
                action="enable_workflow",
                detail=f"Workflow {workflow_filename or self.settings.workflow_filename} enabled",
                http_status=status,
                pat_expiry=self.last_pat_expiry,
                updated_at_utc=format_utc_datetime(self._clock_fn()),
            )
        return SyncResult(
            ok=False,
            action="enable_workflow",
            detail=_scrub_sensitive(_extract_api_error_detail(status, body), token),
            http_status=status,
            pat_expiry=self.last_pat_expiry,
        )

    # -----------------------------------------------------------------------
    # 4. Atomic Upload-Before-Delete Release Asset Sync
    # -----------------------------------------------------------------------

    def _ensure_release(
        self,
        repo: str,
        token: str,
        tag: str,
        release_name: str,
        release_body: str,
    ) -> Tuple[Optional[Dict[str, Any]], int, str]:
        """Fetch existing release by tag, or create it if 404."""
        quoted_tag = urllib.parse.quote(tag, safe="")
        get_url = f"{self.settings.api_base}/repos/{repo}/releases/tags/{quoted_tag}"
        status, body, _headers = self._request_with_headers("GET", get_url, token=token)
        if status == 200:
            payload = _decode_json_bytes(body)
            if isinstance(payload, dict):
                return (payload, 200, "existing")
            return (None, 200, "Invalid release JSON payload")

        if status != 404:
            return (None, status, _scrub_sensitive(_extract_api_error_detail(status, body), token))

        create_url = f"{self.settings.api_base}/repos/{repo}/releases"
        create_payload = {
            "tag_name": tag,
            "target_commitish": self.settings.branch,
            "name": release_name,
            "body": release_body,
            "draft": False,
            "prerelease": False,
        }
        c_status, c_body, _c_headers = self._request_with_headers(
            "POST",
            create_url,
            token=token,
            json_body=create_payload,
        )
        if c_status in (200, 201):
            created = _decode_json_bytes(c_body)
            if isinstance(created, dict):
                return (created, c_status, "created")
            return (None, c_status, "Invalid created release JSON payload")

        return (
            None,
            c_status,
            _scrub_sensitive(_extract_api_error_detail(c_status, c_body), token),
        )

    def _upload_release_asset_stream(
        self,
        upload_base_url: str,
        token: str,
        *,
        remote_name: str,
        file_path: Optional[Path] = None,
        memory_bytes: Optional[bytes] = None,
        progress_cb: Optional[Callable[[str, int, int], None]] = None,
    ) -> Tuple[Optional[int], int, int, str]:
        """Upload one release asset (streaming from disk or bytes) and verify HTTP 201 + size."""
        sep = "&" if "?" in upload_base_url else "?"
        upload_url = f"{upload_base_url}{sep}name={urllib.parse.quote(remote_name, safe='')}"
        content_type = _guess_content_type(remote_name)

        if memory_bytes is not None:
            expected_size = len(memory_bytes)
            extra_headers = {
                "Content-Type": content_type,
                "Content-Length": str(expected_size),
            }
            status, body, _headers = self._request_with_headers(
                "POST",
                upload_url,
                token=token,
                raw_body=memory_bytes,
                extra_headers=extra_headers,
            )
            if progress_cb is not None:
                progress_cb(remote_name, expected_size, expected_size)
        else:
            assert file_path is not None
            expected_size = file_path.stat().st_size
            extra_headers = {
                "Content-Type": content_type,
                "Content-Length": str(expected_size),
            }
            if expected_size == 0:
                status, body, _headers = self._request_with_headers(
                    "POST",
                    upload_url,
                    token=token,
                    raw_body=b"",
                    extra_headers=extra_headers,
                )
                if progress_cb is not None:
                    progress_cb(remote_name, 0, 0)
            else:
                with _StreamingFileReader(
                    file_path, remote_name, progress_cb=progress_cb
                ) as reader:
                    status, body, _headers = self._request_with_headers(
                        "POST",
                        upload_url,
                        token=token,
                        raw_body=reader,  # type: ignore[arg-type]
                        extra_headers=extra_headers,
                    )

        if status != 201:
            return (
                None,
                status,
                expected_size,
                _scrub_sensitive(_extract_api_error_detail(status, body), token),
            )

        payload = _decode_json_bytes(body)
        if not isinstance(payload, Mapping):
            return (None, status, expected_size, "Upload response was not valid JSON")

        asset_id_raw = payload.get("id")
        asset_id = int(asset_id_raw) if asset_id_raw is not None else None
        remote_size_raw = payload.get("size")
        if remote_size_raw is None or int(remote_size_raw) != expected_size:
            return (
                asset_id,
                status,
                expected_size,
                f"Uploaded asset byte-count mismatch for {remote_name}: "
                f"expected {expected_size}, got {remote_size_raw}",
            )

        return (asset_id, status, expected_size, "ok")

    def _delete_release_asset(self, repo: str, token: str, asset_id: int) -> Tuple[bool, int]:
        url = f"{self.settings.api_base}/repos/{repo}/releases/assets/{asset_id}"
        try:
            status, _body, _headers = self._request_with_headers("DELETE", url, token=token)
            return (status in (200, 204, 404), status)
        except Exception:
            return (False, 0)

    def _rename_release_asset(
        self,
        repo: str,
        token: str,
        asset_id: int,
        new_name: str,
    ) -> Tuple[bool, int, str]:
        url = f"{self.settings.api_base}/repos/{repo}/releases/assets/{asset_id}"
        try:
            status, body, _headers = self._request_with_headers(
                "PATCH",
                url,
                token=token,
                json_body={"name": new_name},
            )
        except Exception as exc:
            return (False, 0, _scrub_sensitive(str(exc), token))
        if status == 200:
            return (True, 200, "ok")
        return (False, status, _scrub_sensitive(_extract_api_error_detail(status, body), token))

    def sync_release_artifacts(
        self,
        artifacts: List[Path],
        checksums_path: Path,
        restore_guide_path: Optional[Path] = None,
        audit_report_path: Optional[Path] = None,
        release_body: str = "",
        *,
        tag: Optional[str] = None,
        release_name: Optional[str] = None,
        extra_metadata_paths: Optional[Sequence[Path]] = None,
        progress_cb: Optional[Callable[[str, int, int], None]] = None,
    ) -> ReleaseSyncResult:
        """Atomically upload new release assets and prune old ones ONLY after 100% success.

        Guarantees:
          1. Never deletes ANY pre-existing release asset before ALL new archive and
             metadata assets return HTTP 201 with verified exact byte counts.
          2. Streams archive files from disk in constant low memory.
          3. On mid-upload failure, cleans up only partial newly-uploaded assets from
             the failed attempt while leaving all pre-existing verified assets intact.
          4. Companion metadata assets (e.g. standalone_decrypt.py, SHA256SUMS.txt,
             RESTORE-GUIDE.md, audit-report.json) preserve canonical filenames via
             staging rename rather than timestamped archive names.
        """
        effective_tag = (tag or self.settings.release_tag).strip() or "latest-backup"
        effective_name = (release_name or self.settings.release_name).strip() or effective_tag

        try:
            repo = validate_repo_slug(self.settings.repo)
        except ValueError as exc:
            return ReleaseSyncResult(ok=False, tag=effective_tag, detail=str(exc))

        if not artifacts:
            return ReleaseSyncResult(
                ok=False, tag=effective_tag, detail="No archive artifacts provided"
            )

        checksum_file = Path(checksums_path)
        optional_meta: List[Path] = []
        seen_meta_names: Set[str] = {checksum_file.name.lower()}

        def _add_optional_meta(p: Path) -> None:
            key = p.name.lower()
            if key not in seen_meta_names:
                seen_meta_names.add(key)
                optional_meta.append(p)

        if restore_guide_path is not None:
            _add_optional_meta(Path(restore_guide_path))
        if audit_report_path is not None:
            _add_optional_meta(Path(audit_report_path))
        if extra_metadata_paths:
            for meta_p in extra_metadata_paths:
                _add_optional_meta(Path(meta_p))

        # Partition archive payloads vs canonical-name companion files (e.g. standalone_decrypt.py)
        # so companion scripts/metadata are NEVER timestamp-mangled or uploaded twice.
        archive_paths: List[Path] = []
        for raw_art in artifacts:
            art_path = Path(raw_art)
            art_name_low = art_path.name.lower()
            if art_name_low in seen_meta_names or art_name_low in _CANONICAL_METADATA_NAMES:
                _add_optional_meta(art_path)
            else:
                archive_paths.append(art_path)

        for path in [*archive_paths, checksum_file, *optional_meta]:
            if not path.is_file():
                return ReleaseSyncResult(
                    ok=False,
                    tag=effective_tag,
                    detail=f"Missing required upload artifact: {path.name}",
                )

        if not archive_paths:
            return ReleaseSyncResult(
                ok=False, tag=effective_tag, detail="No archive artifacts provided"
            )

        token, _source = self.resolve_token()
        if not token:
            return ReleaseSyncResult(
                ok=False,
                tag=effective_tag,
                detail="No GitHub authentication token available",
            )

        archive_sha256 = _sha256_file(archive_paths[0])

        try:
            release_data, rel_status, rel_detail = self._ensure_release(
                repo, token, effective_tag, effective_name, release_body
            )
        except Exception as exc:
            return ReleaseSyncResult(
                ok=False,
                tag=effective_tag,
                archive_sha256=archive_sha256,
                detail=_scrub_sensitive(str(exc), token),
                pat_expiry=self.last_pat_expiry,
            )

        if release_data is None:
            return ReleaseSyncResult(
                ok=False,
                tag=effective_tag,
                archive_sha256=archive_sha256,
                detail=rel_detail,
                http_status=rel_status,
                pat_expiry=self.last_pat_expiry,
            )

        release_id = int(release_data["id"])
        release_url = str(release_data.get("html_url", ""))
        raw_upload_url = str(release_data.get("upload_url", "")).strip()
        if raw_upload_url:
            upload_base_url = _strip_upload_url_template(raw_upload_url)
        else:
            upload_base_url = (
                f"{self.settings.upload_api_base}/repos/{repo}/releases/{release_id}/assets"
            )

        existing_assets: List[Dict[str, Any]] = [
            dict(a)
            for a in (release_data.get("assets") or [])
            if isinstance(a, Mapping) and a.get("id") is not None and a.get("name")
        ]
        existing_by_name: Dict[str, Dict[str, Any]] = {
            str(a["name"]): a for a in existing_assets
        }
        reserved_names: Set[str] = set(existing_by_name.keys())
        timestamp_tag = self._clock_fn().astimezone(timezone.utc).strftime("%Y%m%d-%H%M%S")

        # Plan unique versioned remote names for every archive artifact (zero collisions).
        archive_upload_plan: List[Tuple[Path, str]] = []
        archive_name_map: Dict[str, str] = {}
        archive_stems: Set[str] = set()
        for local_path in archive_paths:
            remote_name = _versioned_archive_name(
                local_path.name, timestamp_tag, reserved_names
            )
            reserved_names.add(remote_name)
            archive_upload_plan.append((local_path, remote_name))
            archive_name_map[local_path.name] = remote_name
            archive_stems.add(_extract_archive_stem(local_path.name))

        # Plan metadata uploads (stage under unique name if colliding so ZERO deletes
        # happen before 100% of uploads complete & verify HTTP 201 + byte count).
        checksum_bytes = _rewrite_checksums_for_remote_names(
            checksum_file.read_bytes(), archive_name_map
        )
        # (canonical_name, upload_name, file_path_or_None, memory_bytes_or_None, collided_old_asset)
        meta_upload_plan: List[
            Tuple[str, str, Optional[Path], Optional[bytes], Optional[Dict[str, Any]]]
        ] = []

        meta_inputs: List[Tuple[str, Optional[Path], Optional[bytes]]] = [
            (checksum_file.name, None, checksum_bytes),
            *[(p.name, p, None) for p in optional_meta],
        ]
        for canonical_name, path_obj, mem_bytes in meta_inputs:
            existing_meta = existing_by_name.get(canonical_name)
            if existing_meta is not None:
                staged_name = f"{canonical_name}.staging-{timestamp_tag}"
                idx = 2
                while staged_name in reserved_names:
                    staged_name = f"{canonical_name}.staging-{timestamp_tag}-{idx}"
                    idx += 1
                reserved_names.add(staged_name)
                meta_upload_plan.append(
                    (canonical_name, staged_name, path_obj, mem_bytes, existing_meta)
                )
            else:
                reserved_names.add(canonical_name)
                meta_upload_plan.append(
                    (canonical_name, canonical_name, path_obj, mem_bytes, None)
                )

        # Phase 1: Upload ALL new archive + metadata assets (ZERO deletes of pre-existing assets!)
        newly_uploaded_ids: List[int] = []
        uploaded_final_names: List[str] = []
        staged_renames: List[Tuple[int, str, Dict[str, Any]]] = []
        total_bytes = 0
        last_http_status = 201

        def _rollback_new_partials() -> None:
            for new_id in newly_uploaded_ids:
                self._delete_release_asset(repo, token, new_id)

        try:
            for local_path, remote_name in archive_upload_plan:
                asset_id, status, size_bytes, detail = self._upload_release_asset_stream(
                    upload_base_url,
                    token,
                    remote_name=remote_name,
                    file_path=local_path,
                    progress_cb=progress_cb,
                )
                last_http_status = status
                if asset_id is not None:
                    newly_uploaded_ids.append(asset_id)
                if detail != "ok":
                    _rollback_new_partials()
                    return ReleaseSyncResult(
                        ok=False,
                        tag=effective_tag,
                        release_id=release_id,
                        release_url=release_url,
                        uploaded_assets=[],
                        deleted_old_assets=[],
                        archive_sha256=archive_sha256,
                        total_bytes=0,
                        detail=detail,
                        http_status=status,
                        pat_expiry=self.last_pat_expiry,
                    )
                total_bytes += size_bytes
                uploaded_final_names.append(remote_name)

            for canonical_name, upload_name, path_obj, mem_bytes, collided_old in meta_upload_plan:
                asset_id, status, size_bytes, detail = self._upload_release_asset_stream(
                    upload_base_url,
                    token,
                    remote_name=upload_name,
                    file_path=path_obj,
                    memory_bytes=mem_bytes,
                    progress_cb=progress_cb,
                )
                last_http_status = status
                if asset_id is not None:
                    newly_uploaded_ids.append(asset_id)
                if detail != "ok":
                    _rollback_new_partials()
                    return ReleaseSyncResult(
                        ok=False,
                        tag=effective_tag,
                        release_id=release_id,
                        release_url=release_url,
                        uploaded_assets=[],
                        deleted_old_assets=[],
                        archive_sha256=archive_sha256,
                        total_bytes=0,
                        detail=detail,
                        http_status=status,
                        pat_expiry=self.last_pat_expiry,
                    )
                total_bytes += size_bytes
                uploaded_final_names.append(canonical_name)
                if collided_old is not None and asset_id is not None:
                    staged_renames.append((asset_id, canonical_name, collided_old))
        except Exception as exc:
            _rollback_new_partials()
            return ReleaseSyncResult(
                ok=False,
                tag=effective_tag,
                release_id=release_id,
                release_url=release_url,
                uploaded_assets=[],
                deleted_old_assets=[],
                archive_sha256=archive_sha256,
                total_bytes=0,
                detail=_scrub_sensitive(str(exc), token),
                pat_expiry=self.last_pat_expiry,
            )

        # Phase 2: ALL new assets verified HTTP 201 + byte count!
        # Now finalize collided metadata renames and prune superseded old archive assets.
        deleted_old_assets: List[str] = []
        deleted_ids: Set[int] = set()
        new_id_set = set(newly_uploaded_ids)
        rename_errors: List[str] = []
        rename_http_status: Optional[int] = None

        for new_asset_id, canonical_name, old_meta_asset in staged_renames:
            old_id = int(old_meta_asset["id"])
            ok_del, del_status = self._delete_release_asset(repo, token, old_id)
            if ok_del:
                deleted_ids.add(old_id)
                deleted_old_assets.append(str(old_meta_asset["name"]))
                try:
                    ok_ren, ren_status, ren_detail = self._rename_release_asset(
                        repo, token, new_asset_id, canonical_name
                    )
                except Exception as exc:
                    ok_ren, ren_status, ren_detail = (
                        False,
                        0,
                        _scrub_sensitive(str(exc), token),
                    )
                if not ok_ren:
                    rename_errors.append(f"{canonical_name}: {ren_detail}")
                    if ren_status:
                        rename_http_status = ren_status
            else:
                rename_errors.append(
                    f"{canonical_name}: failed deleting superseded asset (HTTP {del_status})"
                )
                if del_status:
                    rename_http_status = del_status

        canonical_meta_lower = {
            canonical_name.lower() for canonical_name, *_rest in meta_upload_plan
        }
        for old_asset in existing_assets:
            old_id = int(old_asset["id"])
            old_name = str(old_asset["name"])
            if old_id in new_id_set or old_id in deleted_ids:
                continue
            is_legacy_mangled_meta = any(
                old_name.lower().startswith(f"{meta_low}-")
                and _TIMESTAMP_TAG_RE.search(old_name[len(meta_low) + 1 :]) is not None
                for meta_low in canonical_meta_lower
            )
            if is_legacy_mangled_meta or _is_superseded_archive_asset(old_name, archive_stems):
                ok_del, _del_status = self._delete_release_asset(repo, token, old_id)
                if ok_del:
                    deleted_ids.add(old_id)
                    deleted_old_assets.append(old_name)

        if rename_errors:
            return ReleaseSyncResult(
                ok=False,
                tag=effective_tag,
                release_id=release_id,
                release_url=release_url,
                uploaded_assets=uploaded_final_names,
                deleted_old_assets=deleted_old_assets,
                archive_sha256=archive_sha256,
                total_bytes=total_bytes,
                detail=(
                    "Uploaded release assets, but failed finalizing canonical metadata names: "
                    + "; ".join(rename_errors)
                ),
                http_status=rename_http_status or last_http_status,
                pat_expiry=self.last_pat_expiry,
            )

        # Phase 3: Update release description if provided on an existing release.
        if release_body and rel_detail == "existing":
            patch_url = f"{self.settings.api_base}/repos/{repo}/releases/{release_id}"
            try:
                self._request_with_headers(
                    "PATCH",
                    patch_url,
                    token=token,
                    json_body={"name": effective_name, "body": release_body},
                )
            except Exception:
                pass

        return ReleaseSyncResult(
            ok=True,
            tag=effective_tag,
            release_id=release_id,
            release_url=release_url,
            uploaded_assets=uploaded_final_names,
            deleted_old_assets=deleted_old_assets,
            archive_sha256=archive_sha256,
            total_bytes=total_bytes,
            detail=(
                f"Uploaded {len(uploaded_final_names)} asset(s) atomically; "
                f"removed {len(deleted_old_assets)} superseded asset(s)"
            ),
            http_status=last_http_status,
            pat_expiry=self.last_pat_expiry,
        )

    # -----------------------------------------------------------------------
    # 5. Pure-API Secret Writer, Repo Bootstrap, Heartbeat Push & Public Flip
    # -----------------------------------------------------------------------

    def set_actions_secret(self, secret_name: str, secret_value: str) -> SyncResult:
        """Set a GitHub Actions repository secret via SealedBox REST API or `gh` stdin fallback."""
        name = secret_name.strip()
        if not name or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            return SyncResult(
                ok=False,
                action="set_actions_secret",
                detail=f"Invalid GitHub Actions secret name: {secret_name!r}",
            )

        repo = validate_repo_slug(self.settings.repo)
        token, auth_source = self.resolve_token()
        api_error = ""
        last_status: Optional[int] = None

        if token and not _is_pat_known_no_secrets_scope(repo, token):
            pk_url = f"{self.settings.api_base}/repos/{repo}/actions/secrets/public-key"
            try:
                pk_status, pk_body, _pk_headers = self._request_with_headers(
                    "GET",
                    pk_url,
                    token=token,
                    track_pat_expiry=(auth_source != "gh_cli"),
                )
                last_status = pk_status
                if pk_status == 200:
                    pk_data = _decode_json_bytes(pk_body)
                    if isinstance(pk_data, Mapping) and pk_data.get("key") and pk_data.get(
                        "key_id"
                    ):
                        encrypted_b64 = encrypt_github_secret(
                            str(pk_data["key"]), secret_value
                        )
                        put_url = (
                            f"{self.settings.api_base}/repos/{repo}/actions/secrets/{name}"
                        )
                        put_status, put_body, _put_headers = self._request_with_headers(
                            "PUT",
                            put_url,
                            token=token,
                            json_body={
                                "encrypted_value": encrypted_b64,
                                "key_id": str(pk_data["key_id"]),
                            },
                            track_pat_expiry=(auth_source != "gh_cli"),
                        )
                        last_status = put_status
                        if put_status in (201, 204):
                            return SyncResult(
                                ok=True,
                                action="set_actions_secret",
                                detail=f"Set secret {name} via GitHub API",
                                http_status=put_status,
                                pat_expiry=self.last_pat_expiry,
                                updated_at_utc=format_utc_datetime(self._clock_fn()),
                            )
                        if put_status == 403:
                            _mark_pat_no_secrets_scope(repo, token)
                        api_error = _scrub_sensitive(
                            _extract_api_error_detail(put_status, put_body),
                            token,
                            secret_value,
                        )
                    else:
                        api_error = "Invalid public-key payload from GitHub API"
                else:
                    if pk_status == 403:
                        _mark_pat_no_secrets_scope(repo, token)
                    api_error = _scrub_sensitive(
                        _extract_api_error_detail(pk_status, pk_body),
                        token,
                        secret_value,
                    )
            except SecretEncryptionUnavailableError as exc:
                api_error = str(exc)
            except Exception as exc:
                api_error = _scrub_sensitive(str(exc), token, secret_value)
        elif token:
            api_error = "PAT cached as lacking Actions Secrets write scope"
        else:
            api_error = "No GitHub token available"

        # Clean fallback to `gh secret set` via stdin (secret NEVER passed as CLI argument!)
        if self.settings.allow_gh_cli_fallback:
            outcome = self._subprocess_runner(
                ["gh", "secret", "set", name, "--repo", repo],
                secret_value,
                self._effective_subprocess_env(),
                self.settings.timeout_seconds,
            )
            if outcome.returncode == 0:
                return SyncResult(
                    ok=True,
                    action="set_actions_secret",
                    detail=f"Set secret {name} via gh CLI fallback",
                    http_status=last_status,
                    pat_expiry=self.last_pat_expiry,
                    updated_at_utc=format_utc_datetime(self._clock_fn()),
                )
            gh_err = _scrub_sensitive(
                outcome.stderr.strip() or f"gh secret set exited {outcome.returncode}",
                token,
                secret_value,
            )
            combined = f"{api_error}; gh fallback failed: {gh_err}" if api_error else gh_err
            return SyncResult(
                ok=False,
                action="set_actions_secret",
                detail=combined,
                http_status=last_status,
                pat_expiry=self.last_pat_expiry,
            )

        return SyncResult(
            ok=False,
            action="set_actions_secret",
            detail=api_error or "Failed to set GitHub Actions secret",
            http_status=last_status,
            pat_expiry=self.last_pat_expiry,
        )

    def _put_repo_text_file(
        self,
        repo: str,
        token: str,
        file_path: str,
        content: str,
        commit_message: str,
        *,
        max_conflict_retries: int = 2,
        skip_if_unchanged: bool = False,
    ) -> Tuple[bool, Optional[str], int, str, bool]:
        """Write a UTF-8 file via Contents API with 409 SHA-conflict refetch-and-retry.

        Returns (ok, commit_sha, http_status, detail, was_skipped).
        """
        safe_path = _sanitize_repo_file_path(file_path)
        quoted_path = urllib.parse.quote(safe_path, safe="/")
        put_url = f"{self.settings.api_base}/repos/{repo}/contents/{quoted_path}"
        content_b64 = base64.b64encode(content.encode("utf-8")).decode("ascii")

        last_status = 0
        last_detail = ""
        for attempt in range(max_conflict_retries + 1):
            existing_text, existing_sha, get_status, get_detail = self._fetch_repo_file_content(
                repo, safe_path, token
            )
            if get_status not in (200, 404):
                return (False, None, get_status, get_detail, False)
            if skip_if_unchanged and get_status == 200 and existing_text == content:
                return (True, None, 200, "unchanged", True)

            payload: Dict[str, Any] = {
                "message": commit_message,
                "content": content_b64,
                "branch": self.settings.branch,
            }
            if existing_sha:
                payload["sha"] = existing_sha

            try:
                status, body, _headers = self._request_with_headers(
                    "PUT",
                    put_url,
                    token=token,
                    json_body=payload,
                )
            except Exception as exc:
                return (False, None, 0, _scrub_sensitive(str(exc), token), False)

            last_status = status
            if status in (200, 201):
                parsed = _decode_json_bytes(body)
                commit_sha: Optional[str] = None
                if isinstance(parsed, Mapping):
                    commit_obj = parsed.get("commit")
                    if isinstance(commit_obj, Mapping) and commit_obj.get("sha"):
                        commit_sha = str(commit_obj["sha"])
                return (True, commit_sha, status, "ok", False)

            last_detail = _scrub_sensitive(_extract_api_error_detail(status, body), token)
            if status == 409 and attempt < max_conflict_retries:
                continue
            return (False, None, status, last_detail, False)

        return (False, None, last_status, last_detail or "409 conflict retries exhausted", False)

    def _commit_files_via_git_data_api(
        self,
        repo: str,
        token: str,
        files: Mapping[str, str],
        commit_message: str,
    ) -> Tuple[Optional[str], int, str]:
        """Create a single atomic commit over existing branch HEAD via Git Data API."""
        ref_path = urllib.parse.quote(f"heads/{self.settings.branch}", safe="/")
        ref_url = f"{self.settings.api_base}/repos/{repo}/git/ref/{ref_path}"
        r_status, r_body, _r_hdrs = self._request_with_headers("GET", ref_url, token=token)
        if r_status != 200:
            return (None, r_status, _extract_api_error_detail(r_status, r_body))
        ref_data = _decode_json_bytes(r_body)
        if not isinstance(ref_data, Mapping):
            return (None, r_status, "Invalid ref payload")
        head_sha = str((ref_data.get("object") or {}).get("sha", "")).strip()
        if not head_sha:
            return (None, r_status, "Missing HEAD commit SHA")

        commit_url = f"{self.settings.api_base}/repos/{repo}/git/commits/{head_sha}"
        c_status, c_body, _c_hdrs = self._request_with_headers("GET", commit_url, token=token)
        if c_status != 200:
            return (None, c_status, _extract_api_error_detail(c_status, c_body))
        commit_data = _decode_json_bytes(c_body)
        if not isinstance(commit_data, Mapping):
            return (None, c_status, "Invalid commit payload")
        base_tree_sha = str((commit_data.get("tree") or {}).get("sha", "")).strip()
        if not base_tree_sha:
            return (None, c_status, "Missing base tree SHA")

        tree_entries: List[Dict[str, Any]] = []
        blobs_url = f"{self.settings.api_base}/repos/{repo}/git/blobs"
        for raw_path in sorted(files.keys()):
            safe_path = _sanitize_repo_file_path(raw_path)
            b_status, b_body, _b_hdrs = self._request_with_headers(
                "POST",
                blobs_url,
                token=token,
                json_body={"content": files[raw_path], "encoding": "utf-8"},
            )
            if b_status not in (200, 201):
                return (None, b_status, _extract_api_error_detail(b_status, b_body))
            b_data = _decode_json_bytes(b_body)
            if not isinstance(b_data, Mapping) or not b_data.get("sha"):
                return (None, b_status, f"Missing blob SHA for {safe_path}")
            tree_entries.append(
                {
                    "path": safe_path,
                    "mode": "100644",
                    "type": "blob",
                    "sha": str(b_data["sha"]),
                }
            )

        trees_url = f"{self.settings.api_base}/repos/{repo}/git/trees"
        t_status, t_body, _t_hdrs = self._request_with_headers(
            "POST",
            trees_url,
            token=token,
            json_body={"base_tree": base_tree_sha, "tree": tree_entries},
        )
        if t_status not in (200, 201):
            return (None, t_status, _extract_api_error_detail(t_status, t_body))
        t_data = _decode_json_bytes(t_body)
        if not isinstance(t_data, Mapping) or not t_data.get("sha"):
            return (None, t_status, "Missing new tree SHA")

        new_commit_url = f"{self.settings.api_base}/repos/{repo}/git/commits"
        nc_status, nc_body, _nc_hdrs = self._request_with_headers(
            "POST",
            new_commit_url,
            token=token,
            json_body={
                "message": commit_message,
                "tree": str(t_data["sha"]),
                "parents": [head_sha],
            },
        )
        if nc_status not in (200, 201):
            return (None, nc_status, _extract_api_error_detail(nc_status, nc_body))
        nc_data = _decode_json_bytes(nc_body)
        if not isinstance(nc_data, Mapping) or not nc_data.get("sha"):
            return (None, nc_status, "Missing new commit SHA")
        new_commit_sha = str(nc_data["sha"])

        patch_ref_url = f"{self.settings.api_base}/repos/{repo}/git/refs/{ref_path}"
        p_status, p_body, _p_hdrs = self._request_with_headers(
            "PATCH",
            patch_ref_url,
            token=token,
            json_body={"sha": new_commit_sha, "force": False},
        )
        if p_status != 200:
            return (None, p_status, _extract_api_error_detail(p_status, p_body))

        return (new_commit_sha, 200, "ok")

    def bootstrap_private_repo(
        self,
        files: Mapping[str, str],
        commit_message: str = "chore(deadman): bootstrap private continuity repository",
        *,
        atomic_commit: bool = False,
    ) -> SyncResult:
        """Bootstrap continuity files via pure GitHub REST API (zero local git clone required).

        FAIL-CLOSED: Verifies repository exists AND `private === True` before writing
        any file. Immediately refuses to write to any public or unreachable repository.
        """
        if not files:
            return SyncResult(
                ok=False,
                action="bootstrap_private_repo",
                detail="No bootstrap files provided",
            )

        try:
            repo = validate_repo_slug(self.settings.repo)
            normalized_files = {_sanitize_repo_file_path(k): v for k, v in files.items()}
        except ValueError as exc:
            return SyncResult(
                ok=False,
                action="bootstrap_private_repo",
                detail=str(exc),
            )

        token, _source = self.resolve_token()
        if not token:
            return SyncResult(
                ok=False,
                action="bootstrap_private_repo",
                detail="No GitHub authentication token available",
            )

        # Mandatory fail-closed privacy verification
        repo_url = f"{self.settings.api_base}/repos/{repo}"
        try:
            status, body, _headers = self._request_with_headers("GET", repo_url, token=token)
        except Exception as exc:
            return SyncResult(
                ok=False,
                action="bootstrap_private_repo",
                detail=_scrub_sensitive(str(exc), token),
                pat_expiry=self.last_pat_expiry,
            )

        if status != 200:
            return SyncResult(
                ok=False,
                action="bootstrap_private_repo",
                detail=_scrub_sensitive(_extract_api_error_detail(status, body), token),
                http_status=status,
                pat_expiry=self.last_pat_expiry,
            )

        repo_data = _decode_json_bytes(body)
        if not isinstance(repo_data, Mapping) or repo_data.get("private") is not True:
            return SyncResult(
                ok=False,
                action="bootstrap_private_repo",
                detail=(
                    f"Fail-closed: refused to bootstrap repository {repo!r} because "
                    "private is not True"
                ),
                http_status=status,
                pat_expiry=self.last_pat_expiry,
            )

        if atomic_commit:
            try:
                sha, git_status, _git_detail = self._commit_files_via_git_data_api(
                    repo, token, normalized_files, commit_message
                )
                if sha is not None:
                    return SyncResult(
                        ok=True,
                        action="bootstrap_private_repo",
                        detail=f"Committed {len(normalized_files)} file(s) atomically",
                        commit_sha=sha,
                        http_status=git_status,
                        pat_expiry=self.last_pat_expiry,
                        updated_at_utc=format_utc_datetime(self._clock_fn()),
                    )
            except Exception:
                # Fall through cleanly to Contents API (e.g. empty repository without HEAD)
                pass

        written = 0
        skipped = 0
        last_commit_sha: Optional[str] = None
        last_http_status = 200

        for path in sorted(normalized_files.keys()):
            ok, c_sha, f_status, f_detail, was_skipped = self._put_repo_text_file(
                repo,
                token,
                path,
                normalized_files[path],
                commit_message,
                max_conflict_retries=1,
                skip_if_unchanged=True,
            )
            last_http_status = f_status
            if not ok:
                return SyncResult(
                    ok=False,
                    action="bootstrap_private_repo",
                    detail=f"Failed writing {path}: {f_detail}",
                    commit_sha=last_commit_sha,
                    http_status=f_status,
                    pat_expiry=self.last_pat_expiry,
                )
            if was_skipped:
                skipped += 1
            else:
                written += 1
                if c_sha:
                    last_commit_sha = c_sha

        return SyncResult(
            ok=True,
            action="bootstrap_private_repo",
            detail=f"Bootstrapped {written} file(s) ({skipped} unchanged)",
            commit_sha=last_commit_sha,
            http_status=last_http_status,
            pat_expiry=self.last_pat_expiry,
            updated_at_utc=format_utc_datetime(self._clock_fn()),
        )

    def push_heartbeat(
        self,
        hb: HeartbeatState,
        commit_message: Optional[str] = None,
        *,
        max_conflict_retries: int = 2,
    ) -> SyncResult:
        """Push HeartbeatState to state/heartbeat.json with 409 SHA-conflict refetch-and-retry."""
        try:
            repo = validate_repo_slug(self.settings.repo)
        except ValueError as exc:
            return SyncResult(ok=False, action="push_heartbeat", detail=str(exc))

        token, _source = self.resolve_token()
        if not token:
            return SyncResult(
                ok=False,
                action="push_heartbeat",
                detail="No GitHub authentication token available",
            )

        payload_text = json.dumps(hb.to_dict(), indent=2, ensure_ascii=False) + "\n"
        msg = commit_message or "chore(deadman): update heartbeat state"
        ok, commit_sha, status, detail, _skipped = self._put_repo_text_file(
            repo,
            token,
            self.settings.heartbeat_path,
            payload_text,
            msg,
            max_conflict_retries=max(0, int(max_conflict_retries)),
            skip_if_unchanged=False,
        )
        return SyncResult(
            ok=ok,
            action="push_heartbeat",
            detail="Heartbeat synced" if ok else detail,
            commit_sha=commit_sha,
            http_status=status,
            pat_expiry=self.last_pat_expiry,
            updated_at_utc=format_utc_datetime(self._clock_fn()) if ok else None,
        )

    def push_cloud_state(
        self,
        cs: CloudState,
        commit_message: Optional[str] = None,
        *,
        max_conflict_retries: int = 2,
    ) -> SyncResult:
        """Push CloudState to state/cloud_state.json with 409 SHA-conflict retry."""
        try:
            repo = validate_repo_slug(self.settings.repo)
        except ValueError as exc:
            return SyncResult(ok=False, action="push_cloud_state", detail=str(exc))

        token, _source = self.resolve_token()
        if not token:
            return SyncResult(
                ok=False,
                action="push_cloud_state",
                detail="No GitHub authentication token available",
            )

        payload_text = json.dumps(cs.to_dict(), indent=2, ensure_ascii=False) + "\n"
        msg = commit_message or "chore(deadman): update cloud watchdog state"
        ok, commit_sha, status, detail, _skipped = self._put_repo_text_file(
            repo,
            token,
            self.settings.cloud_state_path,
            payload_text,
            msg,
            max_conflict_retries=max(0, int(max_conflict_retries)),
            skip_if_unchanged=False,
        )
        return SyncResult(
            ok=ok,
            action="push_cloud_state",
            detail="Cloud state synced" if ok else detail,
            commit_sha=commit_sha,
            http_status=status,
            pat_expiry=self.last_pat_expiry,
            updated_at_utc=format_utc_datetime(self._clock_fn()) if ok else None,
        )

    def make_repo_public(
        self,
        *,
        confirm_armed: bool = True,
        expected_repo: Optional[str] = None,
        dry_run: bool = False,
    ) -> SyncResult:
        """Flip repository visibility from private to public with fail-closed safety guards."""
        try:
            repo = validate_repo_slug(self.settings.repo)
        except ValueError as exc:
            return SyncResult(ok=False, action="make_repo_public", detail=str(exc))

        if expected_repo is not None and expected_repo.strip().lower() != repo.lower():
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail=(
                    f"Fail-closed: expected_repo {expected_repo!r} does not match "
                    f"configured repo {repo!r}"
                ),
            )

        token, _source = self.resolve_token()
        if not token:
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail="No GitHub authentication token available",
            )

        repo_url = f"{self.settings.api_base}/repos/{repo}"
        try:
            status, body, _headers = self._request_with_headers("GET", repo_url, token=token)
        except Exception as exc:
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail=_scrub_sensitive(str(exc), token),
                pat_expiry=self.last_pat_expiry,
            )

        if status != 200:
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail=_scrub_sensitive(_extract_api_error_detail(status, body), token),
                http_status=status,
                pat_expiry=self.last_pat_expiry,
            )

        repo_data = _decode_json_bytes(body)
        if not isinstance(repo_data, Mapping):
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail="Invalid repository metadata payload",
                http_status=status,
                pat_expiry=self.last_pat_expiry,
            )

        if repo_data.get("private") is False:
            return SyncResult(
                ok=True,
                action="make_repo_public",
                detail="Repository is already public",
                http_status=200,
                pat_expiry=self.last_pat_expiry,
                updated_at_utc=format_utc_datetime(self._clock_fn()),
            )

        # Fail-closed remote heartbeat check (guards against remote mobile pause/disarm!)
        if confirm_armed:
            remote_hb, _sha = self.fetch_heartbeat(token=token)
            if remote_hb is None:
                return SyncResult(
                    ok=False,
                    action="make_repo_public",
                    detail="Fail-closed: unable to verify remote heartbeat state before publishing",
                    http_status=status,
                    pat_expiry=self.last_pat_expiry,
                )
            if not remote_hb.armed:
                return SyncResult(
                    ok=False,
                    action="make_repo_public",
                    detail="Fail-closed: remote heartbeat indicates switch is disarmed",
                    http_status=status,
                    pat_expiry=self.last_pat_expiry,
                )
            if remote_hb.paused:
                return SyncResult(
                    ok=False,
                    action="make_repo_public",
                    detail="Fail-closed: remote heartbeat indicates switch is paused",
                    http_status=status,
                    pat_expiry=self.last_pat_expiry,
                )

        if dry_run:
            return SyncResult(
                ok=True,
                action="make_repo_public",
                detail="Dry-run: all fail-closed safety checks passed (skipped PATCH)",
                http_status=200,
                pat_expiry=self.last_pat_expiry,
            )

        try:
            p_status, p_body, _p_headers = self._request_with_headers(
                "PATCH",
                repo_url,
                token=token,
                json_body={"private": False},
            )
        except Exception as exc:
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail=_scrub_sensitive(str(exc), token),
                pat_expiry=self.last_pat_expiry,
            )

        if p_status == 200:
            updated = _decode_json_bytes(p_body)
            if isinstance(updated, Mapping) and updated.get("private") is False:
                return SyncResult(
                    ok=True,
                    action="make_repo_public",
                    detail="Repository visibility changed to public",
                    http_status=200,
                    pat_expiry=self.last_pat_expiry,
                    updated_at_utc=format_utc_datetime(self._clock_fn()),
                )
            return SyncResult(
                ok=False,
                action="make_repo_public",
                detail="GitHub API returned 200 but repository still reports private",
                http_status=200,
                pat_expiry=self.last_pat_expiry,
            )

        return SyncResult(
            ok=False,
            action="make_repo_public",
            detail=_scrub_sensitive(_extract_api_error_detail(p_status, p_body), token),
            http_status=p_status,
            pat_expiry=self.last_pat_expiry,
        )

    def test_connectivity(self) -> ConnectivityResult:
        """Probe GitHub connectivity, measuring latency, proxy used, privacy, and PAT expiry."""
        start = time.perf_counter()
        try:
            proxy_used = self._effective_proxy_url() or "direct"
        except ValueError as exc:
            return ConnectivityResult(
                ok=False,
                latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
                proxy_used="invalid",
                http_status=None,
                is_private=None,
                detail=str(exc),
                repo=self.settings.repo,
            )

        token, auth_source = self.resolve_token()
        repo_slug = self.settings.repo.strip()
        if repo_slug:
            try:
                valid_repo = validate_repo_slug(repo_slug)
            except ValueError as exc:
                return ConnectivityResult(
                    ok=False,
                    latency_ms=round((time.perf_counter() - start) * 1000.0, 2),
                    proxy_used=proxy_used,
                    http_status=None,
                    is_private=None,
                    auth_source=auth_source,
                    repo=repo_slug,
                    detail=str(exc),
                )
            probe_url = f"{self.settings.api_base}/repos/{valid_repo}"
        else:
            probe_url = f"{self.settings.api_base}/user"

        try:
            status, body, _headers = self._request_with_headers(
                "GET",
                probe_url,
                token=token,
                mark_unknown_pat_if_absent=(auth_source != "gh_cli"),
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
        except Exception as exc:
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 2)
            return ConnectivityResult(
                ok=False,
                latency_ms=elapsed_ms,
                proxy_used=proxy_used,
                http_status=None,
                is_private=None,
                pat_expiry=self.last_pat_expiry,
                auth_source=auth_source,
                repo=repo_slug,
                detail=_scrub_sensitive(str(exc), token),
            )

        is_private: Optional[bool] = None
        if status == 200 and repo_slug:
            payload = _decode_json_bytes(body)
            if isinstance(payload, Mapping) and "private" in payload:
                is_private = bool(payload["private"])

        ok = status == 200
        detail = "ok" if ok else _scrub_sensitive(_extract_api_error_detail(status, body), token)
        return ConnectivityResult(
            ok=ok,
            latency_ms=elapsed_ms,
            proxy_used=proxy_used,
            http_status=status,
            is_private=is_private,
            pat_expiry=self.last_pat_expiry,
            auth_source=auth_source,
            repo=repo_slug,
            detail=detail,
        )


__all__ = [
    "ConnectivityResult",
    "DEFAULT_API_BASE",
    "DEFAULT_TIMEOUT_SECONDS",
    "DEFAULT_UPLOAD_API_BASE",
    "GITHUB_API_VERSION",
    "GitHubClientSettings",
    "GitHubSyncClient",
    "HttpResponse",
    "HttpTransport",
    "LOOPBACK_HOSTS",
    "ProxyConfigurationError",
    "SECRET_CLOUD_NOTIFY",
    "SECRET_POST_RELEASE",
    "SECRET_RELEASE_TOKEN",
    "SecretEncryptionUnavailableError",
    "SubprocessOutcome",
    "UrllibHttpTransport",
    "build_github_opener",
    "build_github_subprocess_env",
    "clear_pat_no_secrets_scope_cache",
    "detect_system_proxy",
    "encrypt_github_secret",
    "is_loopback_host",
    "is_loopback_url",
    "normalize_proxy_url",
    "parse_pat_expiry_header",
    "resolve_github_proxy",
    "validate_repo_slug",
]
