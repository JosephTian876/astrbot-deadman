"""Comprehensive unit tests for astrbot_deadman.core.github_sync (zero real network)."""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

import pytest
from nacl import encoding as nacl_encoding
from nacl import public as nacl_public

from astrbot_deadman.core import github_sync
from astrbot_deadman.core.github_sync import (
    SECRET_CLOUD_NOTIFY,
    SECRET_POST_RELEASE,
    SECRET_RELEASE_TOKEN,
    GitHubClientSettings,
    GitHubSyncClient,
    HttpResponse,
    ProxyConfigurationError,
    SecretEncryptionUnavailableError,
    SubprocessOutcome,
    build_github_opener,
    build_github_subprocess_env,
    clear_pat_no_secrets_scope_cache,
    detect_system_proxy,
    encrypt_github_secret,
    is_loopback_host,
    is_loopback_url,
    normalize_proxy_url,
    parse_pat_expiry_header,
    resolve_github_proxy,
    validate_repo_slug,
)
from astrbot_deadman.core.models import CloudState, HeartbeatState


@dataclass
class RecordedCall:
    method: str
    url: str
    headers: Dict[str, str]
    body_bytes: bytes
    timeout: float
    proxy_url: str


@dataclass
class FakeTransport:
    """Injectable fake HTTP transport recording every request and streaming file bodies."""

    handler: Callable[[RecordedCall], HttpResponse]
    calls: List[RecordedCall] = field(default_factory=list)
    stream_chunk_reads: List[int] = field(default_factory=list)

    def request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: Any = None,
        timeout: float = 25.0,
        proxy_url: str = "",
    ) -> HttpResponse:
        if body is None:
            raw = b""
        elif isinstance(body, (bytes, bytearray)):
            raw = bytes(body)
        elif hasattr(body, "read"):
            chunks: List[bytes] = []
            read_count = 0
            while True:
                chunk = body.read(16384)
                if not chunk:
                    break
                read_count += 1
                chunks.append(chunk)
            self.stream_chunk_reads.append(read_count)
            raw = b"".join(chunks)
        else:
            raise TypeError(f"Unexpected body type: {type(body)!r}")

        call = RecordedCall(
            method=method.upper(),
            url=url,
            headers=dict(headers),
            body_bytes=raw,
            timeout=timeout,
            proxy_url=proxy_url,
        )
        self.calls.append(call)
        return self.handler(call)


def _json_response(
    status: int,
    payload: Any,
    headers: Optional[Mapping[str, str]] = None,
) -> HttpResponse:
    hdrs = {"content-type": "application/json"}
    if headers:
        hdrs.update(headers)
    return HttpResponse(
        status=status,
        body=json.dumps(payload).encode("utf-8"),
        headers=hdrs,
    )


def _contents_file_response(
    content_str: str,
    sha: str,
    headers: Optional[Mapping[str, str]] = None,
) -> HttpResponse:
    encoded = base64.b64encode(content_str.encode("utf-8")).decode("ascii")
    return _json_response(
        200,
        {"sha": sha, "encoding": "base64", "content": encoded},
        headers=headers,
    )


@pytest.fixture(autouse=True)
def _reset_pat_cache() -> None:
    clear_pat_no_secrets_scope_cache()


# ---------------------------------------------------------------------------
# Settings & Validation
# ---------------------------------------------------------------------------


def test_settings_from_config_duck_typing_and_no_timeout_clamp() -> None:
    nested_cfg = SimpleNamespace(
        github=SimpleNamespace(
            repo="example-owner/continuity-vault",
            branch="main",
            timeout_seconds=45,
            proxy_mode="custom",
            proxy_url="http://127.0.0.1:7890",
            allow_gh_cli_fallback=False,
        )
    )
    settings = GitHubClientSettings.from_config(nested_cfg)
    assert settings.repo == "example-owner/continuity-vault"
    assert settings.timeout_seconds == 45.0
    assert settings.proxy_mode == "custom"
    assert settings.allow_gh_cli_fallback is False

    dict_settings = GitHubClientSettings.from_config(
        {"github": {"repo": "alice/vault", "timeout_seconds": 60, "proxy_mode": "direct"}}
    )
    assert dict_settings.repo == "alice/vault"
    assert dict_settings.timeout_seconds == 60.0
    assert dict_settings.proxy_mode == "direct"

    with pytest.raises(ValueError, match="Invalid proxy_mode"):
        GitHubClientSettings.from_config({"proxy_mode": "tor-magic"})

    assert validate_repo_slug("alice/my-vault.1") == "alice/my-vault.1"
    for bad in ("", "no-slash", "a/b/c", "../etc/passwd", "owner/repo?x=1"):
        with pytest.raises(ValueError):
            validate_repo_slug(bad)


# ---------------------------------------------------------------------------
# 1. Proxy Resolution & Loopback Bypass
# ---------------------------------------------------------------------------


def test_proxy_normalization_and_loopback_detection() -> None:
    assert normalize_proxy_url("") == ""
    assert normalize_proxy_url("127.0.0.1:7890") == "http://127.0.0.1:7890"
    assert normalize_proxy_url("https://proxy.example.com:8443/") == "https://proxy.example.com:8443"
    assert normalize_proxy_url("socks5h://127.0.0.1:1080") == "socks5h://127.0.0.1:1080"
    assert (
        normalize_proxy_url("http=127.0.0.1:7890;https=127.0.0.1:7891;socks=127.0.0.1:7892")
        == "http://127.0.0.1:7891"
    )
    assert normalize_proxy_url("socks=127.0.0.1:1080") == "socks5h://127.0.0.1:1080"

    with pytest.raises(ValueError, match="Unsupported proxy scheme"):
        normalize_proxy_url("ftp://proxy.example.com:21")
    with pytest.raises(ValueError, match="missing host"):
        normalize_proxy_url("http://:8080")

    assert is_loopback_host("127.0.0.1")
    assert is_loopback_host("127.0.0.42:8000")
    assert is_loopback_host("localhost")
    assert is_loopback_host("LOCALHOST:18972")
    assert is_loopback_host("::1")
    assert is_loopback_host("[::1]:8080")
    assert not is_loopback_host("api.github.com")
    assert is_loopback_url("http://127.0.0.1:18972/api/status")
    assert is_loopback_url("http://localhost:6185/api/v1/im/messages")
    assert is_loopback_url("http://[::1]:8080/health")
    assert not is_loopback_url("https://api.github.com/repos/alice/vault")


def test_detect_and_resolve_github_proxy_modes() -> None:
    env_https = {"HTTPS_PROXY": "http://127.0.0.1:7890", "HTTP_PROXY": "http://127.0.0.1:8080"}
    assert detect_system_proxy(env=env_https, platform="linux") == "http://127.0.0.1:7890"
    assert detect_system_proxy(env={"ALL_PROXY": "socks5://127.0.0.1:1080"}, platform="linux") == (
        "socks5://127.0.0.1:1080"
    )

    # Windows registry fallback when env vars empty
    assert (
        detect_system_proxy(
            env={},
            platform="win32",
            winreg_reader=lambda: "http=127.0.0.1:7890;https=127.0.0.1:7890",
        )
        == "http://127.0.0.1:7890"
    )

    # macOS scutil --proxy fallback
    scutil_stdout = (
        "<dictionary> {\n"
        "  HTTPEnable : 0\n"
        "  HTTPSEnable : 1\n"
        "  HTTPSProxy : 127.0.0.1\n"
        "  HTTPSPort : 7890\n"
        "}\n"
    )

    def fake_scutil(
        cmd: Sequence[str],
        stdin: Optional[str],
        env: Optional[Mapping[str, str]],
        timeout: float,
    ) -> SubprocessOutcome:
        assert list(cmd) == ["scutil", "--proxy"]
        return SubprocessOutcome(returncode=0, stdout=scutil_stdout)

    assert (
        detect_system_proxy(env={}, platform="darwin", subprocess_runner=fake_scutil)
        == "http://127.0.0.1:7890"
    )

    # direct / custom / system modes
    assert resolve_github_proxy("direct", "http://127.0.0.1:7890", env=env_https) == ""
    assert (
        resolve_github_proxy("custom", "127.0.0.1:9999", env=env_https) == "http://127.0.0.1:9999"
    )
    assert resolve_github_proxy("system", "", env=env_https, platform="linux") == (
        "http://127.0.0.1:7890"
    )


def test_build_github_opener_loopback_bypass_and_socks_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    opener = build_github_opener("http://127.0.0.1:7890")
    proxy_handlers = [h for h in opener.handlers if isinstance(h, urllib.request.ProxyHandler)]
    assert len(proxy_handlers) == 1
    handler = proxy_handlers[0]

    for loopback_url in (
        "http://127.0.0.1:18972/api/health",
        "http://localhost:6185/api/v1/im/messages",
        "http://[::1]:8080/ping",
    ):
        req = urllib.request.Request(loopback_url)
        orig_host = req.host
        assert handler.proxy_open(req, "http://127.0.0.1:7890", "http") is None
        assert not req.has_proxy()
        assert req.host == orig_host
        assert getattr(req, "_tunnel_host", None) is None

    gh_https_req = urllib.request.Request("https://api.github.com/repos/alice/vault")
    handler.proxy_open(gh_https_req, "http://127.0.0.1:7890", "https")
    assert gh_https_req.host == "127.0.0.1:7890"
    assert getattr(gh_https_req, "_tunnel_host", None) == "api.github.com"

    gh_http_req = urllib.request.Request("http://example.com/status")
    handler.proxy_open(gh_http_req, "http://127.0.0.1:7890", "http")
    assert gh_http_req.has_proxy()
    assert gh_http_req.host == "127.0.0.1:7890"

    # Direct mode removes the default system ProxyHandler (zero proxy handlers active)
    direct_opener = build_github_opener("")
    direct_handlers = [
        h for h in direct_opener.handlers if isinstance(h, urllib.request.ProxyHandler)
    ]
    assert direct_handlers == []

    # Missing PySocks produces a clear ProxyConfigurationError
    import builtins

    real_import = builtins.__import__

    def _block_socks(name: str, *args: Any, **kwargs: Any) -> Any:
        if name == "socks":
            raise ImportError("No module named 'socks'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", _block_socks)
    with pytest.raises(ProxyConfigurationError, match="PySocks"):
        build_github_opener("socks5h://127.0.0.1:1080")

    # With injected socks module, opener builds cleanly
    fake_socks = SimpleNamespace(SOCKS5=2, SOCKS4=1, socksocket=object)
    socks_opener = build_github_opener("socks5h://127.0.0.1:1080", socks_module=fake_socks)
    assert socks_opener is not None


def test_build_github_subprocess_env_merges_loopback_no_proxy() -> None:
    env = build_github_subprocess_env(
        proxy_mode="custom",
        proxy_url="http://127.0.0.1:7890",
        base_env={"NO_PROXY": "corp.internal,localhost"},
    )
    assert env["HTTPS_PROXY"] == "http://127.0.0.1:7890"
    assert env["HTTP_PROXY"] == "http://127.0.0.1:7890"
    no_proxy_parts = env["NO_PROXY"].split(",")
    assert "corp.internal" in no_proxy_parts
    assert "127.0.0.1" in no_proxy_parts
    assert "localhost" in no_proxy_parts
    assert "::1" in no_proxy_parts
    assert no_proxy_parts.count("localhost") == 1

    direct_env = build_github_subprocess_env(
        proxy_mode="direct",
        proxy_url="",
        base_env={"HTTPS_PROXY": "http://old-proxy:8080", "HTTP_PROXY": "http://old-proxy:8080"},
    )
    assert "HTTPS_PROXY" not in direct_env
    assert "HTTP_PROXY" not in direct_env
    assert "127.0.0.1" in direct_env["NO_PROXY"]
    assert "localhost" in direct_env["NO_PROXY"]


# ---------------------------------------------------------------------------
# 2. PAT Expiration Header Parsing
# ---------------------------------------------------------------------------


def test_parse_pat_expiry_header_all_stages_and_formats() -> None:
    now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    # ok (> 30d) — GitHub "YYYY-MM-DD HH:MM:SS UTC" format
    ok_info = parse_pat_expiry_header("2026-08-15 12:00:00 UTC", now=now)
    assert ok_info.stage == "ok"
    assert ok_info.days_remaining == pytest.approx(75.0)
    assert ok_info.expires_at_utc == datetime(2026, 8, 15, 12, 0, 0, tzinfo=timezone.utc)

    # 30d boundary (<= 30d and > 7d) — ISO-8601 Z format
    d30_info = parse_pat_expiry_header("2026-07-01T12:00:00Z", now=now)
    assert d30_info.stage == "30d"
    assert d30_info.days_remaining == pytest.approx(30.0)

    # 7d stage (<= 7d and > 1d) — ISO-8601 with positive timezone offset
    d7_info = parse_pat_expiry_header("2026-06-06T20:00:00+08:00", now=now)
    assert d7_info.stage == "7d"
    assert d7_info.days_remaining == pytest.approx(5.0)

    # 1d stage (<= 1d and > 0)
    d1_info = parse_pat_expiry_header("2026-06-02 00:00:00 UTC", now=now)
    assert d1_info.stage == "1d"
    assert d1_info.days_remaining == pytest.approx(0.5)

    # expired (<= 0)
    exp_exact = parse_pat_expiry_header("2026-06-01 12:00:00 UTC", now=now)
    assert exp_exact.stage == "expired"
    assert exp_exact.days_remaining == pytest.approx(0.0)

    exp_past = parse_pat_expiry_header("2026-05-30 12:00:00 UTC", now=now)
    assert exp_past.stage == "expired"
    assert exp_past.days_remaining == pytest.approx(-2.0)

    # unknown (empty / None / invalid)
    assert parse_pat_expiry_header("", now=now).stage == "unknown"
    assert parse_pat_expiry_header(None, now=now).stage == "unknown"
    bad = parse_pat_expiry_header("not-a-timestamp", now=now)
    assert bad.stage == "unknown"
    assert bad.expires_at_utc is None
    assert bad.raw_header == "not-a-timestamp"


# ---------------------------------------------------------------------------
# 3. Resilient Retry, Timeout Integrity & PAT 403 Scope Cache
# ---------------------------------------------------------------------------


def test_transient_retry_once_no_4xx_retry_and_exact_timeout() -> None:
    sleeps: List[float] = []
    attempt_counter = {"count": 0}
    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    def flaky_handler(call: RecordedCall) -> HttpResponse:
        attempt_counter["count"] += 1
        if "/flaky" in call.url and attempt_counter["count"] == 1:
            raise urllib.error.URLError("transient reset")
        if "/forbidden" in call.url:
            return _json_response(403, {"message": "Resource not accessible by PAT"})
        if "/notfound" in call.url:
            return _json_response(404, {"message": "Not Found"})
        return _json_response(
            200,
            {"ok": True},
            headers={"GitHub-Authentication-Token-Expiration": "2026-06-05 12:00:00 UTC"},
        )

    transport = FakeTransport(flaky_handler)
    client = GitHubSyncClient(
        GitHubClientSettings(
            repo="alice/vault",
            timeout_seconds=37.0,
            proxy_mode="direct",
        ),
        token="test-token-alpha-001",
        transport=transport,
        sleep_fn=sleeps.append,
        clock_fn=lambda: fixed_now,
    )

    status, _body, _hdrs = client._request_with_headers(
        "GET", "https://api.github.com/flaky", token="test-token-alpha-001"
    )
    assert status == 200
    assert len(transport.calls) == 2
    assert sleeps == [0.4]
    assert all(c.timeout == 37.0 for c in transport.calls)
    assert client.last_pat_expiry is not None
    assert client.last_pat_expiry.stage == "7d"

    # HTTP 403 and 404 MUST NEVER retry
    transport.calls.clear()
    sleeps.clear()
    s403, _, _ = client._request_with_headers(
        "GET", "https://api.github.com/forbidden", token="test-token-alpha-001"
    )
    s404, _, _ = client._request_with_headers(
        "GET", "https://api.github.com/notfound", token="test-token-alpha-001"
    )
    assert s403 == 403
    assert s404 == 404
    assert len(transport.calls) == 2
    assert sleeps == []

    # HTTPException also retries once
    http_exc_calls = {"n": 0}

    def remote_disc_handler(call: RecordedCall) -> HttpResponse:
        http_exc_calls["n"] += 1
        if http_exc_calls["n"] == 1:
            raise http.client.RemoteDisconnected("closed")
        return _json_response(200, {"recovered": True})

    t2 = FakeTransport(remote_disc_handler)
    c2 = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=t2,
        sleep_fn=sleeps.append,
    )
    st, _, _ = c2._request_with_headers(
        "GET", "https://api.github.com/test", token="test-token-alpha-001"
    )
    assert st == 200
    assert http_exc_calls["n"] == 2
    assert sleeps == [0.4]


def test_pat_403_cache_skips_repeat_calls_and_resets_on_pat_rotation() -> None:
    narrow_pat = "narrow-pat-no-secrets-scope-001"
    rotated_pat = "rotated-pat-with-secrets-scope-002"
    gh_cli_token = "gh-cli-oauth-session-token-999"
    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    secrets_calls_by_auth: List[str] = []

    def handler(call: RecordedCall) -> HttpResponse:
        auth = call.headers.get("Authorization", "")
        if call.url.endswith("/repos/alice/vault"):
            return _json_response(
                200,
                {"private": True},
                headers={"GitHub-Authentication-Token-Expiration": "2026-06-20 12:00:00 UTC"},
            )
        if "/actions/secrets" in call.url:
            secrets_calls_by_auth.append(auth)
            if narrow_pat in auth:
                return _json_response(403, {"message": "Resource not accessible by PAT"})
            return _json_response(
                200,
                {
                    "secrets": [
                        {"name": SECRET_RELEASE_TOKEN},
                        {"name": SECRET_CLOUD_NOTIFY},
                    ]
                },
            )
        if "/contents/state/heartbeat.json" in call.url:
            hb = HeartbeatState(armed=True, paused=False, last_alive_utc="2026-06-01T11:00:00Z")
            return _contents_file_response(json.dumps(hb.to_dict()), sha="sha-hb-1")
        if "/contents/state/cloud_state.json" in call.url:
            cs = CloudState(watchdog_keepalive_utc="2026-05-20T00:00:00Z")
            return _contents_file_response(json.dumps(cs.to_dict()), sha="sha-cs-1")
        if call.url.endswith("/actions/workflows/deadman-watch.yml"):
            return _json_response(200, {"id": 42, "state": "disabled_inactivity"})
        if "/actions/workflows/deadman-watch.yml/runs" in call.url:
            return _json_response(
                200,
                {"workflow_runs": [{"updated_at": "2026-05-31T23:00:00Z"}]},
            )
        if call.url.endswith("/actions/workflows/deadman-watch.yml/enable"):
            return HttpResponse(status=204, body=b"", headers={})
        return _json_response(404, {"message": "Not Found"})

    def fake_subproc(
        cmd: Sequence[str],
        stdin: Optional[str],
        env: Optional[Mapping[str, str]],
        timeout: float,
    ) -> SubprocessOutcome:
        if list(cmd) == ["gh", "auth", "token"]:
            return SubprocessOutcome(returncode=0, stdout=gh_cli_token + "\n")
        return SubprocessOutcome(returncode=1, stderr="unexpected command")

    transport = FakeTransport(handler)
    cfg = GitHubClientSettings(repo="alice/vault", proxy_mode="direct")
    client = GitHubSyncClient(
        cfg,
        token=narrow_pat,
        transport=transport,
        subprocess_runner=fake_subproc,
        sleep_fn=lambda _: None,
        clock_fn=lambda: fixed_now,
    )

    # First inspection: narrow PAT gets 403 once, falls back to gh token REST check
    snap1 = client.inspect_remote()
    assert snap1.reachable is True
    assert snap1.is_private is True
    assert snap1.has_cloud_release_secret is True
    assert snap1.has_cloud_notify_secret is True
    assert snap1.has_post_release_secret is False
    assert snap1.cloud_heartbeat is not None and snap1.cloud_heartbeat.armed is True
    assert snap1.cloud_state is not None
    assert snap1.workflow_state == "disabled_inactivity"
    assert snap1.last_workflow_run_utc == "2026-05-31T23:00:00Z"
    assert snap1.pat_expiry is not None and snap1.pat_expiry.stage == "30d"
    assert secrets_calls_by_auth == [f"Bearer {narrow_pat}", f"Bearer {gh_cli_token}"]

    # Raw token MUST NEVER be stored in _PAT_NO_SECRETS_SCOPE cache
    for cached_repo, cached_digest in github_sync._PAT_NO_SECRETS_SCOPE:
        assert cached_repo == "alice/vault"
        assert narrow_pat not in cached_digest
        assert len(cached_digest) == 16

    # Second inspection with SAME narrow PAT: skips narrow PAT 403 completely!
    secrets_calls_by_auth.clear()
    snap2 = client.inspect_remote()
    assert snap2.has_cloud_release_secret is True
    assert secrets_calls_by_auth == [f"Bearer {gh_cli_token}"]

    # Third inspection after PAT rotation: probes rotated PAT directly and succeeds!
    secrets_calls_by_auth.clear()
    rotated_client = GitHubSyncClient(
        cfg,
        token=rotated_pat,
        transport=transport,
        subprocess_runner=fake_subproc,
        sleep_fn=lambda _: None,
        clock_fn=lambda: fixed_now,
    )
    snap3 = rotated_client.inspect_remote()
    assert snap3.has_cloud_release_secret is True
    assert secrets_calls_by_auth == [f"Bearer {rotated_pat}"]

    # 1-click re-enable workflow
    en_res = client.enable_workflow()
    assert en_res.ok is True
    assert en_res.http_status == 204


def test_inspect_remote_decouples_secrets_from_repo_probe_failure() -> None:
    def handler(call: RecordedCall) -> HttpResponse:
        if call.url.endswith("/repos/alice/vault"):
            raise urllib.error.URLError("repo probe timed out")
        if "/actions/secrets" in call.url:
            return _json_response(
                200,
                {"secrets": [{"name": SECRET_RELEASE_TOKEN}, {"name": SECRET_POST_RELEASE}]},
            )
        return _json_response(404, {"message": "Not Found"})

    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct", allow_gh_cli_fallback=False),
        token="test-token-alpha-001",
        transport=FakeTransport(handler),
        sleep_fn=lambda _: None,
    )
    snap = client.inspect_remote()
    assert snap.reachable is False
    assert snap.has_cloud_release_secret is True
    assert snap.has_post_release_secret is True
    assert snap.workflow_state == "missing"


# ---------------------------------------------------------------------------
# 4. Atomic Upload-Before-Delete Release Asset Sync
# ---------------------------------------------------------------------------


def test_atomic_release_failure_midway_never_deletes_existing_assets(tmp_path: Path) -> None:
    part1 = tmp_path / "continuity-backup.zip.part001"
    part2 = tmp_path / "continuity-backup.zip.part002"
    checksums = tmp_path / "SHA256SUMS.txt"
    part1.write_bytes(b"A" * 40000)
    part2.write_bytes(b"B" * 40000)
    checksums.write_text("deadbeef  continuity-backup.zip.part001\n", encoding="utf-8")

    fixed_now = datetime(2026, 6, 1, 12, 30, 45, tzinfo=timezone.utc)
    existing_assets = [
        {"id": 100, "name": "continuity-backup-20260501-000000.zip", "size": 99999},
        {"id": 101, "name": "SHA256SUMS.txt", "size": 128},
    ]
    deleted_ids: List[int] = []
    next_id = {"val": 500}

    def handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and call.url.endswith("/releases/tags/latest-backup"):
            return _json_response(
                200,
                {
                    "id": 77,
                    "html_url": "https://github.com/alice/vault/releases/tag/latest-backup",
                    "upload_url": (
                        "https://uploads.github.com/repos/alice/vault/releases/77/assets{?name,label}"
                    ),
                    "assets": existing_assets,
                },
            )
        if call.method == "POST" and "uploads.github.com" in call.url:
            if ".part002" in call.url:
                return _json_response(502, {"message": "Bad Gateway during part002 upload"})
            aid = next_id["val"]
            next_id["val"] += 1
            return _json_response(201, {"id": aid, "size": len(call.body_bytes)})
        if call.method == "DELETE" and "/releases/assets/" in call.url:
            aid = int(call.url.rsplit("/", 1)[-1])
            deleted_ids.append(aid)
            return HttpResponse(status=204, body=b"", headers={})
        return _json_response(404, {"message": "unexpected"})

    transport = FakeTransport(handler)
    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=transport,
        sleep_fn=lambda _: None,
        clock_fn=lambda: fixed_now,
    )

    res = client.sync_release_artifacts(
        artifacts=[part1, part2],
        checksums_path=checksums,
    )
    assert res.ok is False
    assert res.deleted_old_assets == []
    # Pre-existing verified assets 100 and 101 were NEVER deleted!
    assert 100 not in deleted_ids
    assert 101 not in deleted_ids
    # Partial newly uploaded part001 (id=500) was rolled back cleanly!
    assert deleted_ids == [500]


def test_atomic_release_uploads_all_before_deleting_superseded_and_verifies_size(
    tmp_path: Path,
) -> None:
    archive = tmp_path / "continuity-backup.zip"
    checksums = tmp_path / "SHA256SUMS.txt"
    restore_guide = tmp_path / "RESTORE-GUIDE.md"
    audit_report = tmp_path / "audit-report.json"

    archive_payload = b"ZIP-DATA-" * 6000  # 54,000 bytes -> exercises multiple 16 KiB stream chunks
    archive.write_bytes(archive_payload)
    archive_hash = hashlib.sha256(archive_payload).hexdigest()
    checksums.write_text(f"{archive_hash}  continuity-backup.zip\n", encoding="utf-8")
    restore_guide.write_text("# Restore Guide\n", encoding="utf-8")
    audit_report.write_text('{"passed": true}\n', encoding="utf-8")

    fixed_now = datetime(2026, 6, 1, 12, 30, 45, tzinfo=timezone.utc)
    existing_assets = [
        {"id": 10, "name": "continuity-backup-20260501-000000.zip", "size": 12345},
        {"id": 11, "name": "SHA256SUMS.txt", "size": 90},
        {"id": 99, "name": "owner-custom-note.pdf", "size": 4096},
    ]
    next_id = {"val": 200}
    uploaded_payloads: Dict[str, bytes] = {}
    renamed_assets: List[Tuple[int, str]] = []
    deleted_ids: List[int] = []

    def handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and call.url.endswith("/releases/tags/latest-backup"):
            return _json_response(
                200,
                {
                    "id": 88,
                    "html_url": "https://github.com/alice/vault/releases/tag/latest-backup",
                    "upload_url": (
                        "https://uploads.github.com/repos/alice/vault/releases/88/assets{?name,label}"
                    ),
                    "assets": existing_assets,
                },
            )
        if call.method == "POST" and "uploads.github.com" in call.url:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(call.url).query)
            name = query["name"][0]
            uploaded_payloads[name] = call.body_bytes
            aid = next_id["val"]
            next_id["val"] += 1
            return _json_response(201, {"id": aid, "name": name, "size": len(call.body_bytes)})
        if call.method == "DELETE" and "/releases/assets/" in call.url:
            aid = int(call.url.rsplit("/", 1)[-1])
            deleted_ids.append(aid)
            return HttpResponse(status=204, body=b"", headers={})
        if call.method == "PATCH" and "/releases/assets/" in call.url:
            aid = int(call.url.rsplit("/", 1)[-1])
            body = json.loads(call.body_bytes.decode("utf-8"))
            renamed_assets.append((aid, body["name"]))
            return _json_response(200, {"id": aid, "name": body["name"]})
        if call.method == "PATCH" and call.url.endswith("/releases/88"):
            return _json_response(200, {"id": 88})
        return _json_response(404, {"message": "unexpected"})

    transport = FakeTransport(handler)
    progress_events: List[Tuple[str, int, int]] = []
    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=transport,
        sleep_fn=lambda _: None,
        clock_fn=lambda: fixed_now,
    )

    res = client.sync_release_artifacts(
        artifacts=[archive],
        checksums_path=checksums,
        restore_guide_path=restore_guide,
        audit_report_path=audit_report,
        release_body="Updated continuity release",
        progress_cb=lambda name, sent, total: progress_events.append((name, sent, total)),
    )

    assert res.ok is True
    assert res.release_id == 88
    assert res.archive_sha256 == archive_hash
    assert "continuity-backup-20260601-123045.zip" in res.uploaded_assets
    assert "SHA256SUMS.txt" in res.uploaded_assets
    assert "RESTORE-GUIDE.md" in res.uploaded_assets
    assert "audit-report.json" in res.uploaded_assets

    # STRICT ATOMIC ORDER: every single POST upload happened BEFORE any DELETE!
    post_indices = [
        i
        for i, c in enumerate(transport.calls)
        if c.method == "POST" and "uploads.github.com" in c.url
    ]
    delete_indices = [i for i, c in enumerate(transport.calls) if c.method == "DELETE"]
    assert post_indices and delete_indices
    assert max(post_indices) < min(delete_indices)

    # Old archive (10) & old SHA256SUMS.txt (11) deleted; unrelated asset (99) untouched!
    assert set(deleted_ids) == {10, 11}
    assert set(res.deleted_old_assets) == {
        "continuity-backup-20260501-000000.zip",
        "SHA256SUMS.txt",
    }
    assert renamed_assets == [(201, "SHA256SUMS.txt")]

    # Uploaded SHA256SUMS.txt reflects the versioned archive filename!
    staged_checksums = uploaded_payloads["SHA256SUMS.txt.staging-20260601-123045"].decode("utf-8")
    assert f"{archive_hash}  continuity-backup-20260601-123045.zip" in staged_checksums

    # Streaming reader chunked the 54 KB archive across multiple reads and reported progress
    assert any(reads >= 3 for reads in transport.stream_chunk_reads)
    archive_prog = [p for p in progress_events if p[0] == "continuity-backup-20260601-123045.zip"]
    assert archive_prog[-1] == (
        "continuity-backup-20260601-123045.zip",
        len(archive_payload),
        len(archive_payload),
    )


def test_atomic_release_rejects_byte_count_mismatch_and_handles_multipart_new_release(
    tmp_path: Path,
) -> None:
    p1 = tmp_path / "continuity-backup.zip.part001"
    p2 = tmp_path / "continuity-backup.zip.part002"
    checksums = tmp_path / "SHA256SUMS.txt"
    guide = tmp_path / "RESTORE-GUIDE.md"
    p1.write_bytes(b"1" * 1024)
    p2.write_bytes(b"2" * 2048)
    checksums.write_text(
        "h0  continuity-backup.zip\n"
        "h1  continuity-backup.zip.part001\n"
        "h2  continuity-backup.zip.part002\n",
        encoding="utf-8",
    )
    guide.write_text("Merge parts with cat.\n", encoding="utf-8")

    fixed_now = datetime(2026, 6, 2, 8, 0, 0, tzinfo=timezone.utc)

    # First: verify size mismatch fails atomically without deleting existing archive
    deleted_mismatch: List[int] = []

    def mismatch_handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET":
            return _json_response(
                200,
                {
                    "id": 9,
                    "html_url": "https://github.com/alice/vault/releases/tag/latest-backup",
                    "upload_url": "https://uploads.github.com/repos/alice/vault/releases/9/assets{?name}",
                    "assets": [{"id": 55, "name": "continuity-backup-old.zip", "size": 5000}],
                },
            )
        if call.method == "POST":
            # Corrupt remote byte count!
            return _json_response(201, {"id": 901, "size": 10})
        if call.method == "DELETE":
            deleted_mismatch.append(int(call.url.rsplit("/", 1)[-1]))
            return HttpResponse(status=204, body=b"", headers={})
        return _json_response(404, {})

    c_bad = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(mismatch_handler),
        clock_fn=lambda: fixed_now,
    )
    bad_res = c_bad.sync_release_artifacts([p1], checksums)
    assert bad_res.ok is False
    assert "byte-count mismatch" in bad_res.detail
    assert 55 not in deleted_mismatch
    assert deleted_mismatch == [901]

    # Second: fresh release (404 -> POST /releases) with split parts + SHA256SUMS + RESTORE-GUIDE
    created_assets: Dict[str, bytes] = {}
    aid_seq = {"n": 300}

    def multipart_handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and "/releases/tags/" in call.url:
            return _json_response(404, {"message": "Not Found"})
        if call.method == "POST" and call.url.endswith("/releases"):
            return _json_response(
                201,
                {
                    "id": 123,
                    "html_url": "https://github.com/alice/vault/releases/tag/latest-backup",
                    "upload_url": "https://uploads.github.com/repos/alice/vault/releases/123/assets{?name}",
                    "assets": [],
                },
            )
        if call.method == "POST" and "uploads.github.com" in call.url:
            name = urllib.parse.parse_qs(urllib.parse.urlsplit(call.url).query)["name"][0]
            created_assets[name] = call.body_bytes
            aid = aid_seq["n"]
            aid_seq["n"] += 1
            return _json_response(201, {"id": aid, "name": name, "size": len(call.body_bytes)})
        return _json_response(404, {})

    c_ok = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(multipart_handler),
        clock_fn=lambda: fixed_now,
    )
    ok_res = c_ok.sync_release_artifacts(
        artifacts=[p1, p2],
        checksums_path=checksums,
        restore_guide_path=guide,
    )
    assert ok_res.ok is True
    assert ok_res.release_id == 123
    assert set(ok_res.uploaded_assets) == {
        "continuity-backup-20260602-080000.zip.part001",
        "continuity-backup-20260602-080000.zip.part002",
        "SHA256SUMS.txt",
        "RESTORE-GUIDE.md",
    }
    sums_text = created_assets["SHA256SUMS.txt"].decode("utf-8")
    assert "h0  continuity-backup.zip" in sums_text
    assert "h1  continuity-backup-20260602-080000.zip.part001" in sums_text
    assert "h2  continuity-backup-20260602-080000.zip.part002" in sums_text


# ---------------------------------------------------------------------------
# 5. SealedBox Secret Writer, Bootstrap, Heartbeat 409 Retry, Make Public, Connectivity
# ---------------------------------------------------------------------------


def test_encrypt_github_secret_real_pynacl_sealedbox_roundtrip_and_api_write() -> None:
    private_key = nacl_public.PrivateKey.generate()
    pub_b64 = private_key.public_key.encode(encoder=nacl_encoding.Base64Encoder).decode("ascii")

    secret_plaintext = "synthetic-release-secret-value-xyz-9876"
    encrypted_b64 = encrypt_github_secret(pub_b64, secret_plaintext)
    decrypted = nacl_public.SealedBox(private_key).decrypt(base64.b64decode(encrypted_b64))
    assert decrypted.decode("utf-8") == secret_plaintext

    captured_put: Dict[str, Any] = {}

    def handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and call.url.endswith("/actions/secrets/public-key"):
            return _json_response(200, {"key_id": "key-42", "key": pub_b64})
        if call.method == "PUT" and call.url.endswith(f"/actions/secrets/{SECRET_RELEASE_TOKEN}"):
            captured_put.update(json.loads(call.body_bytes.decode("utf-8")))
            return HttpResponse(status=204, body=b"", headers={})
        return _json_response(404, {})

    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(handler),
    )
    res = client.set_actions_secret(SECRET_RELEASE_TOKEN, secret_plaintext)
    assert res.ok is True
    assert res.http_status == 204
    assert captured_put["key_id"] == "key-42"
    roundtrip = nacl_public.SealedBox(private_key).decrypt(
        base64.b64decode(captured_put["encrypted_value"])
    )
    assert roundtrip.decode("utf-8") == secret_plaintext


def test_set_actions_secret_falls_back_to_gh_stdin_on_403_or_missing_pynacl(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    secret_val = "synthetic-secret-stdin-payload-42"
    subproc_calls: List[Tuple[List[str], Optional[str]]] = []

    def fake_subproc(
        cmd: Sequence[str],
        stdin: Optional[str],
        env: Optional[Mapping[str, str]],
        timeout: float,
    ) -> SubprocessOutcome:
        subproc_calls.append((list(cmd), stdin))
        return SubprocessOutcome(returncode=0, stdout="")

    # Case A: 403 on public-key -> falls back to `gh secret set` via stdin (NOT argv!)
    client_403 = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="narrow-pat-001",
        transport=FakeTransport(lambda _c: _json_response(403, {"message": "Forbidden"})),
        subprocess_runner=fake_subproc,
    )
    r1 = client_403.set_actions_secret(SECRET_RELEASE_TOKEN, secret_val)
    assert r1.ok is True
    assert len(subproc_calls) == 1
    cmd, stdin_data = subproc_calls[0]
    assert cmd == ["gh", "secret", "set", SECRET_RELEASE_TOKEN, "--repo", "alice/vault"]
    assert secret_val not in " ".join(cmd)
    assert stdin_data == secret_val

    # Case B: PyNaCl missing -> falls back to `gh secret set` via stdin
    subproc_calls.clear()

    def _raise_no_nacl(*_args: Any, **_kwargs: Any) -> str:
        raise SecretEncryptionUnavailableError("PyNaCl missing")

    monkeypatch.setattr(github_sync, "encrypt_github_secret", _raise_no_nacl)
    client_nonacl = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="full-pat-002",
        transport=FakeTransport(
            lambda _c: _json_response(200, {"key_id": "k1", "key": "AAAA"})
        ),
        subprocess_runner=fake_subproc,
    )
    r2 = client_nonacl.set_actions_secret(SECRET_CLOUD_NOTIFY, secret_val)
    assert r2.ok is True
    assert len(subproc_calls) == 1
    assert subproc_calls[0][1] == secret_val


def test_bootstrap_private_repo_fail_closed_on_public_and_succeeds_on_private() -> None:
    files = {
        "README.md": "# Continuity Vault\n",
        "MESSAGE.md": "Hello friends.\n",
        "state/heartbeat.json": '{"schema_version": 2, "armed": false}\n',
        "state/cloud_state.json": '{"schema_version": 1}\n',
        ".github/workflows/deadman-watch.yml": "name: deadman-watch\n",
        ".gitignore": "*.tmp\n",
    }

    # 1. Fail-closed on public repo (private=False) -> ZERO writes!
    pub_transport = FakeTransport(
        lambda c: _json_response(200, {"private": False})
        if c.url.endswith("/repos/alice/public-repo")
        else _json_response(500, {"message": "must not be called"})
    )
    pub_client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/public-repo", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=pub_transport,
    )
    pub_res = pub_client.bootstrap_private_repo(files)
    assert pub_res.ok is False
    assert "private is not True" in pub_res.detail
    assert len(pub_transport.calls) == 1
    assert pub_transport.calls[0].method == "GET"

    # 2. Private repo bootstrap via Contents API (creates new, updates existing, skips unchanged)
    existing_store: Dict[str, Tuple[str, str]] = {
        "README.md": ("# Old README\n", "sha-readme-old"),
        ".gitignore": ("*.tmp\n", "sha-ignore-same"),
    }
    written_paths: Dict[str, Dict[str, Any]] = {}

    def priv_handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and call.url.endswith("/repos/alice/private-vault"):
            return _json_response(200, {"private": True})
        if "/contents/" in call.url:
            path_part = urllib.parse.unquote(
                call.url.split("/contents/", 1)[1].split("?", 1)[0]
            )
            if call.method == "GET":
                if path_part in existing_store:
                    content, sha = existing_store[path_part]
                    return _contents_file_response(content, sha=sha)
                return _json_response(404, {"message": "Not Found"})
            if call.method == "PUT":
                body = json.loads(call.body_bytes.decode("utf-8"))
                written_paths[path_part] = body
                return _json_response(201, {"commit": {"sha": f"commit-{len(written_paths)}"}})
        return _json_response(404, {})

    priv_client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/private-vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(priv_handler),
    )
    priv_res = priv_client.bootstrap_private_repo(files)
    assert priv_res.ok is True
    assert priv_res.commit_sha == "commit-5"
    # .gitignore was unchanged -> skipped; README.md included existing sha!
    assert ".gitignore" not in written_paths
    assert written_paths["README.md"]["sha"] == "sha-readme-old"
    assert "sha" not in written_paths["MESSAGE.md"]
    assert set(written_paths.keys()) == {
        "README.md",
        "MESSAGE.md",
        "state/heartbeat.json",
        "state/cloud_state.json",
        ".github/workflows/deadman-watch.yml",
    }

    # 3. Atomic Git Data API mode when repo has HEAD
    git_calls: List[Tuple[str, str]] = []

    def git_data_handler(call: RecordedCall) -> HttpResponse:
        git_calls.append((call.method, call.url))
        if call.url.endswith("/repos/alice/private-vault"):
            return _json_response(200, {"private": True})
        if call.url.endswith("/git/ref/heads/main"):
            return _json_response(200, {"object": {"sha": "head-sha-1"}})
        if call.url.endswith("/git/commits/head-sha-1"):
            return _json_response(200, {"tree": {"sha": "base-tree-1"}})
        if call.url.endswith("/git/blobs"):
            return _json_response(201, {"sha": f"blob-{len(git_calls)}"})
        if call.url.endswith("/git/trees"):
            return _json_response(201, {"sha": "new-tree-2"})
        if call.url.endswith("/git/commits"):
            return _json_response(201, {"sha": "atomic-commit-99"})
        if call.method == "PATCH" and call.url.endswith("/git/refs/heads/main"):
            return _json_response(200, {"object": {"sha": "atomic-commit-99"}})
        return _json_response(404, {})

    atomic_client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/private-vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(git_data_handler),
    )
    atomic_res = atomic_client.bootstrap_private_repo(files, atomic_commit=True)
    assert atomic_res.ok is True
    assert atomic_res.commit_sha == "atomic-commit-99"


def test_push_heartbeat_409_conflict_refetch_and_retry() -> None:
    sha_version = {"n": 0}
    put_shas: List[Optional[str]] = []

    def handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and "/contents/state/heartbeat.json" in call.url:
            sha_version["n"] += 1
            return _contents_file_response("{}", sha=f"sha-v{sha_version['n']}")
        if call.method == "PUT" and "/contents/state/heartbeat.json" in call.url:
            payload = json.loads(call.body_bytes.decode("utf-8"))
            put_shas.append(payload.get("sha"))
            if len(put_shas) < 3:
                return _json_response(409, {"message": "sha does not match"})
            return _json_response(200, {"commit": {"sha": "commit-final-ok"}})
        return _json_response(404, {})

    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(handler),
    )
    hb = HeartbeatState(armed=True, paused=False, last_alive_utc="2026-06-01T12:00:00Z")
    res = client.push_heartbeat(hb, max_conflict_retries=2)
    assert res.ok is True
    assert res.commit_sha == "commit-final-ok"
    assert put_shas == ["sha-v1", "sha-v2", "sha-v3"]


def test_make_repo_public_fail_closed_guards_and_connectivity() -> None:
    state = {"private": True, "armed": False, "paused": False, "patched": False}
    fixed_now = datetime(2026, 6, 1, 12, 0, 0, tzinfo=timezone.utc)

    def handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and call.url.endswith("/repos/alice/vault"):
            return _json_response(
                200,
                {"private": state["private"]},
                headers={
                    "GitHub-Authentication-Token-Expiration": (
                        (fixed_now + timedelta(days=45)).strftime("%Y-%m-%d %H:%M:%S UTC")
                    )
                },
            )
        if call.method == "GET" and "/contents/state/heartbeat.json" in call.url:
            hb = HeartbeatState(armed=state["armed"], paused=state["paused"])
            return _contents_file_response(json.dumps(hb.to_dict()), sha="sha-1")
        if call.method == "PATCH" and call.url.endswith("/repos/alice/vault"):
            body = json.loads(call.body_bytes.decode("utf-8"))
            if body.get("private") is False:
                state["private"] = False
                state["patched"] = True
            return _json_response(200, {"private": state["private"]})
        return _json_response(404, {})

    client = GitHubSyncClient(
        GitHubClientSettings(
            repo="alice/vault",
            proxy_mode="custom",
            proxy_url="http://127.0.0.1:7890",
        ),
        token="test-token-alpha-001",
        transport=FakeTransport(handler),
        clock_fn=lambda: fixed_now,
    )

    # Connectivity test reports latency, proxy, status, privacy, PAT expiry
    conn = client.test_connectivity()
    assert conn.ok is True
    assert conn.http_status == 200
    assert conn.is_private is True
    assert conn.proxy_used == "http://127.0.0.1:7890"
    assert conn.latency_ms >= 0.0
    assert conn.pat_expiry is not None and conn.pat_expiry.stage == "ok"
    assert conn.to_dict()["is_private"] is True

    # Fail-closed: wrong expected_repo
    r_wrong = client.make_repo_public(expected_repo="alice/other-repo")
    assert r_wrong.ok is False
    assert state["patched"] is False

    # Fail-closed: disarmed remote heartbeat
    r_disarmed = client.make_repo_public()
    assert r_disarmed.ok is False
    assert "disarmed" in r_disarmed.detail
    assert state["patched"] is False

    # Fail-closed: armed but paused remote heartbeat
    state["armed"] = True
    state["paused"] = True
    r_paused = client.make_repo_public()
    assert r_paused.ok is False
    assert "paused" in r_paused.detail
    assert state["patched"] is False

    # Armed + unpaused dry-run passes without PATCH
    state["paused"] = False
    r_dry = client.make_repo_public(dry_run=True)
    assert r_dry.ok is True
    assert state["patched"] is False

    # Real flip succeeds
    r_live = client.make_repo_public(expected_repo="alice/vault")
    assert r_live.ok is True
    assert state["patched"] is True
    assert state["private"] is False


def test_token_resolution_priority_and_secret_scrubbing() -> None:
    class FakeSecretStore:
        def get(self, key: str) -> Optional[str]:
            return "store-secret-token-777" if key == "github_pat" else None

        def source_of(self, key: str) -> str:
            return "encrypted_file"

    cfg = GitHubClientSettings(
        repo="alice/vault",
        token_env_var="ASTRBOT_DEADMAN_GITHUB_TOKEN",
        proxy_mode="direct",
    )

    # Explicit overrides env & secret store
    c_explicit = GitHubSyncClient(
        cfg,
        token="explicit-tok-111",
        secret_store=FakeSecretStore(),
        env={"ASTRBOT_DEADMAN_GITHUB_TOKEN": "env-tok-222"},
    )
    assert c_explicit.resolve_token() == ("explicit-tok-111", "explicit")

    # Env overrides secret store
    c_env = GitHubSyncClient(
        cfg,
        secret_store=FakeSecretStore(),
        env={"ASTRBOT_DEADMAN_GITHUB_TOKEN": "env-tok-222"},
    )
    assert c_env.resolve_token() == ("env-tok-222", "env:ASTRBOT_DEADMAN_GITHUB_TOKEN")

    # Secret store overrides gh CLI
    c_store = GitHubSyncClient(
        cfg,
        secret_store=FakeSecretStore(),
        env={},
        subprocess_runner=lambda *_: SubprocessOutcome(returncode=0, stdout="gh-tok-333\n"),
    )
    assert c_store.resolve_token() == ("store-secret-token-777", "encrypted_file")

    # Secret values are scrubbed from error details
    secret_tok = "ultra-secret-pat-value-9999"
    c_err = GitHubSyncClient(
        cfg,
        token=secret_tok,
        transport=FakeTransport(
            lambda _c: _json_response(401, {"message": f"Bad credentials for {secret_tok}"})
        ),
    )
    conn = c_err.test_connectivity()
    assert conn.ok is False
    assert secret_tok not in conn.detail
    assert "[REDACTED]" in conn.detail


def test_secrets_list_gh_subprocess_fallback_and_cloud_state_push() -> None:
    def subproc(
        cmd: Sequence[str],
        stdin: Optional[str],
        env: Optional[Mapping[str, str]],
        timeout: float,
    ) -> SubprocessOutcome:
        if list(cmd) == ["gh", "auth", "token"]:
            return SubprocessOutcome(returncode=1, stderr="not logged in for token")
        if list(cmd[:3]) == ["gh", "secret", "list"]:
            return SubprocessOutcome(
                returncode=0,
                stdout=json.dumps([{"name": SECRET_RELEASE_TOKEN}, {"name": SECRET_POST_RELEASE}]),
            )
        return SubprocessOutcome(returncode=1, stderr="unknown")

    put_cloud_payload: Dict[str, Any] = {}

    def handler(call: RecordedCall) -> HttpResponse:
        if "/actions/secrets" in call.url:
            return _json_response(403, {"message": "Forbidden"})
        if call.method == "GET" and "/contents/state/cloud_state.json" in call.url:
            return _json_response(404, {"message": "Not Found"})
        if call.method == "PUT" and "/contents/state/cloud_state.json" in call.url:
            put_cloud_payload.update(json.loads(call.body_bytes.decode("utf-8")))
            return _json_response(201, {"commit": {"sha": "cloud-sha-1"}})
        return _json_response(404, {})

    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="narrow-pat-subproc-001",
        transport=FakeTransport(handler),
        subprocess_runner=subproc,
    )
    names, src = client.list_actions_secrets()
    assert names == {SECRET_RELEASE_TOKEN, SECRET_POST_RELEASE}
    assert src == "gh_cli_subprocess"

    cs = CloudState(watchdog_keepalive_utc="2026-06-01T00:00:00Z", pat_alert_stage="30d")
    res = client.push_cloud_state(cs)
    assert res.ok is True
    assert res.commit_sha == "cloud-sha-1"
    decoded = json.loads(base64.b64decode(put_cloud_payload["content"]).decode("utf-8"))
    assert decoded["pat_alert_stage"] == "30d"


def test_streaming_upload_retries_cleanly_after_transient_timeout(tmp_path: Path) -> None:
    archive = tmp_path / "continuity-backup.zip"
    checksums = tmp_path / "SHA256SUMS.txt"
    payload = b"STREAM-RETRY-" * 4000
    archive.write_bytes(payload)
    checksums.write_text("abc  continuity-backup.zip\n", encoding="utf-8")

    fixed_now = datetime(2026, 6, 3, 9, 0, 0, tzinfo=timezone.utc)
    upload_attempts = {"archive": 0}
    received_bytes: Dict[str, bytes] = {}
    sleeps: List[float] = []

    def handler(call: RecordedCall) -> HttpResponse:
        if call.method == "GET" and "/releases/tags/" in call.url:
            return _json_response(
                200,
                {
                    "id": 55,
                    "html_url": "https://github.com/alice/vault/releases/tag/latest-backup",
                    "upload_url": "https://uploads.github.com/repos/alice/vault/releases/55/assets{?name}",
                    "assets": [],
                },
            )
        if call.method == "POST" and "uploads.github.com" in call.url:
            name = urllib.parse.parse_qs(urllib.parse.urlsplit(call.url).query)["name"][0]
            if name.endswith(".zip"):
                upload_attempts["archive"] += 1
                if upload_attempts["archive"] == 1:
                    raise TimeoutError("socket timed out mid-upload")
            received_bytes[name] = call.body_bytes
            return _json_response(
                201,
                {"id": 600 + len(received_bytes), "size": len(call.body_bytes)},
            )
        return _json_response(404, {})

    client = GitHubSyncClient(
        GitHubClientSettings(repo="alice/vault", proxy_mode="direct"),
        token="test-token-alpha-001",
        transport=FakeTransport(handler),
        sleep_fn=sleeps.append,
        clock_fn=lambda: fixed_now,
    )
    res = client.sync_release_artifacts([archive], checksums)
    assert res.ok is True
    assert upload_attempts["archive"] == 2
    assert sleeps == [0.4]
    assert received_bytes["continuity-backup-20260603-090000.zip"] == payload

