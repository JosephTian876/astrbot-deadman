"""Comprehensive unit tests for v1.2.0 notifier enhancements.

Covers:
- Strict cloud reachability classifier (classify_endpoint_reachability / is_cloud_syncable_url)
- Single-pass allowlist post-release template engine (render_post_release_template)
- Universal OneBotV11Channel & probe_onebot_v11 (Lagrange int IDs, NTQQ negative message_id,
  two-layer @all auto-fallback, strict 401/403 & timeout no-retry, token scrubbing)
- Upgraded AstrBotOpenApiChannel (platform-aware plain mentions, custom_message, no HTTP 400)
- Upgraded UniversalWebhookChannel across all 10 providers (Feishu, DingTalk, WeCom, Discord,
  Telegram, Generic, Bark, ServerChan, PushPlus, ntfy) + WEBHOOK_MENTION_CAPABILITIES
- NotificationHub.from_config() wiring for post_release_im_targets & is_cloud_syncable metadata
"""

from __future__ import annotations

import hashlib
import hmac
import json
import urllib.error
from typing import Any, Dict, List, Optional, Tuple

import pytest

from astrbot_deadman.core.models import NotifyEvent
from astrbot_deadman.core.notifier import (
    DEFAULT_DRILL_BANNER,
    POST_RELEASE_TEMPLATE_VARS,
    SUPPORTED_ONEBOT_PROBE_ACTIONS,
    SUPPORTED_WEBHOOK_PROVIDERS,
    WEBHOOK_MENTION_CAPABILITIES,
    AstrBotOpenApiChannel,
    DesktopNotifyChannel,
    NotificationHub,
    OneBotV11Channel,
    SmtpEmailChannel,
    UniversalWebhookChannel,
    build_template_variables,
    classify_endpoint_reachability,
    is_cloud_syncable_url,
    mask_numeric_id,
    probe_onebot_v11,
    render_post_release_template,
)


class RecordingTransport:
    """Injectable fake HTTP transport recording every call."""

    def __init__(
        self,
        responses: Optional[List[Any]] = None,
        default_response: Tuple[int, bytes] = (
            200,
            b'{"status": "ok", "retcode": 0, "data": {"message_id": 1}}',
        ),
    ) -> None:
        self.calls: List[Dict[str, Any]] = []
        self._responses = list(responses or [])
        self._default = default_response

    def __call__(
        self,
        method: str,
        url: str,
        headers: Dict[str, str],
        body: bytes,
        timeout: float,
        bypass_proxy: bool,
        proxy_url: Optional[str],
    ) -> Tuple[int, bytes]:
        self.calls.append(
            {
                "method": method,
                "url": url,
                "headers": dict(headers),
                "body": body,
                "timeout": timeout,
                "bypass_proxy": bypass_proxy,
                "proxy_url": proxy_url,
            }
        )
        if self._responses:
            nxt = self._responses.pop(0)
            if isinstance(nxt, BaseException):
                raise nxt
            return nxt
        return self._default


def _release_event(
    *,
    kind: str = "triggered_public",
    title: str = "Continuity Archive Released",
    body: str = "Archive is now public.",
    sealed_note: str = "Take care of the bot.",
    bot_name: str = "MyBot",
    extra: Optional[Dict[str, Any]] = None,
) -> NotifyEvent:
    merged_extra: Dict[str, Any] = {
        "repo_url": "https://github.com/example/vault",
        "release_url": "https://github.com/example/vault/releases/tag/latest-backup",
        "restore_guide_url": "https://github.com/example/vault/blob/main/RESTORE-GUIDE.md",
        "sealed_note": sealed_note,
        "bot_name": bot_name,
        "released_at": "2026-12-24T21:00:00Z",
    }
    if extra:
        merged_extra.update(extra)
    return NotifyEvent(
        kind=kind,  # type: ignore[arg-type]
        title=title,
        body=body,
        severity="critical" if kind == "triggered_public" else "info",
        repo="example/vault",
        repo_url="https://github.com/example/vault",
        extra=merged_extra,
    )


# ---------------------------------------------------------------------------
# 1. Strict Cloud Reachability Classifier
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        # Loopback
        ("http://127.0.0.1:3002", "local_only"),
        ("https://127.255.255.254:8443/v1", "local_only"),
        ("http://[::1]:3000", "local_only"),
        ("https://localhost:6185", "local_only"),
        ("https://api.localhost/onebot", "local_only"),
        ("https://[::ffff:127.0.0.1]/onebot", "local_only"),
        # RFC1918
        ("https://10.0.0.5:3000", "local_only"),
        ("https://172.16.0.1:3000", "local_only"),
        ("https://172.31.255.254:3000", "local_only"),
        ("https://192.168.1.42:3000", "local_only"),
        ("https://[::ffff:192.168.1.10]:3000", "local_only"),
        # CGNAT / Tailscale (100.64.0.0/10)
        ("https://100.64.0.1:3000", "local_only"),
        ("https://100.100.100.100/onebot", "local_only"),
        ("https://100.127.255.254/onebot", "local_only"),
        ("https://[::ffff:100.64.1.2]/onebot", "local_only"),
        # Link-local
        ("https://169.254.169.254/latest/meta-data", "local_only"),
        ("https://[fe80::1]:3000", "local_only"),
        ("https://[fe80::1%eth0]:3000", "local_only"),
        # ULA (fc00::/7)
        ("https://[fc00::1]:3000", "local_only"),
        ("https://[fd12:3456:789a::1]:3000", "local_only"),
        # Unspecified
        ("http://0.0.0.0:3000", "local_only"),
        ("https://[::]:3000", "local_only"),
        # Single-label Docker / LAN hostnames
        ("http://napcat:3000", "local_only"),
        ("https://astrbot:6185", "local_only"),
        ("https://snowluma_bot:3002", "local_only"),
        # Local/LAN DNS suffixes
        ("https://mybox.local:3000", "local_only"),
        ("https://mybox.local.:3000", "local_only"),
        ("https://nas.lan/onebot", "local_only"),
        ("https://bot.internal/api", "local_only"),
        ("https://router.home.arpa/hook", "local_only"),
        ("https://host.localdomain/hook", "local_only"),
        # Public HTTPS & HTTP (including CGNAT/RFC1918 boundary checks)
        ("https://onebot.example.com:8443/v1", "public_https"),
        ("http://onebot.example.com:3000/v1", "public_http"),
        ("https://1.1.1.1/hook", "public_https"),
        ("https://172.15.255.254/hook", "public_https"),
        ("https://172.32.0.1/hook", "public_https"),
        ("https://100.63.255.254/hook", "public_https"),
        ("https://100.128.0.1/hook", "public_https"),
        ("https://[2606:2800:220:1::1]/hook", "public_https"),
        ("http://8.8.8.8:8080/hook", "public_http"),
        # Invalid
        ("", "invalid"),
        ("   ", "invalid"),
        ("not-a-url", "invalid"),
        ("ftp://example.com/file", "invalid"),
        ("ws://onebot.example.com:3001", "invalid"),
        ("https://", "invalid"),
        ("https://bad host.example.com", "invalid"),
        ("https://example.com:99999/hook", "invalid"),
        ("https://a..b.example.com/hook", "invalid"),
    ],
)
def test_classify_endpoint_reachability_and_cloud_syncable(url: str, expected: str) -> None:
    assert classify_endpoint_reachability(url) == expected
    assert is_cloud_syncable_url(url, require_https=True) is (expected == "public_https")
    assert is_cloud_syncable_url(url, require_https=False) is (
        expected in ("public_https", "public_http")
    )


# ---------------------------------------------------------------------------
# 2. Single-Pass Allowlist Template Engine
# ---------------------------------------------------------------------------


def test_render_post_release_template_allowlist_injection_and_no_double_expansion() -> None:
    assert POST_RELEASE_TEMPLATE_VARS == (
        "repo_url",
        "release_url",
        "restore_guide_url",
        "sealed_note",
        "bot_name",
        "released_at",
    )
    variables = {
        "repo_url": "https://github.com/u/vault",
        "release_url": "https://github.com/u/vault/releases",
        "restore_guide_url": "https://github.com/u/vault/blob/main/RESTORE-GUIDE.md",
        "sealed_note": "Literal {repo_url} and {bot_name} must NOT expand!",
        "bot_name": "MyBot",
        "released_at": "2026-12-24T21:00:00Z",
        "secret_extra": "SHOULD_NEVER_EXPAND",
    }
    tpl = (
        "Bot={bot_name} Repo={repo_url} Rel={release_url} Guide={restore_guide_url} "
        "At={released_at}\n"
        "Note={sealed_note}\n"
        "Blocked={bot_name.__class__} {bot_name:999999999} {secret_extra} {unknown} {0}"
    )
    out = render_post_release_template(tpl, variables)
    assert "Bot=MyBot" in out
    assert "Repo=https://github.com/u/vault" in out
    assert "Rel=https://github.com/u/vault/releases" in out
    assert "Guide=https://github.com/u/vault/blob/main/RESTORE-GUIDE.md" in out
    assert "At=2026-12-24T21:00:00Z" in out
    # Zero second-order double expansion!
    assert "Note=Literal {repo_url} and {bot_name} must NOT expand!" in out
    # Unknown / traversal / format-spec stay verbatim without exceptions
    assert "Blocked={bot_name.__class__} {bot_name:999999999} {secret_extra} {unknown} {0}" in out
    assert "SHOULD_NEVER_EXPAND" not in out


def test_render_post_release_template_sealed_note_cap_and_drill_banner() -> None:
    long_note = "A" * 1200
    rendered_default = render_post_release_template(
        "{sealed_note}", {"sealed_note": long_note}
    )
    assert len(rendered_default) == 800
    assert rendered_default.endswith("…")

    rendered_custom_cap = render_post_release_template(
        "{sealed_note}",
        {"sealed_note": "1234567890abcdef"},
        max_sealed_note_chars=10,
    )
    assert len(rendered_custom_cap) <= 10
    assert rendered_custom_cap.endswith("…")

    # Drill banner prefixing (and idempotency when already prefixed)
    drill = render_post_release_template(
        "Hello {bot_name}",
        {"bot_name": "MyBot"},
        is_drill=True,
    )
    assert drill == f"{DEFAULT_DRILL_BANNER}\nHello MyBot"

    drill_already = render_post_release_template(
        f"{DEFAULT_DRILL_BANNER}\nHello {{bot_name}}",
        {"bot_name": "MyBot"},
        is_drill=True,
    )
    assert drill_already.count(DEFAULT_DRILL_BANNER) == 1

    custom_banner = render_post_release_template(
        "Safe ping",
        {},
        is_drill=True,
        drill_banner="[TEST]",
    )
    assert custom_banner == "[TEST]\nSafe ping"

    # build_template_variables pulls all 6 fields cleanly from NotifyEvent
    ev = _release_event()
    extracted = build_template_variables(ev)
    assert extracted["repo_url"] == "https://github.com/example/vault"
    assert extracted["bot_name"] == "MyBot"
    assert extracted["released_at"] == "2026-12-24T21:00:00Z"


# ---------------------------------------------------------------------------
# 3. Universal OneBotV11Channel & Probe Helpers
# ---------------------------------------------------------------------------


def test_onebot_v11_wire_contract_lagrange_int_ids_and_ntqq_negative_message_id() -> None:
    # Negative int32 message_id from SnowLuma / NTQQ MUST succeed!
    transport = RecordingTransport(
        responses=[
            (
                200,
                json.dumps(
                    {
                        "status": "ok",
                        "retcode": 0,
                        "data": {
                            "can_at_all": True,
                            "remain_at_all_count_for_group": 5,
                            "remain_at_all_count_for_uin": 2,
                        },
                    }
                ).encode("utf-8"),
            ),
            (
                200,
                json.dumps(
                    {
                        "status": "ok",
                        "retcode": 0,
                        "data": {"message_id": -1845678901},
                    }
                ).encode("utf-8"),
            ),
        ]
    )
    ch = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002/?access_token=leaked_query_secret",
        token="real-bearer-token-999",
        target_type="group",
        target_id="987654321",
        mention_all=True,
        mention_users=["10001", "@10002", "10001"],
        custom_message="Farewell from {bot_name}: {repo_url}",
        bypass_proxy=False,
        transport=transport,
    )
    assert ch.is_cloud_syncable is False
    assert ch.reachability == "local_only"

    res = ch.send(_release_event())
    assert res.ok is True
    assert res.http_status == 200
    assert len(transport.calls) == 2

    pf_call, send_call = transport.calls
    # Never append ?access_token= to URL; Bearer header only; loopback forces bypass_proxy=True
    assert pf_call["url"] == "http://127.0.0.1:3002/get_group_at_all_remain"
    assert "access_token" not in pf_call["url"]
    assert pf_call["headers"]["Authorization"] == "Bearer real-bearer-token-999"
    assert pf_call["timeout"] == 4.0
    assert pf_call["bypass_proxy"] is True
    pf_body = json.loads(pf_call["body"].decode("utf-8"))
    assert type(pf_body["group_id"]) is int
    assert pf_body["group_id"] == 987654321

    assert send_call["url"] == "http://127.0.0.1:3002/send_group_msg"
    assert "access_token" not in send_call["url"]
    assert send_call["headers"]["Authorization"] == "Bearer real-bearer-token-999"
    assert send_call["headers"]["Content-Type"] == "application/json; charset=utf-8"
    send_body = json.loads(send_call["body"].decode("utf-8"))
    # Lagrange C# System.Text.Json requires JSON integer group_id
    assert type(send_body["group_id"]) is int
    assert send_body["group_id"] == 987654321
    assert send_body["auto_escape"] is False

    segs = send_body["message"]
    assert segs[0] == {"type": "at", "data": {"qq": "all"}}
    assert segs[1] == {"type": "at", "data": {"qq": "10001"}}
    assert segs[2] == {"type": "at", "data": {"qq": "10002"}}
    # Every at segment qq MUST be str
    for seg in segs[:3]:
        assert type(seg["data"]["qq"]) is str
    # Leading space after at segment and zero empty text segments
    assert segs[3]["type"] == "text"
    assert segs[3]["data"]["text"].startswith(" Farewell from MyBot:")
    assert all(not (s["type"] == "text" and s["data"]["text"] == "") for s in segs)


def test_onebot_v11_private_message_async_ok_and_no_empty_text_segment() -> None:
    transport = RecordingTransport(
        responses=[(200, b'{"status": "async", "retcode": 0, "data": null}')]
    )
    ch = OneBotV11Channel(
        endpoint_url="https://onebot.example.com/api/",
        token="pub-tok",
        target_type="private",
        target_id="555666777",
        mention_all=True,  # Must be ignored on private targets!
        mention_users=["10001"],  # Must be ignored on private targets!
        transport=transport,
    )
    assert ch.is_cloud_syncable is True
    assert ch.reachability == "public_https"

    res = ch.send(_release_event())
    assert res.ok is True
    assert len(transport.calls) == 1
    call = transport.calls[0]
    assert call["url"] == "https://onebot.example.com/api/send_private_msg"
    payload = json.loads(call["body"].decode("utf-8"))
    assert type(payload["user_id"]) is int
    assert payload["user_id"] == 555666777
    assert "group_id" not in payload
    assert payload["auto_escape"] is False
    assert all(seg["type"] != "at" for seg in payload["message"])

    # Empty custom_message with at(all) must NEVER emit empty {"type":"text","data":{"text":""}}
    transport2 = RecordingTransport(
        responses=[(200, b'{"status": "ok", "retcode": 0, "data": {"message_id": -1}}')]
    )
    ch2 = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        target_type="group",
        target_id=123456,
        mention_all=True,
        fallback_without_mention=False,
        custom_message="{sealed_note}",
        transport=transport2,
    )
    res2 = ch2.send(_release_event(sealed_note=""))
    assert res2.ok is True
    segs2 = json.loads(transport2.calls[0]["body"].decode("utf-8"))["message"]
    assert segs2 == [{"type": "at", "data": {"qq": "all"}}]


@pytest.mark.parametrize(
    "remain_data",
    [
        {"can_at_all": False, "remain_at_all_count_for_group": 5, "remain_at_all_count_for_uin": 5},
        {"can_at_all": True, "remain_at_all_count_for_group": 0, "remain_at_all_count_for_uin": 5},
        {"can_at_all": True, "remain_at_all_count_for_group": 5, "remain_at_all_count_for_uin": 0},
    ],
)
def test_onebot_v11_layer1_preflight_skips_at_all_upfront(remain_data: Dict[str, Any]) -> None:
    transport = RecordingTransport(
        responses=[
            (200, json.dumps({"status": "ok", "retcode": 0, "data": remain_data}).encode("utf-8")),
            (200, b'{"status": "ok", "retcode": 0, "data": {"message_id": -42}}'),
        ]
    )
    ch = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        target_type="group",
        target_id=88888,
        mention_all=True,
        mention_users=["20001"],
        transport=transport,
    )
    res = ch.send(_release_event())
    assert res.ok is True
    assert "fallback:preflight_at_all_unavailable" in res.detail
    assert len(transport.calls) == 2
    send_body = json.loads(transport.calls[1]["body"].decode("utf-8"))
    segs = send_body["message"]
    # at(all) skipped up front; remaining @uid + body preserved
    assert {"type": "at", "data": {"qq": "all"}} not in segs
    assert segs[0] == {"type": "at", "data": {"qq": "20001"}}
    assert segs[1]["type"] == "text"
    assert segs[1]["data"]["text"].startswith(" ")


@pytest.mark.parametrize(
    "preflight_resp",
    [
        (404, b"Not Found"),
        (200, b'{"status": "failed", "retcode": 1404, "wording": "unsupported"}'),
        TimeoutError("preflight timed out"),
    ],
)
def test_onebot_v11_layer1_ignores_404_1404_timeout_and_layer2_reactive_fallback(
    preflight_resp: Any,
) -> None:
    # Preflight fails cleanly -> Layer 2 tries at(all)+@uid -> retcode 100 -> strips at(all) -> ok!
    transport = RecordingTransport(
        responses=[
            preflight_resp,
            (200, b'{"status": "failed", "retcode": 100, "wording": "at all rejected"}'),
            (200, b'{"status": "ok", "retcode": 0, "data": {"message_id": -99}}'),
        ]
    )
    ch = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        target_type="group",
        target_id=88888,
        mention_all=True,
        mention_users=["20001"],
        transport=transport,
    )
    res = ch.send(_release_event())
    assert res.ok is True
    assert "sent_fallback_no_at_all(orig_retcode=100)" in res.detail
    assert len(transport.calls) == 3

    first_segs = json.loads(transport.calls[1]["body"].decode("utf-8"))["message"]
    assert first_segs[0] == {"type": "at", "data": {"qq": "all"}}
    assert first_segs[1] == {"type": "at", "data": {"qq": "20001"}}

    retry_segs = json.loads(transport.calls[2]["body"].decode("utf-8"))["message"]
    assert retry_segs[0] == {"type": "at", "data": {"qq": "20001"}}
    assert {"type": "at", "data": {"qq": "all"}} not in retry_segs


def test_onebot_v11_layer2_cascades_to_text_only_when_uid_also_fails() -> None:
    transport = RecordingTransport(
        responses=[
            (200, b'{"status": "failed", "retcode": 1404}'),  # preflight unsupported
            (200, b'{"status": "failed", "retcode": 1200, "wording": "at all denied"}'),
            (200, b'{"status": "failed", "retcode": 1200, "wording": "at user denied"}'),
            (200, b'{"status": "ok", "retcode": 0, "data": {"message_id": 7}}'),
        ]
    )
    ch = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        target_type="group",
        target_id=77777,
        mention_all=True,
        mention_users=["30001"],
        transport=transport,
    )
    res = ch.send(_release_event())
    assert res.ok is True
    assert "sent_fallback_text_only(orig_retcode=1200)" in res.detail
    assert len(transport.calls) == 4
    final_segs = json.loads(transport.calls[3]["body"].decode("utf-8"))["message"]
    assert len(final_segs) == 1
    assert final_segs[0]["type"] == "text"
    assert not final_segs[0]["data"]["text"].startswith(" ")


@pytest.mark.parametrize(
    "failure_response",
    [
        (401, b"Unauthorized secret-ob-tok"),
        (403, b"Forbidden secret-ob-tok"),
        (200, b'{"status": "failed", "retcode": 1401, "wording": "bad token secret-ob-tok"}'),
        (200, b'{"status": "failed", "retcode": 1403, "wording": "forbidden secret-ob-tok"}'),
        (200, b'{"status": "failed", "retcode": 1404, "wording": "action not found"}'),
        TimeoutError("socket timed out for secret-ob-tok"),
        urllib.error.URLError("connection reset secret-ob-tok"),
    ],
)
def test_onebot_v11_never_retries_on_auth_failure_404_or_timeout_and_scrubs_tokens(
    failure_response: Any,
) -> None:
    transport = RecordingTransport(
        responses=[
            (200, b'{"status": "ok", "retcode": 0, "data": {"can_at_all": true}}'),
            failure_response,
            (200, b'{"status": "ok", "retcode": 0, "data": {"message_id": 1}}'),
        ]
    )
    ch = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        token="secret-ob-tok",
        target_type="group",
        target_id=66666,
        mention_all=True,
        fallback_without_mention=True,
        transport=transport,
    )
    res = ch.send(_release_event())
    assert res.ok is False
    # Exactly 2 calls: 1 preflight + 1 send_group_msg (ZERO fallback retries!)
    assert len(transport.calls) == 2
    assert "secret-ob-tok" not in res.detail


def test_onebot_v11_preflight_401_aborts_and_suppress_mentions_skips_preflight() -> None:
    transport_401 = RecordingTransport(responses=[(401, b"bad token my-secret")])
    ch_401 = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        token="my-secret",
        target_type="group",
        target_id=66666,
        mention_all=True,
        transport=transport_401,
    )
    res_401 = ch_401.send(_release_event())
    assert res_401.ok is False
    assert res_401.http_status == 401
    assert len(transport_401.calls) == 1
    assert "my-secret" not in res_401.detail

    # suppress_mentions skips preflight and strips all at segments
    transport_sup = RecordingTransport(
        responses=[(200, b'{"status": "ok", "retcode": 0, "data": {"message_id": 1}}')]
    )
    ch_sup = OneBotV11Channel(
        endpoint_url="http://127.0.0.1:3002",
        target_type="group",
        target_id=66666,
        mention_all=True,
        mention_users=["10001"],
        suppress_mentions=True,
        transport=transport_sup,
    )
    res_sup = ch_sup.send(_release_event())
    assert res_sup.ok is True
    assert len(transport_sup.calls) == 1
    assert transport_sup.calls[0]["url"].endswith("/send_group_msg")
    segs = json.loads(transport_sup.calls[0]["body"].decode("utf-8"))["message"]
    assert all(s["type"] != "at" for s in segs)


def test_probe_onebot_v11_all_actions_and_secret_scrubbing() -> None:
    assert set(SUPPORTED_ONEBOT_PROBE_ACTIONS) == {
        "get_login_info",
        "get_group_list",
        "get_friend_list",
        "get_group_member_list",
        "get_group_at_all_remain",
    }
    assert mask_numeric_id(123456789) == "12***89"

    # 1. get_login_info
    t_login = RecordingTransport(
        responses=[
            (
                200,
                json.dumps(
                    {
                        "status": "ok",
                        "retcode": 0,
                        "data": {"user_id": 2345678901, "nickname": "DemoBot"},
                    }
                ).encode("utf-8"),
            )
        ]
    )
    res_login = probe_onebot_v11(
        "http://127.0.0.1:3002/?access_token=bad_qs_secret",
        "probe-secret-tok",
        action="get_login_info",
        transport=t_login,
    )
    assert res_login["ok"] is True
    assert res_login["nickname"] == "DemoBot"
    assert res_login["user_id"] == 2345678901
    assert res_login["masked_user_id"] == "23***01"
    assert t_login.calls[0]["url"] == "http://127.0.0.1:3002/get_login_info"
    assert t_login.calls[0]["headers"]["Authorization"] == "Bearer probe-secret-tok"

    # 2. get_group_list & get_friend_list
    t_lists = RecordingTransport(
        responses=[
            (
                200,
                json.dumps(
                    {"status": "ok", "retcode": 0, "data": [{"group_id": 111, "group_name": "G1"}]}
                ).encode("utf-8"),
            ),
            (
                200,
                json.dumps(
                    {"status": "ok", "retcode": 0, "data": [{"user_id": 222, "nickname": "Alice"}]}
                ).encode("utf-8"),
            ),
        ]
    )
    r_groups = probe_onebot_v11(
        "http://127.0.0.1:3002", action="get_group_list", transport=t_lists
    )
    r_friends = probe_onebot_v11(
        "http://127.0.0.1:3002", action="get_friend_list", transport=t_lists
    )
    assert r_groups["ok"] is True and r_groups["data"][0]["group_id"] == 111
    assert r_friends["ok"] is True and r_friends["data"][0]["user_id"] == 222

    # 3. get_group_member_list & get_group_at_all_remain coerce group_id to int
    t_grp = RecordingTransport(
        responses=[
            (
                200,
                json.dumps(
                    {"status": "ok", "retcode": 0, "data": [{"user_id": 10001, "nickname": "Bob"}]}
                ).encode("utf-8"),
            ),
            (200, b'{"status": "ok", "retcode": 0, "data": {"can_at_all": true}}'),
        ]
    )
    r_mem = probe_onebot_v11(
        "http://127.0.0.1:3002",
        action="get_group_member_list",
        params={"group_id": "999888"},
        transport=t_grp,
    )
    r_rem = probe_onebot_v11(
        "http://127.0.0.1:3002",
        action="get_group_at_all_remain",
        params={"group_id": "999888"},
        transport=t_grp,
    )
    assert r_mem["ok"] is True and r_rem["ok"] is True
    assert type(json.loads(t_grp.calls[0]["body"].decode("utf-8"))["group_id"]) is int
    assert type(json.loads(t_grp.calls[1]["body"].decode("utf-8"))["group_id"]) is int

    # 4. Error scrubbing (both Bearer token and query token scrubbed)
    t_err = RecordingTransport(
        responses=[(401, b"Invalid probe-secret-tok and bad_qs_secret")]
    )
    r_err = probe_onebot_v11(
        "http://127.0.0.1:3002/?access_token=bad_qs_secret",
        "probe-secret-tok",
        action="get_login_info",
        transport=t_err,
    )
    assert r_err["ok"] is False
    assert "probe-secret-tok" not in r_err["detail"]
    assert "bad_qs_secret" not in r_err["detail"]
    assert "***" in r_err["detail"]

    # 5. Unsupported action rejected cleanly
    r_bad = probe_onebot_v11("http://127.0.0.1:3002", action="delete_msg")
    assert r_bad["ok"] is False
    assert "unsupported" in r_bad["detail"]


# ---------------------------------------------------------------------------
# 4. AstrBotOpenApiChannel Enhancements
# ---------------------------------------------------------------------------


def test_astrbot_openapi_platform_mentions_custom_template_and_stock_4305_safety() -> None:
    # Discord -> @everyone + <@id>
    t_dc = RecordingTransport(default_response=(200, b'{"status": "ok"}'))
    ch_dc = AstrBotOpenApiChannel(
        api_url="https://astrbot.example.com",
        api_key="abk_testkey123",
        target_umo="my_dc:GroupMessage:12345",
        target_type="group",
        platform_type="discord",
        mention_all=True,
        mention_users=["999888777"],
        custom_message="Bye {bot_name}: {repo_url}",
        transport=t_dc,
    )
    assert ch_dc.is_cloud_syncable is True
    assert ch_dc.send(_release_event()).ok is True
    dc_payload = json.loads(t_dc.calls[0]["body"].decode("utf-8"))
    assert dc_payload["message"][0]["type"] == "plain"
    assert dc_payload["message"][0]["text"].startswith("@everyone <@999888777> Bye MyBot:")

    # Slack -> <!channel> + <@U...>
    t_sl = RecordingTransport(default_response=(200, b'{"status": "ok"}'))
    ch_sl = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185",
        api_key="abk_testkey123",
        target_umo="slack_main:GroupMessage:C123",
        platform_type="slack",
        mention_all=True,
        mention_users=["U0123456"],
        transport=t_sl,
    )
    assert ch_sl.is_cloud_syncable is False
    assert ch_sl.send(_release_event()).ok is True
    sl_text = json.loads(t_sl.calls[0]["body"].decode("utf-8"))["message"][0]["text"]
    assert sl_text.startswith("<!channel> <@U0123456> ")

    # Telegram -> ignores mention_all, emits @username
    t_tg = RecordingTransport(default_response=(200, b'{"status": "ok"}'))
    ch_tg = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185",
        api_key="abk_testkey123",
        target_umo="tg_bot:GroupMessage:-100123",
        platform_type="telegram",
        mention_all=True,
        mention_users=["@alice_dev", "123456"],
        transport=t_tg,
    )
    assert ch_tg.send(_release_event()).ok is True
    tg_text = json.loads(t_tg.calls[0]["body"].decode("utf-8"))["message"][0]["text"]
    assert tg_text.startswith("@alice_dev ")
    assert "@everyone" not in tg_text

    # QQ / aiocqhttp / lark -> plain text ONLY, never emits {"type": "at"} (no HTTP 400!)
    t_qq = RecordingTransport(default_response=(200, b'{"status": "ok"}'))
    ch_qq = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185",
        api_key="abk_testkey123",
        target_umo="aiocqhttp:GroupMessage:123456",
        platform_type="aiocqhttp",
        mention_all=True,
        mention_users=["10001"],
        transport=t_qq,
    )
    assert ch_qq.send(_release_event()).ok is True
    qq_parts = json.loads(t_qq.calls[0]["body"].decode("utf-8"))["message"]
    assert len(qq_parts) == 1
    assert qq_parts[0]["type"] == "plain"

    # Private target NEVER prepends mentions even on Discord
    t_dm = RecordingTransport(default_response=(200, b'{"status": "ok"}'))
    ch_dm = AstrBotOpenApiChannel(
        api_url="http://127.0.0.1:6185",
        api_key="abk_testkey123",
        target_umo="discord:FriendMessage:99999",
        platform_type="discord",
        mention_all=True,
        mention_users=["12345"],
        transport=t_dm,
    )
    assert ch_dm.send(_release_event()).ok is True
    dm_text = json.loads(t_dm.calls[0]["body"].decode("utf-8"))["message"][0]["text"]
    assert "@everyone" not in dm_text
    assert "<@12345>" not in dm_text


# ---------------------------------------------------------------------------
# 5. UniversalWebhookChannel — All 10 Providers Mention Matrix & Fallbacks
# ---------------------------------------------------------------------------


def test_webhook_mention_capabilities_covers_all_10_providers() -> None:
    assert set(WEBHOOK_MENTION_CAPABILITIES.keys()) == set(SUPPORTED_WEBHOOK_PROVIDERS)
    assert WEBHOOK_MENTION_CAPABILITIES["feishu"]["supports_at_all"] is True
    assert WEBHOOK_MENTION_CAPABILITIES["dingtalk"]["supports_at_all"] is True
    assert WEBHOOK_MENTION_CAPABILITIES["wecom"]["supports_at_all"] is True
    assert WEBHOOK_MENTION_CAPABILITIES["wecom"]["max_bytes"] == 2048
    assert WEBHOOK_MENTION_CAPABILITIES["discord"]["supports_at_all"] is True
    assert WEBHOOK_MENTION_CAPABILITIES["telegram"]["supports_at_all"] is False
    assert WEBHOOK_MENTION_CAPABILITIES["telegram"]["supports_at_user"] is True
    assert WEBHOOK_MENTION_CAPABILITIES["generic"]["supports_at_all"] is True
    for na_provider in ("bark", "serverchan", "pushplus", "ntfy"):
        assert WEBHOOK_MENTION_CAPABILITIES[na_provider]["supports_at_all"] is False
        assert WEBHOOK_MENTION_CAPABILITIES[na_provider]["supports_at_user"] is False


def test_webhook_discord_50035_guard_and_sealed_note_injection_block() -> None:
    # Case 1: mentions OFF + @everyone inside sealed_note -> allowed_mentions == {"parse": []}
    t_off = RecordingTransport(default_response=(204, b""))
    ch_off = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_all=False,
        mention_users=[],
        custom_message="Note: {sealed_note}",
        transport=t_off,
    )
    assert ch_off.send(_release_event(sealed_note="@everyone @here <@123>")).ok is True
    p_off = json.loads(t_off.calls[0]["body"].decode("utf-8"))
    assert p_off["allowed_mentions"] == {"parse": []}

    # Case 2: mention_all=True only -> {"parse": ["everyone"]}
    t_all = RecordingTransport(default_response=(204, b""))
    ch_all = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_all=True,
        transport=t_all,
    )
    assert ch_all.send(_release_event()).ok is True
    p_all = json.loads(t_all.calls[0]["body"].decode("utf-8"))
    assert p_all["content"].startswith("@everyone ")
    assert p_all["allowed_mentions"] == {"parse": ["everyone"]}

    # Case 3: mention_users=["123"] only -> NEVER put "users" in parse (prevents HTTP 400 50035)
    t_u = RecordingTransport(default_response=(204, b""))
    ch_u = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_all=False,
        mention_users=["123"],
        transport=t_u,
    )
    assert ch_u.send(_release_event()).ok is True
    p_u = json.loads(t_u.calls[0]["body"].decode("utf-8"))
    assert p_u["content"].startswith("<@123> ")
    assert p_u["allowed_mentions"] == {"parse": [], "users": ["123"]}
    assert "users" not in p_u["allowed_mentions"]["parse"]

    # Case 4: BOTH mention_all=True AND users + roles -> still NO "users"/"roles" in parse!
    t_both = RecordingTransport(default_response=(204, b""))
    ch_both = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_all=True,
        mention_users=["123", "role:456"],
        transport=t_both,
    )
    assert ch_both.send(_release_event()).ok is True
    p_both = json.loads(t_both.calls[0]["body"].decode("utf-8"))
    assert p_both["content"].startswith("@everyone <@123> <@&456> ")
    assert p_both["allowed_mentions"] == {
        "parse": ["everyone"],
        "users": ["123"],
        "roles": ["456"],
    }
    assert "users" not in p_both["allowed_mentions"]["parse"]
    assert "roles" not in p_both["allowed_mentions"]["parse"]

    # Case 5: HTTP 400 fallback retries ONCE without mentions; HTTP 401 never retries
    t_fb = RecordingTransport(responses=[(400, b'{"code": 50035}'), (204, b"")])
    ch_fb = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_all=True,
        fallback_without_mention=True,
        transport=t_fb,
    )
    res_fb = ch_fb.send(_release_event())
    assert res_fb.ok is True
    assert "fallback_without_mention" in res_fb.detail
    assert len(t_fb.calls) == 2
    p_retry = json.loads(t_fb.calls[1]["body"].decode("utf-8"))
    assert p_retry["allowed_mentions"] == {"parse": []}
    assert "@everyone" not in p_retry["content"]

    t_401 = RecordingTransport(responses=[(401, b"Unauthorized"), (204, b"")])
    ch_401 = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_all=True,
        transport=t_401,
    )
    assert ch_401.send(_release_event()).ok is False
    assert len(t_401.calls) == 1


def test_webhook_wecom_auto_text_switch_2048_byte_cap_and_markdown_compat() -> None:
    # No mentions -> stays markdown
    t_md = RecordingTransport(default_response=(200, b'{"errcode": 0, "errmsg": "ok"}'))
    ch_md = UniversalWebhookChannel(
        provider="wecom",
        url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k",
        transport=t_md,
    )
    assert ch_md.send(_release_event()).ok is True
    assert json.loads(t_md.calls[0]["body"].decode("utf-8"))["msgtype"] == "markdown"

    # With mentions -> auto-switches to text + <= 2048 UTF-8 bytes even with multi-byte Chinese!
    long_cn = "中文告别内容测试" * 400  # > 9600 UTF-8 bytes
    t_txt = RecordingTransport(default_response=(200, b'{"errcode": 0, "errmsg": "ok"}'))
    ch_txt = UniversalWebhookChannel(
        provider="wecom",
        url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k",
        mention_all=True,
        mention_users=["zhangsan", "13800138000", "mobile:13900139000"],
        custom_message=long_cn,
        transport=t_txt,
    )
    assert ch_txt.send(_release_event()).ok is True
    p_txt = json.loads(t_txt.calls[0]["body"].decode("utf-8"))
    assert p_txt["msgtype"] == "text"
    assert len(p_txt["text"]["content"].encode("utf-8")) <= 2048
    assert p_txt["text"]["mentioned_list"] == ["@all", "zhangsan"]
    assert p_txt["text"]["mentioned_mobile_list"] == ["13800138000", "13900139000"]

    # suppress_mentions=True keeps markdown mode!
    t_sup = RecordingTransport(default_response=(200, b'{"errcode": 0, "errmsg": "ok"}'))
    ch_sup = UniversalWebhookChannel(
        provider="wecom",
        url="https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k",
        mention_all=True,
        suppress_mentions=True,
        transport=t_sup,
    )
    assert ch_sup.send(_release_event()).ok is True
    assert json.loads(t_sup.calls[0]["body"].decode("utf-8"))["msgtype"] == "markdown"


def test_webhook_dingtalk_at_object_and_markdown_body_injection() -> None:
    t = RecordingTransport(default_response=(200, b'{"errcode": 0, "errmsg": "ok"}'))
    ch = UniversalWebhookChannel(
        provider="dingtalk",
        url="https://oapi.dingtalk.com/robot/send?access_token=tok",
        mention_all=True,
        mention_users=["13800138000", "mobile:13900139000", "zhangsan", "userid:lisi"],
        custom_message="Hello @zhangsan, repo is {repo_url}",
        transport=t,
    )
    assert ch.send(_release_event()).ok is True
    payload = json.loads(t.calls[0]["body"].decode("utf-8"))
    assert payload["msgtype"] == "markdown"
    assert payload["at"] == {
        "isAtAll": True,
        "atMobiles": ["13800138000", "13900139000"],
        "atUserIds": ["zhangsan", "lisi"],
    }
    md_text = payload["markdown"]["text"]
    assert "@13800138000" in md_text
    assert "@13900139000" in md_text
    assert "@lisi" in md_text
    # Already present @zhangsan is NOT duplicated
    assert md_text.count("@zhangsan") == 1


def test_webhook_feishu_at_tags_and_strip_at_fallback_retry() -> None:
    # Non-zero code -> strip <at ...> and retry ONCE
    t_code = RecordingTransport(
        responses=[
            (200, b'{"code": 19024, "msg": "at all disabled in group"}'),
            (200, b'{"code": 0, "msg": "success"}'),
        ]
    )
    ch = UniversalWebhookChannel(
        provider="feishu",
        url="https://open.feishu.cn/open-apis/bot/v2/hook/test",
        mention_all=True,
        mention_users=["ou_12345"],
        fallback_without_mention=True,
        transport=t_code,
    )
    res = ch.send(_release_event())
    assert res.ok is True
    assert "fallback_without_mention" in res.detail
    assert len(t_code.calls) == 2

    first_text = json.loads(t_code.calls[0]["body"].decode("utf-8"))["content"]["text"]
    assert '<at user_id="all">所有人</at>' in first_text
    assert '<at user_id="ou_12345"></at>' in first_text

    retry_text = json.loads(t_code.calls[1]["body"].decode("utf-8"))["content"]["text"]
    assert "<at " not in retry_text

    # StatusCode non-zero also triggers fallback
    t_sc = RecordingTransport(
        responses=[
            (200, b'{"StatusCode": 11232, "StatusMessage": "at error"}'),
            (200, b'{"StatusCode": 0, "StatusMessage": "success"}'),
        ]
    )
    ch_sc = UniversalWebhookChannel(
        provider="feishu",
        url="https://open.feishu.cn/open-apis/bot/v2/hook/test",
        mention_all=True,
        transport=t_sc,
    )
    assert ch_sc.send(_release_event()).ok is True
    assert len(t_sc.calls) == 2

    # Timeout NEVER retries
    t_to = RecordingTransport(responses=[TimeoutError("read timed out")])
    ch_to = UniversalWebhookChannel(
        provider="feishu",
        url="https://open.feishu.cn/open-apis/bot/v2/hook/test",
        mention_all=True,
        transport=t_to,
    )
    assert ch_to.send(_release_event()).ok is False
    assert len(t_to.calls) == 1


def test_webhook_telegram_html_escape_and_http_400_plain_fallback() -> None:
    # 1. mention_all is N/A -> ignored cleanly
    t_all = RecordingTransport(default_response=(200, b'{"ok": true}'))
    ch_all = UniversalWebhookChannel(
        provider="telegram",
        url="https://api.telegram.org/bot123:tok/sendMessage",
        chat_id="-100999",
        mention_all=True,
        transport=t_all,
    )
    assert ch_all.send(_release_event()).ok is True
    p_all = json.loads(t_all.calls[0]["body"].decode("utf-8"))
    assert "parse_mode" not in p_all
    assert "@all" not in p_all["text"]

    # 2. Username-only uses plain text without parse_mode
    t_un = RecordingTransport(default_response=(200, b'{"ok": true}'))
    ch_un = UniversalWebhookChannel(
        provider="telegram",
        url="https://api.telegram.org/bot123:tok/sendMessage",
        chat_id="-100999",
        mention_users=["@alice_dev"],
        transport=t_un,
    )
    assert ch_un.send(_release_event()).ok is True
    p_un = json.loads(t_un.calls[0]["body"].decode("utf-8"))
    assert "parse_mode" not in p_un
    assert p_un["text"].startswith("@alice_dev ")

    # 3. Numeric user_id uses HTML with html.escape() + HTTP 400 plain-text fallback
    t_html = RecordingTransport(
        responses=[
            (400, b'{"ok": false, "description": "Bad Request: can\'t parse entities"}'),
            (200, b'{"ok": true, "result": {}}'),
        ]
    )
    ch_html = UniversalWebhookChannel(
        provider="telegram",
        url="https://api.telegram.org/bot123:tok/sendMessage",
        chat_id="-100999",
        mention_users=["123456789", "@alice_dev"],
        custom_message="Note: {sealed_note}",
        fallback_without_mention=True,
        transport=t_html,
    )
    res_html = ch_html.send(_release_event(sealed_note="x < y & z > 0 <script>"))
    assert res_html.ok is True
    assert "fallback_without_mention" in res_html.detail
    assert len(t_html.calls) == 2

    p1 = json.loads(t_html.calls[0]["body"].decode("utf-8"))
    assert p1["parse_mode"] == "HTML"
    assert '<a href="tg://user?id=123456789">@123456789</a>' in p1["text"]
    assert "x &lt; y &amp; z &gt; 0 &lt;script&gt;" in p1["text"]

    p2 = json.loads(t_html.calls[1]["body"].decode("utf-8"))
    assert "parse_mode" not in p2
    assert "tg://user" not in p2["text"]
    assert "x < y & z > 0 <script>" in p2["text"]


def test_webhook_generic_mentions_and_drill_test_mode_and_na_providers() -> None:
    secret = "gen-secret"
    t = RecordingTransport(default_response=(200, b"ok"))
    ch = UniversalWebhookChannel(
        provider="generic",
        url="https://hooks.example.com/deadman",
        secret=secret,
        mention_all=True,
        mention_users=["u1", "u2"],
        custom_message="Farewell {bot_name}",
        transport=t,
    )
    # Test event with custom_message automatically applies drill banner!
    res = ch.send(_release_event(kind="test"))
    assert res.ok is True
    raw_body = t.calls[0]["body"]
    payload = json.loads(raw_body.decode("utf-8"))
    assert payload["mentions"] == {"all": True, "users": ["u1", "u2"]}
    assert payload["body"] == f"{DEFAULT_DRILL_BANNER}\nFarewell MyBot"
    expected_sig = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    assert t.calls[0]["headers"]["X-Deadman-Signature"] == f"sha256={expected_sig}"

    # N/A providers (bark/serverchan/pushplus/ntfy) stay clean & support custom_message
    for prov, url, sec in [
        ("bark", "https://api.day.app/devkey", ""),
        ("serverchan", "SCT12345", ""),
        ("pushplus", "", "pp-tok"),
        ("ntfy", "https://ntfy.example.com/topic", ""),
    ]:
        t_na = RecordingTransport(default_response=(200, b'{"code": 200, "msg": "ok"}'))
        if prov == "serverchan":
            t_na = RecordingTransport(default_response=(200, b'{"code": 0, "message": ""}'))
        ch_na = UniversalWebhookChannel(
            provider=prov,
            url=url,
            secret=sec,
            mention_all=True,
            mention_users=["u1"],
            custom_message="Custom {bot_name}",
            transport=t_na,
        )
        assert ch_na.is_cloud_syncable is True
        assert ch_na.send(_release_event()).ok is True


# ---------------------------------------------------------------------------
# 6. NotificationHub.from_config() Wiring & is_cloud_syncable Filtering
# ---------------------------------------------------------------------------


def test_notification_hub_from_config_wires_post_release_im_targets_and_reachability() -> None:
    transport = RecordingTransport(
        default_response=(200, b'{"status": "ok", "retcode": 0, "data": {"message_id": -7}}')
    )
    secrets = {
        "astrbot_openapi_key": "abk_default_key_123",
        "im_token_pr_qq_1": "ob_local_secret",
        "im_token_pr_qq_pub": "ob_public_secret",
        "wh_discord_url": "https://discord.com/api/webhooks/1/tok",
        "wh_local_hook": "http://127.0.0.1:9999/hook",
    }

    class FakeSecretStore:
        def get(self, key: str) -> Optional[str]:
            return secrets.get(key)

    cfg = {
        "profile": {"brand_name": "Deadman", "bot_name": "MyBot"},
        "github": {"proxy_mode": "direct"},
        "notifications": {
            "astrbot_im": {
                "enabled": True,
                "api_url": "http://127.0.0.1:6185",
                "openapi_key_secret": "astrbot_openapi_key",
                "target_umo": "aiocqhttp:FriendMessage:10001",
            },
            "desktop": {"enabled": True},
            "email": {
                "enabled": False,
                "smtp_host": "smtp.example.com",
                "from_addr": "bot@example.com",
            },
            "post_release_im_targets": [
                {
                    "id": "im_1",
                    "label": "Local QQ Group",
                    "enabled": True,
                    "engine": "onebot_v11",
                    "target_type": "group",
                    "target_id": "123456789",
                    "endpoint_url": "http://127.0.0.1:3002",
                    "token_secret_key": "im_token_pr_qq_1",
                    "mention_all": True,
                    "fallback_without_mention": False,
                },
                {
                    "id": "im_2",
                    "label": "Public HTTPS OneBot",
                    "enabled": True,
                    "engine": "onebot_v11",
                    "target_type": "private",
                    "target_id": "555666",
                    "endpoint_url": "https://onebot.example.com",
                    "token_secret_key": "im_token_pr_qq_pub",
                },
                {
                    "id": "im_3",
                    "label": "Public HTTP OneBot (Not Cloud Syncable)",
                    "enabled": True,
                    "engine": "onebot_v11",
                    "target_type": "private",
                    "target_id": "555667",
                    "endpoint_url": "http://onebot.example.com:3002",
                },
                {
                    "id": "im_4",
                    "label": "Local AstrBot Discord Group",
                    "enabled": True,
                    "engine": "astrbot_openapi",
                    "target_type": "group",
                    "target_id": "dc_main:GroupMessage:999",
                    "platform_type": "discord",
                    "mention_all": True,
                    # Empty endpoint_url & token_secret_key inherit from notifications.astrbot_im!
                },
                {
                    "id": "im_5",
                    "label": "Public HTTPS AstrBot",
                    "enabled": True,
                    "engine": "astrbot_openapi",
                    "target_type": "group",
                    "target_id": "slack:GroupMessage:C1",
                    "endpoint_url": "https://astrbot.example.com",
                },
            ],
            "post_release_contacts": [
                {
                    "name": "Cloud Discord",
                    "provider": "discord",
                    "enabled": True,
                    "url_secret_key": "wh_discord_url",
                    "mention_all": True,
                },
                {
                    "name": "Local Generic Hook",
                    "provider": "generic",
                    "enabled": True,
                    "url_secret_key": "wh_local_hook",
                },
            ],
            "post_release_emails": ["friend@example.com"],
        },
    }

    hub = NotificationHub.from_config(cfg, secret_store=FakeSecretStore(), transport=transport)
    by_name = {ch.name: ch for ch in hub.post_release_channels}

    assert isinstance(by_name["Local QQ Group"], OneBotV11Channel)
    assert by_name["Local QQ Group"].is_cloud_syncable is False

    assert isinstance(by_name["Public HTTPS OneBot"], OneBotV11Channel)
    assert by_name["Public HTTPS OneBot"].is_cloud_syncable is True

    assert isinstance(by_name["Public HTTP OneBot (Not Cloud Syncable)"], OneBotV11Channel)
    assert by_name["Public HTTP OneBot (Not Cloud Syncable)"].is_cloud_syncable is False

    assert isinstance(by_name["Local AstrBot Discord Group"], AstrBotOpenApiChannel)
    assert by_name["Local AstrBot Discord Group"].is_cloud_syncable is False
    assert by_name["Local AstrBot Discord Group"].api_url == "http://127.0.0.1:6185"

    assert isinstance(by_name["Public HTTPS AstrBot"], AstrBotOpenApiChannel)
    assert by_name["Public HTTPS AstrBot"].is_cloud_syncable is True

    assert isinstance(by_name["Cloud Discord"], UniversalWebhookChannel)
    assert by_name["Cloud Discord"].is_cloud_syncable is True
    assert by_name["Cloud Discord"].mention_all is True

    assert isinstance(by_name["Local Generic Hook"], UniversalWebhookChannel)
    assert by_name["Local Generic Hook"].is_cloud_syncable is False

    assert isinstance(by_name["post_release_email"], SmtpEmailChannel)
    assert by_name["post_release_email"].is_cloud_syncable is True

    assert DesktopNotifyChannel().is_cloud_syncable is False
    assert SmtpEmailChannel(smtp_host="127.0.0.1").is_cloud_syncable is False

    # Filter only local_only channels and dispatch
    local_only = [
        ch for ch in hub.post_release_channels if not getattr(ch, "is_cloud_syncable", True)
    ]
    local_names = {ch.name for ch in local_only}
    assert local_names == {
        "Local QQ Group",
        "Public HTTP OneBot (Not Cloud Syncable)",
        "Local AstrBot Discord Group",
        "Local Generic Hook",
    }
    results = hub.send_post_release_notices(event=_release_event(), channels=local_only)
    assert len(results) == 4
    assert all(r.ok for r in results)


# ---------------------------------------------------------------------------
# 7. Wave 3B Security & Parity Regressions (P1-4, P1-5, P2-7, P2-8, P2-10)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "file:///etc/passwd",
        "file://C:/Windows/System32/drivers/etc/hosts",
        "ftp://example.com/api",
        "data:text/plain,hello",
        "javascript:alert(1)",
        "http://",
        "https://bad host.example.com",
        "https://example.com:99999",
    ],
)
def test_astrbot_openapi_rejects_non_http_schemes_without_invoking_urllib(
    bad_url: str,
) -> None:
    from astrbot_deadman.core.notifier import _resolve_astrbot_messages_url

    assert _resolve_astrbot_messages_url(bad_url) == ""

    transport = RecordingTransport()
    ch = AstrBotOpenApiChannel(
        api_url=bad_url,
        api_key="abk_testkey",
        target_umo="discord:GroupMessage:123",
        transport=transport,
    )
    res = ch.send(_release_event())
    assert res.ok is False
    assert res.detail == "invalid_api_url"
    assert transport.calls == []

    # Also prove real default_http_transport is never reached for file:// URLs
    ch_real = AstrBotOpenApiChannel(
        api_url=bad_url,
        api_key="abk_testkey",
        target_umo="discord:GroupMessage:123",
    )
    res_real = ch_real.send(_release_event())
    assert res_real.ok is False
    assert res_real.detail == "invalid_api_url"


@pytest.mark.parametrize(
    ("provider", "url", "secret", "payload"),
    [
        (
            "feishu",
            "https://open.feishu.cn/open-apis/bot/v2/hook/x",
            "",
            {"code": "ERR_BAD", "msg": "bad"},
        ),
        (
            "feishu",
            "https://open.feishu.cn/open-apis/bot/v2/hook/x",
            "",
            {"StatusCode": "ERR_ST", "StatusMessage": "fail"},
        ),
        (
            "feishu",
            "https://open.feishu.cn/open-apis/bot/v2/hook/x",
            "",
            {"code": None, "StatusCode": "ERR_ST"},
        ),
        ("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/x", "", {"code": ["bad"]}),
        ("feishu", "https://open.feishu.cn/open-apis/bot/v2/hook/x", "", {"code": True}),
        (
            "dingtalk",
            "https://oapi.dingtalk.com/robot/send?access_token=t",
            "",
            {"errcode": "ERR_DT", "errmsg": "denied"},
        ),
        (
            "wecom",
            "https://qyapi.weixin.qq.com/cgi-bin/webhook/send?key=k",
            "",
            {"errcode": "ERR_WC", "errmsg": "denied"},
        ),
        ("pushplus", "", "pp-tok", {"code": "ERR_PP", "msg": "bad"}),
        ("serverchan", "SCT12345", "", {"code": "ERR_SC", "message": "bad"}),
        ("bark", "https://api.day.app/dev", "", {"code": "ERR_BK", "message": "bad"}),
    ],
)
def test_check_provider_api_error_handles_non_numeric_codes_without_crashing(
    provider: str, url: str, secret: str, payload: Dict[str, Any]
) -> None:
    transport = RecordingTransport(
        default_response=(200, json.dumps(payload).encode("utf-8"))
    )
    ch = UniversalWebhookChannel(
        provider=provider,
        url=url,
        secret=secret,
        transport=transport,
    )
    res = ch.send(_release_event())
    assert res.ok is False
    assert f"{provider}_error" in res.detail

    # Empty string code does not crash and is not misclassified as an error
    t_empty = RecordingTransport(default_response=(200, b'{"code": "", "errcode": ""}'))
    ch_empty = UniversalWebhookChannel(
        provider=provider, url=url, secret=secret, transport=t_empty
    )
    assert ch_empty.send(_release_event()).ok is True


@pytest.mark.parametrize(
    "obfuscated_url",
    [
        "https://127.1:3000/onebot",
        "https://0177.0.0.1:3000/onebot",
        "https://0x7f.0.0.1:3000/onebot",
        "https://0x7f.0x0.0x0.0x1/onebot",
        "https://192.168.1:3000/onebot",
        "https://2130706433:3000/onebot",
        "https://0x7f000001/onebot",
        "https://127.0.0.01/onebot",
        "https://010.0.0.1/onebot",
        "https://999.999.999.999/onebot",
        "https://192.0.2.1/onebot",
        "https://224.0.0.1/onebot",
    ],
)
def test_reachability_rejects_shorthand_octal_hex_numeric_and_non_global_ipv4(
    obfuscated_url: str,
) -> None:
    cls = classify_endpoint_reachability(obfuscated_url)
    assert cls in ("invalid", "local_only")
    assert is_cloud_syncable_url(obfuscated_url, require_https=True) is False
    assert is_cloud_syncable_url(obfuscated_url, require_https=False) is False


def test_universal_webhook_is_cloud_syncable_requires_https() -> None:
    ch_http = UniversalWebhookChannel(
        provider="generic",
        url="http://hooks.example.com/deadman",
    )
    assert ch_http.reachability == "public_http"
    assert ch_http.is_cloud_syncable is False

    ch_https = UniversalWebhookChannel(
        provider="generic",
        url="https://hooks.example.com/deadman",
    )
    assert ch_https.reachability == "public_https"
    assert ch_https.is_cloud_syncable is True


def test_discord_user_prefix_and_telegram_username_validation_parity() -> None:
    # Discord user:<snowflake> in UniversalWebhookChannel
    t_dc = RecordingTransport(default_response=(204, b""))
    ch_dc = UniversalWebhookChannel(
        provider="discord",
        url="https://discord.com/api/webhooks/1/tok",
        mention_users=["user:123456789012345678", "role:987654321098765432"],
        transport=t_dc,
    )
    assert ch_dc.send(_release_event()).ok is True
    dc_body = json.loads(t_dc.calls[0]["body"].decode("utf-8"))
    assert "<@123456789012345678>" in dc_body["content"]
    assert "<@&987654321098765432>" in dc_body["content"]
    assert dc_body["allowed_mentions"] == {
        "parse": [],
        "users": ["123456789012345678"],
        "roles": ["987654321098765432"],
    }

    # Discord user:<snowflake> in AstrBotOpenApiChannel does not duplicate as @user:...
    t_ab = RecordingTransport(default_response=(200, b'{"status": "ok"}'))
    ch_ab = AstrBotOpenApiChannel(
        api_url="https://astrbot.example.com",
        api_key="abk_test",
        target_umo="dc:GroupMessage:123",
        platform_type="discord",
        mention_users=["user:111222333", "role:444555666"],
        transport=t_ab,
    )
    assert ch_ab.send(_release_event()).ok is True
    ab_text = json.loads(t_ab.calls[0]["body"].decode("utf-8"))["message"][0]["text"]
    assert "<@111222333>" in ab_text
    assert "<@&444555666>" in ab_text
    assert "@user:" not in ab_text

    # Telegram drops invalid usernames (<5 chars or illegal chars) while keeping valid ones
    t_tg = RecordingTransport(default_response=(200, b'{"ok": true}'))
    ch_tg = UniversalWebhookChannel(
        provider="telegram",
        url="https://api.telegram.org/bot123:tok/sendMessage",
        chat_id="-100999",
        mention_users=["@ab", "@bad!user<script>", "@valid_user1", "555666"],
        transport=t_tg,
    )
    assert ch_tg.send(_release_event()).ok is True
    tg_body = json.loads(t_tg.calls[0]["body"].decode("utf-8"))
    assert "@valid_user1" in tg_body["text"]
    assert 'tg://user?id=555666' in tg_body["text"]
    assert "@ab" not in tg_body["text"]
    assert "bad!user" not in tg_body["text"]


def test_default_http_transport_strips_auth_headers_on_cross_origin_redirect() -> None:
    import http.server
    import socketserver
    import threading

    from astrbot_deadman.core.notifier import default_http_transport

    received_b: List[Dict[str, str]] = []
    received_a_same: List[Dict[str, str]] = []

    class _DestHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_GET(self) -> None:  # noqa: N802
            received_b.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

    class _Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
        daemon_threads = True
        allow_reuse_address = True

    srv_b = _Server(("127.0.0.1", 0), _DestHandler)
    port_b = srv_b.server_address[1]

    class _SrcHandler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length") or "0")
            if length:
                self.rfile.read(length)
            if self.path == "/cross":
                self.send_response(302)
                self.send_header("Location", f"http://127.0.0.1:{port_b}/collect")
                self.end_headers()
            elif self.path == "/same":
                self.send_response(302)
                self.send_header("Location", "/final")
                self.end_headers()
            elif self.path == "/file-redir":
                self.send_response(302)
                self.send_header("Location", "file:///etc/passwd")
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            received_a_same.append({k.lower(): v for k, v in self.headers.items()})
            self.send_response(200)
            self.send_header("Content-Length", "4")
            self.end_headers()
            self.wfile.write(b"same")

    srv_a = _Server(("127.0.0.1", 0), _SrcHandler)
    port_a = srv_a.server_address[1]
    t_a = threading.Thread(target=srv_a.serve_forever, daemon=True)
    t_b = threading.Thread(target=srv_b.serve_forever, daemon=True)
    t_a.start()
    t_b.start()
    try:
        hdrs = {
            "Authorization": "Bearer super-secret-token",
            "X-API-Key": "abk_secret_key_123",
            "X-Custom-Tag": "keep-me",
        }
        # 1. Cross-origin (port_a -> port_b) MUST strip Authorization & X-API-Key!
        st_cross, body_cross = default_http_transport(
            "POST", f"http://127.0.0.1:{port_a}/cross", hdrs, b"{}", 5.0, True, None
        )
        assert st_cross == 200 and body_cross == b"ok"
        assert len(received_b) == 1
        assert "authorization" not in received_b[0]
        assert "x-api-key" not in received_b[0]
        assert received_b[0].get("x-custom-tag") == "keep-me"

        # 2. Same-origin (port_a /same -> port_a /final) preserves Authorization & X-API-Key
        st_same, body_same = default_http_transport(
            "POST", f"http://127.0.0.1:{port_a}/same", hdrs, b"{}", 5.0, True, None
        )
        assert st_same == 200 and body_same == b"same"
        assert len(received_a_same) == 1
        assert received_a_same[0].get("authorization") == "Bearer super-secret-token"
        assert received_a_same[0].get("x-api-key") == "abk_secret_key_123"

        # 3. Redirect to file:// is blocked (returns 302 error status, never reads local file)
        st_file, _ = default_http_transport(
            "POST", f"http://127.0.0.1:{port_a}/file-redir", hdrs, b"{}", 5.0, True, None
        )
        assert st_file == 302
    finally:
        srv_a.shutdown()
        srv_a.server_close()
        srv_b.shutdown()
        srv_b.server_close()
        t_a.join(timeout=3.0)
        t_b.join(timeout=3.0)
