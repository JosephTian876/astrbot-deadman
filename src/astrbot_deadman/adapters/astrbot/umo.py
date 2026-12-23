"""Universal 18-platform AstrBot Unified Message Origin (UMO) parser and anonymizer.

AstrBot formats every Unified Message Origin strictly as::

    <platform_id>:<message_type>:<session_id>

where ``platform_id`` forbids ``:`` and ``!``, ``message_type`` is one of
``GroupMessage``, ``FriendMessage``, or ``OtherMessage``, and ``session_id`` may
contain arbitrary platform-specific characters including ``#`` (Telegram forum
topics), ``!`` (WebChat ``webchat!{user}!{cid}`` and Matrix room IDs), ``%``
(Lark ``unique_session`` and Misskey ``room%``/``chat%``/``note%``), ``@``
(Weixin OC and Matrix user IDs), ``+/=`` (DingTalk Base64 conversation IDs),
and ``:`` (Matrix homeserver suffixes).

Therefore UMOs MUST ALWAYS be parsed via ``split(":", 2)`` and NEVER via a
restrictive ``[A-Za-z0-9_-]+`` regular expression.
"""

from __future__ import annotations

import hashlib
import hmac
import re
from dataclasses import dataclass
from typing import Any, Collection, FrozenSet, Iterable, Mapping, Optional, Set, Tuple, Union

MESSAGE_TYPE_GROUP = "GroupMessage"
MESSAGE_TYPE_FRIEND = "FriendMessage"
MESSAGE_TYPE_OTHER = "OtherMessage"

VALID_MESSAGE_TYPES: FrozenSet[str] = frozenset(
    {
        MESSAGE_TYPE_GROUP,
        MESSAGE_TYPE_FRIEND,
        MESSAGE_TYPE_OTHER,
    }
)

# All 18 built-in AstrBot messaging platform sources plus Matrix (supported in event_bus.py).
BUILTIN_PLATFORMS: FrozenSet[str] = frozenset(
    {
        "aiocqhttp",
        "qqofficial",
        "qq_official",
        "qqofficial_webhook",
        "qq_official_webhook",
        "telegram",
        "discord",
        "lark",
        "dingtalk",
        "slack",
        "wecom",
        "wecom_ai_bot",
        "weixin_oc",
        "weixin_official_account",
        "webchat",
        "kook",
        "line",
        "mattermost",
        "satori",
        "misskey",
        "matrix",
    }
)

# Platforms whose conversations are inherently private / 1-on-1.
PRIVATE_ONLY_PLATFORMS: FrozenSet[str] = frozenset(
    {
        "webchat",
        "wecom",
        "weixin_oc",
        "weixin_official_account",
    }
)

# Platform aliases normalized to canonical source names.
PLATFORM_ALIASES: Mapping[str, str] = {
    "qq_official": "qqofficial",
    "qq_official_webhook": "qqofficial_webhook",
    "onebot": "aiocqhttp",
    "onebot_v11": "aiocqhttp",
    "onebot11": "aiocqhttp",
    "feishu": "lark",
    "tg": "telegram",
    "weixin_personal": "weixin_oc",
}

# Platforms that construct unique_session=True group session_ids as "{sender_id}_{group_id}".
_UNDERSCORE_UNIQUE_SESSION_PLATFORMS: FrozenSet[str] = frozenset(
    {
        "aiocqhttp",
        "slack",
        "qqofficial",
        "qqofficial_webhook",
        "discord",
        "matrix",
    }
)

# Prefixes that legitimately contain underscores in normal (non-compound) group session IDs.
_NON_COMPOUND_GROUP_PREFIXES: Tuple[str, ...] = (
    "wecom_ai_bot_wecomai_",
    "oc_",
)

_DEFAULT_PLACEHOLDER_ADMIN = "astrbot"
_DIGITS_PAIR_RE = re.compile(r"^\d+_\d+$")
_HEX_OR_ALNUM_PAIR_RE = re.compile(r"^[A-Za-z0-9]+_[A-Za-z0-9]+$")


def normalize_platform_type(platform_name: Optional[str]) -> str:
    """Normalize a platform type/ID alias to its canonical lowercase identifier."""
    if not platform_name:
        return ""
    lowered = platform_name.strip().lower()
    return PLATFORM_ALIASES.get(lowered, lowered)


@dataclass(frozen=True)
class ParsedUmo:
    """Structured representation of a parsed AstrBot Unified Message Origin."""

    platform_id: str
    message_type: str
    session_id: str
    raw: str = ""

    def __post_init__(self) -> None:
        if not self.raw:
            object.__setattr__(
                self,
                "raw",
                f"{self.platform_id}:{self.message_type}:{self.session_id}",
            )

    @property
    def is_group(self) -> bool:
        return self.message_type == MESSAGE_TYPE_GROUP

    @property
    def is_friend(self) -> bool:
        return self.message_type == MESSAGE_TYPE_FRIEND

    @property
    def is_other(self) -> bool:
        return self.message_type == MESSAGE_TYPE_OTHER

    @property
    def is_webchat(self) -> bool:
        return (
            self.platform_id.lower() == "webchat"
            or self.session_id.startswith("webchat!")
        )

    @property
    def is_private(self) -> bool:
        return is_private_umo(self)

    @property
    def canonical(self) -> str:
        return f"{self.platform_id}:{self.message_type}:{self.session_id}"


def parse_umo(umo: Union[str, ParsedUmo]) -> Optional[ParsedUmo]:
    """Parse an AstrBot UMO strictly using ``split(":", 2)``.

    Returns ``None`` if the input is not a valid 3-part AstrBot UMO.
    Never restricts ``session_id`` to ``[A-Za-z0-9_-]+``.
    """
    if isinstance(umo, ParsedUmo):
        return umo
    if not isinstance(umo, str):
        return None
    text = umo.strip()
    if not text or ":" not in text:
        return None
    parts = text.split(":", 2)
    if len(parts) != 3:
        return None
    platform_id, message_type, session_id = parts
    if not platform_id or not session_id:
        return None
    if "!" in platform_id or any(ch.isspace() for ch in platform_id):
        return None
    if message_type not in VALID_MESSAGE_TYPES:
        return None
    return ParsedUmo(
        platform_id=platform_id,
        message_type=message_type,
        session_id=session_id,
        raw=text,
    )


def parse_webchat_session(umo_or_session: Union[str, ParsedUmo]) -> Optional[Tuple[str, str]]:
    """Parse a WebChat session identifier into ``(username, cid)``.

    Accepts either a full UMO (``webchat:FriendMessage:webchat!alice!uuid``) or a
    bare session ID (``webchat!alice!uuid``).
    """
    if isinstance(umo_or_session, ParsedUmo):
        session_id = umo_or_session.session_id
    elif isinstance(umo_or_session, str):
        parsed = parse_umo(umo_or_session)
        session_id = parsed.session_id if parsed is not None else umo_or_session.strip()
    else:
        return None

    if not session_id.startswith("webchat!"):
        return None
    parts = session_id.split("!", 2)
    if len(parts) != 3 or not parts[2]:
        return None
    return parts[1], parts[2]


def extract_webchat_cid(umo_or_session: Union[str, ParsedUmo]) -> Optional[str]:
    """Extract the conversation ID (``cid``) stored in ``platform_message_history.user_id``."""
    parsed = parse_webchat_session(umo_or_session)
    return parsed[1] if parsed is not None else None


def is_private_umo(
    umo: Union[str, ParsedUmo],
    *,
    platform_types: Optional[Mapping[str, str]] = None,
) -> bool:
    """Return True if a UMO represents a private, WebChat, or non-group session.

    Returns True for:
    - ``FriendMessage`` on any platform
    - ``OtherMessage`` on any platform (e.g. Misskey notes, system/private fallback)
    - Any ``webchat`` UMO or bare ``webchat!...`` session string
    - Private-only platform adapters (``wecom``, ``weixin_oc``, ``weixin_official_account``)
    """
    if isinstance(umo, str):
        stripped = umo.strip()
        if stripped.startswith("webchat!"):
            return True
        parsed = parse_umo(stripped)
        if parsed is None:
            return False
    elif isinstance(umo, ParsedUmo):
        parsed = umo
    else:
        return False

    if parsed.message_type in (MESSAGE_TYPE_FRIEND, MESSAGE_TYPE_OTHER):
        return True
    if parsed.is_webchat:
        return True

    ptype = normalize_platform_type(
        (platform_types or {}).get(parsed.platform_id) or parsed.platform_id
    )
    if ptype in PRIVATE_ONLY_PLATFORMS:
        return True
    return False


def _resolve_platform_type(
    parsed: ParsedUmo,
    platform_type: Optional[str] = None,
    platform_types: Optional[Mapping[str, str]] = None,
) -> str:
    if platform_type:
        return normalize_platform_type(platform_type)
    if platform_types and parsed.platform_id in platform_types:
        return normalize_platform_type(platform_types[parsed.platform_id])
    return normalize_platform_type(parsed.platform_id)


def _strip_misskey_room_session(session_id: str, owner_set: Set[str]) -> Optional[str]:
    """Extract canonical room ID from Misskey ``room%{room}`` or ``room%{room}_{sender}``."""
    if not session_id.startswith("room%"):
        return None
    rest = session_id[len("room%") :]
    if not rest or rest == "unknown":
        return None
    # Strip explicit owner suffix first (preserves underscores inside room IDs).
    for oid in sorted(owner_set, key=len, reverse=True):
        suffix = f"_{oid}"
        if rest.endswith(suffix) and len(rest) > len(suffix):
            return rest[: -len(suffix)]
    if "_" in rest:
        left, right = rest.rsplit("_", 1)
        if left and right:
            return left
    return rest


def extract_group_id(
    umo: Union[str, ParsedUmo],
    owner_ids: Collection[str] = (),
    *,
    platform_type: Optional[str] = None,
    platform_types: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Extract the canonical group ID from a ``GroupMessage`` UMO.

    Handles all 18 AstrBot platforms plus ``unique_session=True`` compound forms:
    - Telegram forum topics: ``{chat_id}#{thread_id}`` -> ``{chat_id}``
    - Lark ``unique_session``: ``{sender}%{group}`` -> ``{group}``
    - Misskey rooms: ``room%{room}`` or ``room%{room}_{sender}`` -> ``{room}``
    - Matrix ``unique_session``: ``@user:server_!room:server`` -> ``!room:server``
    - OneBot / QQ Official / Slack / Discord ``unique_session``:
      ``{sender}_{group}`` -> ``{group}``
    - WeCom AI Bot: preserves ``wecom_ai_bot_wecomai_{chatid}`` intact
    - DingTalk ``unique_session``: rejects sender-only ``session_id`` matching ``owner_ids``

    Returns ``None`` for non-group UMOs, WebChat, private-only platforms, or
    rejected sender-only DingTalk sessions.
    """
    parsed = parse_umo(umo)
    if parsed is None:
        return None
    if is_private_umo(parsed, platform_types=platform_types):
        return None
    if not parsed.is_group:
        return None

    owner_set = {str(x).strip() for x in owner_ids if str(x).strip()}
    session_id = parsed.session_id
    ptype = _resolve_platform_type(parsed, platform_type, platform_types)

    # DingTalk unique_session replaces group_id with sender_id. Also reject any
    # group session_id that directly equals an owner_id to avoid leaking owner DMs.
    if session_id in owner_set:
        return None

    # 1. Telegram supergroup forum topics: "{chat_id}#{thread_id}"
    if "#" in session_id:
        base_chat, _thread = session_id.split("#", 1)
        if base_chat and base_chat not in owner_set:
            return base_chat
        return None

    # 2. Misskey rooms: "room%{room}" or unique_session "room%{room}_{sender}"
    if session_id.startswith("room%"):
        room_id = _strip_misskey_room_session(session_id, owner_set)
        if room_id and room_id not in owner_set:
            return room_id
        return None

    # Misskey non-room prefixes (chat%/note%) should never be treated as groups.
    if session_id.startswith(("chat%", "note%")):
        return None

    # 3. Lark unique_session: "{sender}%{group}"
    if "%" in session_id:
        _left, right = session_id.split("%", 1)
        if right and right not in owner_set:
            return right
        return None

    # 4. Preserve known single-token prefixes containing underscores (WeCom AI Bot, Lark oc_).
    if session_id.startswith(_NON_COMPOUND_GROUP_PREFIXES):
        return session_id

    # 5. Matrix unique_session: "@sender:hs_!room:hs"
    if session_id.startswith("@") and "_!" in session_id:
        _sender, room_rest = session_id.split("_!", 1)
        if room_rest:
            return f"!{room_rest}"

    # 6. Explicit owner prefix "{owner_id}_{group_id}" on any platform
    for oid in sorted(owner_set, key=len, reverse=True):
        prefix = f"{oid}_"
        if session_id.startswith(prefix) and len(session_id) > len(prefix):
            candidate = session_id[len(prefix) :]
            return candidate if candidate not in owner_set else None

    # 7. Platform-specific "{sender_id}_{group_id}" unique_session decomposition.
    # Never split colon-bearing session IDs (prevents nested UMOs or Matrix room IDs
    # from being sliced into bogus fragments like "qq:GroupMessage:<id>").
    if (
        ptype in _UNDERSCORE_UNIQUE_SESSION_PLATFORMS
        and "_" in session_id
        and ":" not in session_id
    ):
        if ptype == "matrix" and session_id.startswith("!"):
            return session_id
        left, right = session_id.split("_", 1)
        if left and right:
            return right if right not in owner_set else None

    # 8. Custom/renamed platform heuristic for numeric "{digits}_{digits}" compound IDs
    if _DIGITS_PAIR_RE.match(session_id):
        _left, right = session_id.split("_", 1)
        return right if right not in owner_set else None

    return session_id


def extract_sender_id_from_umo(
    umo: Union[str, ParsedUmo],
    owner_ids: Collection[str] = (),
    *,
    platform_type: Optional[str] = None,
    platform_types: Optional[Mapping[str, str]] = None,
) -> Optional[str]:
    """Best-effort extraction of sender/user ID from private or unique_session UMOs."""
    parsed = parse_umo(umo)
    if parsed is None:
        wc = parse_webchat_session(umo) if isinstance(umo, str) else None
        return wc[0] if wc is not None else None

    session_id = parsed.session_id
    if parsed.is_webchat:
        wc = parse_webchat_session(parsed)
        return wc[0] if wc is not None else None

    if parsed.is_friend or parsed.is_other:
        if session_id.startswith(("chat%", "note%")):
            return session_id.split("%", 1)[1] or None
        if session_id.startswith("wecom_ai_bot_wecomai_"):
            return session_id[len("wecom_ai_bot_wecomai_") :] or None
        return session_id

    owner_set = {str(x).strip() for x in owner_ids if str(x).strip()}
    ptype = _resolve_platform_type(parsed, platform_type, platform_types)

    if session_id in owner_set:
        return session_id
    if session_id.startswith("room%") and "_" in session_id:
        rest = session_id[len("room%") :]
        for oid in sorted(owner_set, key=len, reverse=True):
            if rest.endswith(f"_{oid}"):
                return oid
        return rest.rsplit("_", 1)[1] or None
    if "%" in session_id:
        return session_id.split("%", 1)[0] or None
    if session_id.startswith("@") and "_!" in session_id:
        return session_id.split("_!", 1)[0] or None
    for oid in sorted(owner_set, key=len, reverse=True):
        if session_id.startswith(f"{oid}_"):
            return oid
    if (
        ptype in _UNDERSCORE_UNIQUE_SESSION_PLATFORMS
        and "_" in session_id
        and ":" not in session_id
    ):
        if not session_id.startswith(_NON_COMPOUND_GROUP_PREFIXES):
            return session_id.split("_", 1)[0] or None
    if _DIGITS_PAIR_RE.match(session_id):
        return session_id.split("_", 1)[0] or None
    return None


def compute_anon_group_id(raw_group_id: str, salt: str) -> str:
    """Compute a deterministic, platform-preserving anonymized group ID.

    - Pure ASCII digits (e.g. OneBot/QQ, Discord, numeric group IDs) -> ``99xxxxxxxx``
      (10-digit numeric string preserving integer compatibility).
    - Non-digit identifiers (e.g. Telegram ``-100...``, Lark ``oc_...``, DingTalk
      ``cid...==``, Matrix ``!room:server``, Slack ``C...``) -> ``anon_grp_<10hex>``.
    """
    raw = str(raw_group_id).strip()
    digest = hmac.new(
        salt.encode("utf-8"),
        raw.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    if raw and raw.isascii() and raw.isdigit():
        numeric_suffix = int(digest[:12], 16) % 100_000_000
        return f"99{numeric_suffix:08d}"
    return f"anon_grp_{digest[:10]}"


def is_group_whitelisted(
    group_id: str,
    whitelist_groups: Collection[str],
    *,
    platform_id: str = "",
    display_name: str = "",
) -> bool:
    """Return True if ``group_id`` (or its platform-qualified form/name) is whitelisted."""
    if not group_id or not whitelist_groups:
        return False
    wl_set = {str(item).strip() for item in whitelist_groups if str(item).strip()}
    if not wl_set:
        return False

    candidates = {group_id}
    if platform_id:
        candidates.add(f"{platform_id}:{group_id}")
        candidates.add(f"{platform_id}:GroupMessage:{group_id}")
    if group_id.startswith("room%"):
        candidates.add(group_id[len("room%") :])
    else:
        candidates.add(f"room%{group_id}")
    if "#" in group_id:
        candidates.add(group_id.split("#", 1)[0])
    if display_name and display_name.strip():
        candidates.add(display_name.strip())

    return bool(candidates & wl_set)


def rewrite_group_umo(
    umo: Union[str, ParsedUmo],
    target_group_id: str,
    *,
    preserve_topic_suffix: bool = True,
) -> Optional[str]:
    """Rewrite a ``GroupMessage`` UMO to a canonical/anonymized group ID.

    Always strips any embedded ``unique_session=True`` sender prefix/suffix so
    owner or member IDs never leak inside a retained group UMO.
    """
    parsed = parse_umo(umo)
    if parsed is None or not parsed.is_group:
        return None

    new_session = target_group_id
    if parsed.session_id.startswith("room%") and not target_group_id.startswith("room%"):
        new_session = f"room%{target_group_id}"
    elif preserve_topic_suffix and "#" in parsed.session_id:
        _, thread_id = parsed.session_id.split("#", 1)
        if thread_id:
            new_session = f"{target_group_id}#{thread_id}"

    return f"{parsed.platform_id}:{MESSAGE_TYPE_GROUP}:{new_session}"


def discover_owner_ids(
    cmd_config: Optional[Mapping[str, Any]],
    extra_owner_ids: Iterable[str] = (),
) -> Set[str]:
    """Discover all non-placeholder owner IDs from ``cmd_config`` and overrides.

    Platform-agnostic: accepts arbitrary string or numeric identifiers across all
    18 platforms (NEVER restricts to ``.isdigit()``). Excludes AstrBot's default
    ``"astrbot"`` placeholder.
    """
    owners: Set[str] = set()

    def _add(raw_val: Any) -> None:
        if raw_val is None or isinstance(raw_val, bool):
            return
        cleaned = str(raw_val).strip()
        if not cleaned or cleaned.lower() == _DEFAULT_PLACEHOLDER_ADMIN:
            return
        owners.add(cleaned)

    if isinstance(cmd_config, Mapping):
        admins = cmd_config.get("admins_id")
        if isinstance(admins, (list, tuple, set)):
            for item in admins:
                _add(item)
        elif isinstance(admins, str):
            for part in admins.split(","):
                _add(part)

    for item in extra_owner_ids:
        _add(item)

    return owners


def parse_or_synthesize_group_ref(
    platform_id: str,
    raw_user_id: str,
    platform_types: Optional[Mapping[str, str]] = None,
    *,
    owner_ids: Collection[str] = (),
) -> Optional[Tuple[str, str]]:
    """Resolve ``(canonical_platform_id, canonical_group_id)`` without double-wrapping UMOs.

    AstrBot 4.30+ writes full UMOs (e.g. ``onebot_qq:GroupMessage:123456``) into
    ``platform_message_history.user_id``, whereas older rows store bare session/group IDs.
    This shared helper parses full UMOs directly (returning ``None`` for any private UMO)
    and only synthesizes ``<platform_id>:GroupMessage:<raw_user_id>`` when ``raw_user_id``
    is not already a valid UMO.
    """
    pid = str(platform_id or "").strip()
    uid = str(raw_user_id or "").strip()
    if not uid:
        return None

    parsed = parse_umo(uid)
    if parsed is not None:
        if is_private_umo(parsed, platform_types=platform_types):
            return None
        gid = extract_group_id(parsed, owner_ids, platform_types=platform_types)
        if gid is None:
            return None
        return parsed.platform_id, gid

    if not pid or uid.startswith("webchat!"):
        return None
    ptype = normalize_platform_type((platform_types or {}).get(pid) or pid)
    if ptype in PRIVATE_ONLY_PLATFORMS:
        return None

    synthetic = ParsedUmo(platform_id=pid, message_type=MESSAGE_TYPE_GROUP, session_id=uid)
    gid = extract_group_id(synthetic, owner_ids, platform_types=platform_types)
    if gid is None:
        return None
    return pid, gid


def _mask_token(token: str) -> str:
    """Mask an opaque identifier while preserving minimal prefix/suffix cues."""
    s = token.strip()
    n = len(s)
    if n == 0:
        return ""
    if n <= 2:
        return "*" * max(n, 2)
    if n <= 4:
        return f"{s[0]}{'*' * (n - 1)}"
    if n <= 6:
        return f"{s[0]}****{s[-1]}"
    if n <= 10:
        return f"{s[:2]}****{s[-2:]}"
    return f"{s[:3]}****{s[-4:]}"


def mask_private_id(session_id: str) -> str:
    """Produce a screenshot-safe masked display ID for a private session identifier.

    Examples::
        "15000027"                                  -> "15****27"
        "webchat!user123!11223344-5566-7788-9f2a"   -> "webchat!u***!9f2a"
        "chat%abcdef123456"                         -> "chat%abc****3456"
        "@alice:matrix.example.org"                 -> "@a***:ma***"
    """
    raw = str(session_id or "").strip()
    if not raw:
        return ""

    parsed = parse_umo(raw)
    sid = parsed.session_id if parsed is not None else raw

    wc = parse_webchat_session(sid)
    if wc is not None:
        user, cid = wc
        masked_user = f"{user[0]}***" if user else "***"
        masked_cid = cid[-4:] if len(cid) > 4 else "****"
        return f"webchat!{masked_user}!{masked_cid}"

    for prefix in ("chat%", "note%"):
        if sid.startswith(prefix):
            return f"{prefix}{_mask_token(sid[len(prefix):])}"

    if sid.startswith("wecom_ai_bot_wecomai_"):
        rest = sid[len("wecom_ai_bot_wecomai_") :]
        return f"wecom_ai_{_mask_token(rest)}"

    if sid.startswith("@") and ":" in sid:
        local, host = sid[1:].split(":", 1)
        m_local = f"{local[0]}***" if local else "***"
        m_host = f"{host[:2]}***" if len(host) >= 2 else "***"
        return f"@{m_local}:{m_host}"

    return _mask_token(sid)


def is_private_whitelisted(
    umo_or_sid: Union[str, ParsedUmo],
    private_whitelist: Collection[str],
    *,
    platform_id: str = "",
    platform_types: Optional[Mapping[str, str]] = None,
) -> bool:
    """Return True if a private UMO or session ID matches ``private_whitelist``.

    Forgiving across canonical and hand-edited entries while preventing
    cross-platform bare-ID collisions when both sides specify a platform:
    - Exact canonical UMO: ``<platform_id>:<FriendMessage|OtherMessage>:<session_id>``
    - Platform-qualified shorthand: ``<platform_id>:<session_id>``
    - Bare ``<session_id>``, bare ``webchat!<user>!<cid>``, bare WebChat ``<cid>``
    - Normalized sender ID via ``extract_sender_id_from_umo()`` (e.g. Misskey
      ``chat%<id>``/``note%<id>`` or WeCom AI Bot ``wecom_ai_bot_wecomai_<id>``)
    """
    if not private_whitelist:
        return False
    wl_items = [str(item).strip() for item in private_whitelist if str(item).strip()]
    if not wl_items:
        return False

    ptypes = platform_types or {}
    parsed = parse_umo(umo_or_sid)

    if parsed is not None:
        if parsed.is_group and not is_private_umo(parsed, platform_types=ptypes):
            return False
        target_pid = parsed.platform_id
        target_sid = parsed.session_id
        target_umo = parsed.canonical
        target_ptype = _resolve_platform_type(parsed, None, ptypes)
    else:
        raw_sid = str(umo_or_sid or "").strip()
        if not raw_sid:
            return False
        target_pid = str(platform_id or "").strip()
        target_sid = raw_sid
        target_umo = ""
        if not target_pid and raw_sid.startswith("webchat!"):
            target_pid = "webchat"
        target_ptype = (
            normalize_platform_type(ptypes.get(target_pid) or target_pid)
            if target_pid
            else ""
        )

    # Collect equivalent session-level IDs for the target.
    target_sids: Set[str] = {target_sid}
    wc = parse_webchat_session(parsed if parsed is not None else target_sid)
    if wc is not None:
        target_sids.add(wc[1])  # bare webchat cid
    if parsed is not None:
        sender = extract_sender_id_from_umo(parsed, platform_types=ptypes)
        if sender and not parsed.is_webchat:
            target_sids.add(sender)
    else:
        if target_sid.startswith(("chat%", "note%")):
            rest = target_sid.split("%", 1)[1]
            if rest:
                target_sids.add(rest)
        elif target_sid.startswith("wecom_ai_bot_wecomai_"):
            rest = target_sid[len("wecom_ai_bot_wecomai_") :]
            if rest:
                target_sids.add(rest)

    generic_platform_names = BUILTIN_PLATFORMS | frozenset(PLATFORM_ALIASES.keys())

    def _platforms_compatible(wl_pid: str) -> bool:
        if not wl_pid or not target_pid:
            return True
        if wl_pid == target_pid:
            return True
        # Require exact platform_id match when BOTH sides specify distinct concrete
        # instance IDs (e.g., two configured bots sharing platform_type). Allow
        # type/alias matching only when one side is a generic platform type name
        # (such as a plugin DB storing "aiocqhttp" rather than an instance ID).
        wl_is_instance = wl_pid in ptypes
        target_is_instance = target_pid in ptypes
        if wl_is_instance and target_is_instance:
            return False
        wl_is_generic = (
            not wl_is_instance and wl_pid.strip().lower() in generic_platform_names
        )
        target_is_generic = (
            not target_is_instance and target_pid.strip().lower() in generic_platform_names
        )
        if not (wl_is_generic or target_is_generic):
            return False
        wl_ptype = normalize_platform_type(ptypes.get(wl_pid) or wl_pid)
        return bool(wl_ptype and target_ptype and wl_ptype == target_ptype)

    for wl in wl_items:
        # 1. Direct canonical UMO match
        if target_umo and wl == target_umo:
            return True

        # 2. Whitelist entry is a full UMO
        wl_parsed = parse_umo(wl)
        if wl_parsed is not None:
            if wl_parsed.is_group and not is_private_umo(wl_parsed, platform_types=ptypes):
                continue
            if not _platforms_compatible(wl_parsed.platform_id):
                continue
            wl_sids: Set[str] = {wl_parsed.session_id}
            wl_wc = parse_webchat_session(wl_parsed)
            if wl_wc is not None:
                wl_sids.add(wl_wc[1])
            wl_sender = extract_sender_id_from_umo(wl_parsed, platform_types=ptypes)
            if wl_sender and not wl_parsed.is_webchat:
                wl_sids.add(wl_sender)
            if target_sids & wl_sids:
                return True
            continue

        # 3. Bare webchat!<user>!<cid> shorthand
        if wl.startswith("webchat!"):
            if not _platforms_compatible("webchat"):
                continue
            wl_wc = parse_webchat_session(wl)
            wl_sids = {wl}
            if wl_wc is not None:
                wl_sids.add(wl_wc[1])
            if target_sids & wl_sids:
                return True
            continue

        # 4. Bare session/CID/sender ID match
        if wl in target_sids:
            return True

        # 5. Platform-qualified shorthand "<platform_id>:<session_id>"
        #    (skip Matrix "@user:homeserver" which starts with "@").
        if ":" in wl and not wl.startswith("@"):
            wl_pid, wl_rest = wl.split(":", 1)
            wl_pid = wl_pid.strip()
            wl_rest = wl_rest.strip()
            if wl_pid and wl_rest and _platforms_compatible(wl_pid):
                wl_sids = {wl_rest}
                wl_wc = parse_webchat_session(wl_rest)
                if wl_wc is not None:
                    wl_sids.add(wl_wc[1])
                if target_sids & wl_sids:
                    return True

    return False


def extract_platform_enabled_map(
    cmd_config: Optional[Mapping[str, Any]],
) -> dict[str, bool]:
    """Extract ``{platform_id: enabled_bool}`` from AstrBot config (defaults to True)."""
    mapping: dict[str, bool] = {}
    if not isinstance(cmd_config, Mapping):
        return mapping
    platforms = cmd_config.get("platform")
    if not isinstance(platforms, list):
        return mapping
    for entry in platforms:
        if not isinstance(entry, Mapping):
            continue
        pid = str(entry.get("id") or "").strip()
        if not pid:
            continue
        raw_enable = entry.get("enable", True)
        if raw_enable is None:
            enabled = True
        elif isinstance(raw_enable, bool):
            enabled = raw_enable
        elif isinstance(raw_enable, (int, float)):
            enabled = bool(raw_enable)
        elif isinstance(raw_enable, str):
            enabled = raw_enable.strip().lower() not in ("0", "false", "no", "off")
        else:
            enabled = bool(raw_enable)
        mapping[pid] = enabled
    return mapping


def extract_platform_types_from_config(
    cmd_config: Optional[Mapping[str, Any]],
) -> dict[str, str]:
    """Extract ``{platform_id: canonical_platform_type}`` from AstrBot config."""
    mapping: dict[str, str] = {}
    if not isinstance(cmd_config, Mapping):
        return mapping
    platforms = cmd_config.get("platform")
    if not isinstance(platforms, list):
        return mapping
    for entry in platforms:
        if not isinstance(entry, Mapping):
            continue
        pid = str(entry.get("id") or "").strip()
        ptype = str(entry.get("type") or "").strip()
        if pid and ptype:
            mapping[pid] = normalize_platform_type(ptype)
    return mapping


__all__ = [
    "BUILTIN_PLATFORMS",
    "MESSAGE_TYPE_FRIEND",
    "MESSAGE_TYPE_GROUP",
    "MESSAGE_TYPE_OTHER",
    "PLATFORM_ALIASES",
    "PRIVATE_ONLY_PLATFORMS",
    "ParsedUmo",
    "VALID_MESSAGE_TYPES",
    "compute_anon_group_id",
    "discover_owner_ids",
    "extract_group_id",
    "extract_platform_enabled_map",
    "extract_platform_types_from_config",
    "extract_sender_id_from_umo",
    "extract_webchat_cid",
    "is_group_whitelisted",
    "is_private_umo",
    "is_private_whitelisted",
    "mask_private_id",
    "normalize_platform_type",
    "parse_or_synthesize_group_ref",
    "parse_umo",
    "parse_webchat_session",
    "rewrite_group_umo",
]
