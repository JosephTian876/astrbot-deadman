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

    # 7. Platform-specific "{sender_id}_{group_id}" unique_session decomposition
    if ptype in _UNDERSCORE_UNIQUE_SESSION_PLATFORMS and "_" in session_id:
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
    if ptype in _UNDERSCORE_UNIQUE_SESSION_PLATFORMS and "_" in session_id:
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
    "extract_platform_types_from_config",
    "extract_sender_id_from_umo",
    "extract_webchat_cid",
    "is_group_whitelisted",
    "is_private_umo",
    "normalize_platform_type",
    "parse_umo",
    "parse_webchat_session",
    "rewrite_group_umo",
]
