"""Parameterized renderer and validator for the GitHub Actions cloud watchdog workflow."""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Any, Dict, FrozenSet, Optional, Tuple

from astrbot_deadman.core.runtime import bundle_asset_path, is_frozen

try:
    import yaml  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional dependency
    yaml = None

SUPPORTED_INTERVAL_HOURS: Tuple[int, ...] = (1, 3, 6, 12)
PEAK_CRON_MINUTES: FrozenSet[int] = frozenset({0, 15, 30, 45})
OFF_PEAK_CRON_MINUTES: Tuple[int, ...] = tuple(
    m for m in range(1, 60) if m not in PEAK_CRON_MINUTES
)
MAX_MOBILE_DESCRIPTION_LEN: int = 8
PINNED_CHECKOUT_ACTION: str = (
    "actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683"
)
DEFAULT_WORKFLOW_PATH: Path = bundle_asset_path("templates", "deadman-watch.yml")

ALLOWED_COMMIT_MESSAGES: Tuple[str, ...] = (
    "chore(deadman): cloud keepalive [skip ci]",
    "chore(deadman): pause watch [skip ci]",
    "chore(deadman): resume watch [skip ci]",
    "chore(deadman): triggered public release [skip ci]",
    "chore(deadman): update cloud watchdog state [skip ci]",
    "chore(deadman): anti-disable watchdog ping [skip ci]",
)

_DISPATCH_INPUTS_BY_LANG: Dict[str, str] = {
    "zh": (
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      action:\n"
        "        description: '操作类型'\n"
        "        required: true\n"
        "        default: 'keepalive - 重置计时'\n"
        "        type: choice\n"
        "        options:\n"
        "          - 'keepalive - 重置计时'\n"
        "          - 'pause - 暂停监控'\n"
        "          - 'resume - 恢复监控'\n"
        "          - 'check - 仅查状态'\n"
        "      note:\n"
        "        description: '备注（可选）'\n"
        "        required: false\n"
        "        default: ''\n"
        "        type: string"
    ),
    "en": (
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      action:\n"
        "        description: 'Action'\n"
        "        required: true\n"
        "        default: 'keepalive - Reset timer'\n"
        "        type: choice\n"
        "        options:\n"
        "          - 'keepalive - Reset timer'\n"
        "          - 'pause - Pause watch'\n"
        "          - 'resume - Resume watch'\n"
        "          - 'check - Status only'\n"
        "      note:\n"
        "        description: 'Note'\n"
        "        required: false\n"
        "        default: ''\n"
        "        type: string"
    ),
}

_NAME_LINE_RE = re.compile(r"^name:\s*.*$", re.MULTILINE)
_CRON_LINE_RE = re.compile(r"^(\s*-\s*cron:\s*)'.*'$", re.MULTILINE)
_DISPATCH_BLOCK_RE = re.compile(
    r"^  workflow_dispatch:\n(?:    .*\n)*?        type: string$",
    re.MULTILINE,
)
_WORKFLOW_LANG_RE = re.compile(r"^(\s*WORKFLOW_LANG:\s*)'.*'$", re.MULTILINE)
_SHA_PIN_RE = re.compile(r"^actions/checkout@[0-9a-f]{40}$")


def _yaml_single_quote(value: str) -> str:
    """Safely encode a single-line string as a YAML single-quoted scalar."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("workflow_name must be a non-empty string")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in value):
        raise ValueError("workflow_name must not contain control characters or newlines")
    escaped = value.replace("'", "''")
    return f"'{escaped}'"


def build_cron_expression(
    interval_hours: int = 3,
    minute_offset: Optional[int] = None,
) -> str:
    """Build a GitHub Actions cron expression avoiding :00/:15/:30/:45 peak minutes."""
    if isinstance(interval_hours, bool) or interval_hours not in SUPPORTED_INTERVAL_HOURS:
        raise ValueError(
            f"interval_hours must be one of {SUPPORTED_INTERVAL_HOURS}, got {interval_hours!r}"
        )

    if minute_offset is None:
        minute = secrets.choice(OFF_PEAK_CRON_MINUTES)
    else:
        if isinstance(minute_offset, bool) or not isinstance(minute_offset, int):
            raise ValueError(f"minute_offset must be an integer 0..59, got {minute_offset!r}")
        if not (0 <= minute_offset <= 59):
            raise ValueError(f"minute_offset must be in 0..59, got {minute_offset}")
        # Avoid GitHub Actions quarter-hour schedule congestion spikes.
        minute = (minute_offset + 7) % 60 if minute_offset in PEAK_CRON_MINUTES else minute_offset

    if interval_hours == 1:
        return f"{minute} * * * *"
    return f"{minute} */{interval_hours} * * *"


def estimate_monthly_actions_minutes(
    interval_hours: int = 3,
    minutes_per_run: int = 1,
) -> int:
    """Estimate monthly GitHub Actions billed minutes for a 30-day cycle.

    GitHub Actions bills each job execution in whole-minute increments (minimum 1 min).
    """
    if isinstance(interval_hours, bool) or interval_hours not in SUPPORTED_INTERVAL_HOURS:
        raise ValueError(
            f"interval_hours must be one of {SUPPORTED_INTERVAL_HOURS}, got {interval_hours!r}"
        )
    if isinstance(minutes_per_run, bool) or not isinstance(minutes_per_run, int):
        raise ValueError("minutes_per_run must be a positive integer")
    if minutes_per_run < 1:
        raise ValueError("minutes_per_run must be >= 1")
    runs_per_month = (24 // interval_hours) * 30
    return runs_per_month * minutes_per_run


def load_default_workflow_template() -> str:
    """Load the bundled canonical deadman-watch.yml workflow template."""
    path = (
        bundle_asset_path("templates", "deadman-watch.yml")
        if is_frozen()
        else DEFAULT_WORKFLOW_PATH
    )
    return path.read_text(encoding="utf-8")


def _get_on_section(parsed: Dict[str, Any]) -> Dict[str, Any]:
    # PyYAML (YAML 1.1) parses bare `on:` as boolean True.
    if "on" in parsed and isinstance(parsed["on"], dict):
        return parsed["on"]
    if True in parsed and isinstance(parsed[True], dict):
        return parsed[True]
    raise ValueError("Workflow YAML missing 'on' trigger section")


def extract_embedded_python(workflow_yaml: str) -> str:
    """Extract the embedded Python watchdog script from a rendered workflow YAML string."""
    if yaml is not None:
        parsed = yaml.safe_load(workflow_yaml)
        if not isinstance(parsed, dict):
            raise ValueError("Workflow YAML did not parse to a mapping")
        jobs = parsed.get("jobs")
        if not isinstance(jobs, dict):
            raise ValueError("Workflow YAML missing 'jobs' mapping")
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                shell = str(step.get("shell") or "").strip().lower()
                run_code = step.get("run")
                if isinstance(run_code, str) and shell.startswith("python"):
                    return run_code
        raise ValueError("No embedded Python step found in workflow YAML")

    # Fallback parser when PyYAML is not installed.
    marker = "shell: python3 -u {0}"
    idx = workflow_yaml.find(marker)
    if idx < 0:
        raise ValueError("No embedded Python step found in workflow YAML")
    run_idx = workflow_yaml.find("run: |", idx)
    if run_idx < 0:
        raise ValueError("Embedded Python step missing 'run: |' block")
    lines = workflow_yaml[run_idx:].splitlines()[1:]
    extracted = []
    base_indent: Optional[int] = None
    for line in lines:
        if not line.strip():
            extracted.append("")
            continue
        indent = len(line) - len(line.lstrip(" "))
        if base_indent is None:
            base_indent = indent
        if indent < base_indent:
            break
        extracted.append(line[base_indent:])
    return "\n".join(extracted).rstrip() + "\n"


def validate_workflow_yaml(workflow_yaml: str) -> Dict[str, Any]:
    """Validate rendered workflow YAML structure, mobile labels, hardening, and Python syntax."""
    parsed: Dict[str, Any] = {}
    if yaml is not None:
        loaded = yaml.safe_load(workflow_yaml)
        if not isinstance(loaded, dict):
            raise ValueError("Rendered workflow YAML must be a mapping")
        parsed = loaded

        on_section = _get_on_section(parsed)
        dispatch = on_section.get("workflow_dispatch")
        if not isinstance(dispatch, dict):
            raise ValueError("Workflow YAML missing 'workflow_dispatch' section")
        inputs = dispatch.get("inputs")
        if not isinstance(inputs, dict) or "action" not in inputs:
            raise ValueError("Workflow YAML missing workflow_dispatch.inputs.action")
        for input_name, spec in inputs.items():
            if not isinstance(spec, dict):
                raise ValueError(f"Invalid input spec for {input_name!r}")
            desc = str(spec.get("description") or "")
            if not desc or len(desc) > MAX_MOBILE_DESCRIPTION_LEN:
                raise ValueError(
                    f"Input {input_name!r} description {desc!r} exceeds "
                    f"{MAX_MOBILE_DESCRIPTION_LEN} chars"
                )

        jobs = parsed.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            raise ValueError("Workflow YAML missing jobs")

        found_pinned_checkout = False
        for job in jobs.values():
            if not isinstance(job, dict):
                continue
            for step in job.get("steps") or []:
                if not isinstance(step, dict):
                    continue
                uses = str(step.get("uses") or "").strip()
                if uses.startswith("actions/checkout@"):
                    if not _SHA_PIN_RE.match(uses):
                        raise ValueError(
                            f"actions/checkout must be pinned to a 40-char commit SHA, got {uses!r}"
                        )
                    found_pinned_checkout = True
                run_block = step.get("run")
                if isinstance(run_block, str) and "${{" in run_block:
                    raise ValueError(
                        "Workflow run: block must never interpolate GitHub expressions (${{ ... }})"
                    )
        if not found_pinned_checkout:
            raise ValueError("Workflow YAML missing pinned actions/checkout step")

    script = extract_embedded_python(workflow_yaml)
    if "${{" in script:
        raise ValueError("Embedded Python script must never contain '${{' expressions")
    compile(script, "deadman-watch.yml", "exec")
    return parsed


def render_deadman_workflow(
    workflow_name: str = "AstrBot 死手控制",
    interval_hours: int = 3,
    minute_offset: Optional[int] = None,
    lang: str = "zh",
) -> str:
    """Render a validated, parameterized GitHub Actions cloud watchdog workflow YAML."""
    normalized_lang = str(lang or "").strip().lower()
    if normalized_lang not in _DISPATCH_INPUTS_BY_LANG:
        raise ValueError(f"lang must be 'zh' or 'en', got {lang!r}")

    quoted_name = _yaml_single_quote(workflow_name)
    cron_expr = build_cron_expression(interval_hours=interval_hours, minute_offset=minute_offset)

    rendered = load_default_workflow_template()

    rendered, n_name = _NAME_LINE_RE.subn(f"name: {quoted_name}", rendered, count=1)
    if n_name != 1:
        raise RuntimeError("Failed to substitute workflow name in template")

    rendered, n_cron = _CRON_LINE_RE.subn(rf"\g<1>'{cron_expr}'", rendered, count=1)
    if n_cron != 1:
        raise RuntimeError("Failed to substitute cron expression in template")

    dispatch_block = _DISPATCH_INPUTS_BY_LANG[normalized_lang]
    rendered, n_disp = _DISPATCH_BLOCK_RE.subn(
        lambda _m: dispatch_block, rendered, count=1
    )
    if n_disp != 1:
        raise RuntimeError("Failed to substitute workflow_dispatch block in template")

    rendered, n_lang = _WORKFLOW_LANG_RE.subn(
        rf"\g<1>'{normalized_lang}'", rendered, count=1
    )
    if n_lang != 1:
        raise RuntimeError("Failed to substitute WORKFLOW_LANG env var in template")

    validate_workflow_yaml(rendered)
    return rendered


__all__ = [
    "ALLOWED_COMMIT_MESSAGES",
    "DEFAULT_WORKFLOW_PATH",
    "MAX_MOBILE_DESCRIPTION_LEN",
    "OFF_PEAK_CRON_MINUTES",
    "PEAK_CRON_MINUTES",
    "PINNED_CHECKOUT_ACTION",
    "SUPPORTED_INTERVAL_HOURS",
    "build_cron_expression",
    "estimate_monthly_actions_minutes",
    "extract_embedded_python",
    "load_default_workflow_template",
    "render_deadman_workflow",
    "validate_workflow_yaml",
]
