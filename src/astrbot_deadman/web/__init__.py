"""Local / headless Web control console, launcher, and discovery API."""

from astrbot_deadman.web.launcher import (
    console_status,
    launch_console,
    stop_console,
)
from astrbot_deadman.web.server import (
    DeadmanWebServer,
    DemoBackend,
    JobManager,
    SessionManager,
    bootstrap_private_repository,
    create_web_server,
    discover_source,
)

__all__ = [
    "DeadmanWebServer",
    "DemoBackend",
    "JobManager",
    "SessionManager",
    "bootstrap_private_repository",
    "console_status",
    "create_web_server",
    "discover_source",
    "launch_console",
    "stop_console",
]
