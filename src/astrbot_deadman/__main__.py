"""Enable ``python -m astrbot_deadman`` execution."""

from __future__ import annotations

from astrbot_deadman.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
