"""PyInstaller frozen-binary entry point for ``astrbot-deadman``."""

from __future__ import annotations

import multiprocessing
import sys

from astrbot_deadman.cli import main

if __name__ == "__main__":
    multiprocessing.freeze_support()
    # Ensure non-UTF-8 Windows console streams never crash on bilingual output.
    for stream_name in ("stdout", "stderr"):
        stream = getattr(sys, stream_name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except Exception:
                pass
    raise SystemExit(main())
