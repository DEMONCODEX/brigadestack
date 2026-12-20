"""Write runnable fake ``brigade-verify`` engines for tests.

POSIX can execute a shebang script directly. Windows cannot: CreateProcess
rejects a shebang script with ``WinError 193``, so there the fake is a
``.cmd`` shim that hosts the same body with the current interpreter (the
``subprocess`` module launches batch files through the system command
processor on Windows).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path


def write_engine(directory: Path, body: str) -> Path:
    """Write a fake engine under ``directory`` and return its executable path."""
    script = directory / "brigade-verify-body.py"
    script.write_text(body, encoding="utf-8")
    if os.name == "nt":
        engine = directory / "brigade-verify.cmd"
        engine.write_text(
            f'@echo off\r\n"{sys.executable}" "{script}" %*\r\n',
            encoding="utf-8",
        )
        return engine
    engine = directory / "brigade-verify"
    engine.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    engine.chmod(0o755)
    return engine
