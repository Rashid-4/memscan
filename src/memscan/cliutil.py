"""Output helpers shared by every command. Anything printed may quote text from a scanned tree, so it is
made visible and kept from starting a CI workflow command."""

from __future__ import annotations

import contextlib
import os
import sys

from . import report
from .textutil import visible

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def write(path: str | None, content: str, append: bool = False) -> None:
    if path:
        with open(path, "a" if append else "w", encoding="utf-8", newline="\n") as fh:
            fh.write(content)
        return
    try:
        sys.stdout.write(content)
        sys.stdout.flush()
    except BrokenPipeError:
        silence_stdout()  # `memscan | head`: the reader left; keep the exit code, skip the traceback


def silence_stdout() -> None:
    with contextlib.suppress(OSError, ValueError):
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())


def say(text: str = "") -> None:
    """Print a line that is already safe to show (callers pass untrusted parts through visible())."""
    write(None, report.safe_lines(text) + "\n")


def warn(message: str) -> None:
    print(report.safe_lines(f"warning: {visible(message, 300)}"), file=sys.stderr)


def err(message: str) -> None:
    """Errors can quote config keys, paths or baseline names from the scanned tree: sanitize them too."""
    print(report.safe_lines(f"memscan: {visible(message, 600)}"), file=sys.stderr)
