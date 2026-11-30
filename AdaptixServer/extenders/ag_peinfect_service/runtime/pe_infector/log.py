"""Minimal output helper.

Keeps the core library code free of bare ``print()`` calls so the CLI layer
owns the user-facing output. The default sink is plain ``print``.
"""

from __future__ import annotations

from collections.abc import Callable

_sink: Callable[[str], None] = print


def log(message: str) -> None:
    """Emit an informational message through the current sink."""
    _sink(message)


def set_sink(sink: Callable[[str], None]) -> None:
    """Redirect :func:`log` output (e.g. to a GUI or a test buffer)."""
    global _sink
    _sink = sink
