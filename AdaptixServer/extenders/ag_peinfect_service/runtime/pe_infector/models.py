"""Data models shared across pe_infector modules."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    import pefile


class PEInfectorError(Exception):
    """Raised for any recoverable error in payload generation or PE manipulation."""


class InjectionMethod(Enum):
    """Shellcode injection strategy."""

    AUTO = "auto"
    SECTION = "section"
    OVERWRITE = "overwrite"


@dataclass(frozen=True)
class CodeCave:
    """A location inside the target PE where shellcode can be written.

    ``section`` is the pefile section object the cave lives in, or ``None``
    when the target was freshly created (new section) and has no existing
    section object to patch.
    """

    section_name: str
    rva: int
    file_offset: int
    size: int
    type: str = "padding"
    section: pefile.SectionStructure | None = None


@dataclass(frozen=True)
class PayloadTemplate:
    """A built-in msfvenom payload entry shown in the payload menu."""

    name: str
    payload_x86: str
    payload_x64: str
    description: str
    requires: tuple[str, ...] = ()
    extra_args: str | None = None

    def for_arch(self, is_64bit: bool) -> str:
        """Return the msfvenom payload name for the target architecture."""
        return self.payload_x64 if is_64bit else self.payload_x86


@dataclass
class SessionState:
    """Values gathered during interactive mode that are needed again later
    (e.g. for the "next steps" instructions shown after a successful run)."""

    lhost: str | None = None
    lport: str | None = None
    payload_name: str | None = None
