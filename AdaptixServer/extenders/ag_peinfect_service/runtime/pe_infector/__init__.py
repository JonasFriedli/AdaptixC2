"""pe_infector - PE code cave shellcode injection tool (educational use only).

Injects shellcode into legitimate PE files using a code cave or a new
section, with optional integrated msfvenom payload generation.
"""

from .infector import PEInfector, align
from .models import (
    CodeCave,
    InjectionMethod,
    PayloadTemplate,
    PEInfectorError,
    SessionState,
)
from .payloads import PAYLOADS, PayloadGenerator

__version__ = "3.1"

__all__ = [
    "PAYLOADS",
    "CodeCave",
    "InjectionMethod",
    "PEInfector",
    "PEInfectorError",
    "PayloadGenerator",
    "PayloadTemplate",
    "SessionState",
    "__version__",
    "align",
]
