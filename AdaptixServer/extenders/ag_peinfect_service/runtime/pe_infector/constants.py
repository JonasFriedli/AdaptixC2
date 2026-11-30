"""PE format constants used by pe_infector.

All numeric literals that previously appeared inline in the injection code
(magic numbers) are collected here with names that match the PE/COFF
specification terminology.
"""

from enum import IntEnum, IntFlag

# ---------------------------------------------------------------------------
# Machine types (IMAGE_FILE_HEADER.Machine)
# ---------------------------------------------------------------------------


class MachineType(IntEnum):
    """IMAGE_FILE_HEADER.Machine values supported by this tool."""

    I386 = 0x14C
    AMD64 = 0x8664


# ---------------------------------------------------------------------------
# Section characteristics (IMAGE_SECTION_HEADER.Characteristics)
# ---------------------------------------------------------------------------


class SectionCharacteristics(IntFlag):
    """IMAGE_SECTION_HEADER.Characteristics flag values."""

    TYPE_CODE = 0x00000020
    INITIALIZED_DATA = 0x00000040
    MEM_EXECUTE = 0x20000000
    MEM_READ = 0x40000000
    MEM_WRITE = 0x80000000


#: Characteristics used for the section created by the "new section"
#: injection method (CODE | EXECUTE | READ == 0x60000020).
NEW_SECTION_CHARACTERISTICS = (
    SectionCharacteristics.TYPE_CODE
    | SectionCharacteristics.MEM_EXECUTE
    | SectionCharacteristics.MEM_READ
)

# ---------------------------------------------------------------------------
# Header sizes
# ---------------------------------------------------------------------------

PE_SIGNATURE_SIZE = 4
FILE_HEADER_SIZE = 20
SECTION_HEADER_SIZE = 40

# ---------------------------------------------------------------------------
# Field offsets
#
# *_OPT_HEADER_* are relative to the start of IMAGE_OPTIONAL_HEADER and are
# identical for PE32 and PE32+. *_SECTION_HEADER_* are relative to the start
# of an individual IMAGE_SECTION_HEADER.
# ---------------------------------------------------------------------------

#: Offset of NumberOfSections within IMAGE_FILE_HEADER.
FILE_HEADER_NUMBER_OF_SECTIONS = 2

OPT_HEADER_SIZE_OF_CODE = 4
OPT_HEADER_ADDRESS_OF_ENTRY_POINT = 16
OPT_HEADER_SIZE_OF_IMAGE = 56
OPT_HEADER_SIZE_OF_HEADERS = 60

SECTION_HEADER_VIRTUAL_SIZE = 8
SECTION_HEADER_VIRTUAL_ADDRESS = 12
SECTION_HEADER_SIZE_OF_RAW_DATA = 16
SECTION_HEADER_POINTER_TO_RAW_DATA = 20
SECTION_HEADER_CHARACTERISTICS = 36

#: Start of the data directory array, relative to IMAGE_OPTIONAL_HEADER start.
DATA_DIRECTORY_OFFSET = {32: 96, 64: 112}  # key: PE bitness

# ---------------------------------------------------------------------------
# Defaults / tunables
# ---------------------------------------------------------------------------

DEFAULT_SECTION_ALIGNMENT = 0x1000
DEFAULT_FILE_ALIGNMENT = 0x200

#: Extra slack (in bytes) added to the shellcode size when computing how much
#: space an injection target must provide.
INJECTION_SIZE_SLACK = 100
