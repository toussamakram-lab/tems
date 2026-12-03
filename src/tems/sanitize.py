"""Neutralise untrusted text before it reaches a terminal, log, dashboard or report.

Process names, STIX/blocklist notes, plugin feature names and similar strings
come from outside TEMS. Printed raw they could forge log lines (``\\n``,
``\\r``), drive the terminal (ANSI escape sequences), or visually reorder text
("Trojan Source" bidirectional overrides, e.g. ``exe.gnp`` displayed as
``png.exe``). :func:`clean` replaces every such character with a visible
``\\xNN`` / ``\\uNNNN`` escape and bounds the length, so the text stays
readable and auditable but inert.
"""

from __future__ import annotations

import re

#: C0 controls (incl. ESC, CR, LF, TAB), DEL, C1 controls, and Unicode format
#: characters used for spoofing: bidi embeddings/overrides/isolates, zero-width
#: joiners and marks, line/paragraph separators, BOM.
_RANGES = [(0x00, 0x1F), (0x7F, 0x9F), (0x061C, 0x061C), (0x200B, 0x200F), (0x2028, 0x202E),
           (0x2060, 0x2064), (0x2066, 0x206F), (0xFEFF, 0xFEFF)]  # fmt: skip
# Built from code points so no formatter can turn the escapes into invisible literals.
_UNSAFE = re.compile("[" + "".join(f"\\u{lo:04x}-\\u{hi:04x}" for lo, hi in _RANGES) + "]")

#: Default upper bound for one external string.
MAX_LENGTH = 512


def _escape(match: re.Match[str]) -> str:
    code = ord(match.group(0))
    return f"\\x{code:02x}" if code < 0x100 else f"\\u{code:04x}"


def clean(text: object, max_length: int = MAX_LENGTH) -> str:
    """Return ``text`` as a single, inert, bounded line.

    ``None`` becomes ``""``; other objects are converted with ``str``.
    """
    if text is None:
        return ""
    value = _UNSAFE.sub(_escape, str(text))
    if len(value) > max_length:
        value = value[: max_length - 1] + "…"
    return value


def clean_optional(text: object, max_length: int = MAX_LENGTH) -> str | None:
    """Like :func:`clean`, but keeps ``None`` as ``None``."""
    return None if text is None else clean(text, max_length)
