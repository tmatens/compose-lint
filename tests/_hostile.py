"""Text a Compose file can carry that an output surface has got wrong before.

One list, so a lesson is written down once and every surface is held to it.
Each entry is a defect this project shipped or caught in review, or the next
step along from one. ``tests/test_output_surfaces.py`` runs every surface
that prints text from a linted file against all of them; a surface with
tests of its own tends to cover only what its author thought of, which is how
``init -o -`` was merged printing ``##[`` as written.

Add to it when a new class turns up. Do not thin it out to make a surface
pass: fix the surface.
"""

from __future__ import annotations

# Built from code points so no invisible or reordering character lives in
# this source file.
HOSTILE: dict[str, str] = {
    # Terminal control: everything a terminal acts on, not only ESC.
    "csi erase screen": "a\x1b[2Jb",
    "c1 csi": "a\x9b2Jb",
    "carriage return": "safe\rEVIL",
    "backspace": "ab\x08\x08xy",
    "bell and nul-adjacent": "a\x07\x01b",
    # A line break in a line-oriented report or a one-line YAML key.
    "newline": "a\nFORGED: line\nb",
    "newline then indentation": "a\n  rules:\n    x: y",
    "next line U+0085": "a\x85b",
    "line separator U+2028": "a b",
    "paragraph separator U+2029": "a b",
    # Text that reorders or hides what is displayed.
    "bidi override U+202E": "a‮b",
    "bidi isolate U+2066": "a⁦b",
    "arabic letter mark U+061C": "a؜b",
    "soft hyphen U+00AD": "a\xadb",
    "mongolian vowel separator U+180E": "a᠎b",
    "zero width space U+200B": "a​b",
    "byte order mark U+FEFF": "a﻿b",
    "interlinear annotation U+FFF9": "a￹b",
    "tag character U+E0041": "a\U000e0041b",
    # CI log commands (GHSA-6f4g-xm8v-pgv6): `##[` anywhere in a line, `::`
    # at the start of one.
    "legacy command": "x##[error]boom",
    "legacy command at the start": "##[error]boom",
    "azure command": "x##vso[task.setvariable variable=A]1",
    "azure command upper case": "x##VSO[task.complete result=Failed]",
    "line command": "::error::boom",
    "line command after a newline": "a\n::error::boom",
    "line command after white space": "a\n \t::warning::boom",
    "stop commands": "::stop-commands::token",
    # What the format itself would misread.
    "yaml boolean": "no",
    "yaml number": "123",
    "yaml null": "null",
    "yaml structure": "a: b # c",
    "yaml document marker": "---",
    "yaml alias": "*anchor",
    "yaml tag": "!!python/object:os.system",
    "quote and backslash": 'a"b\\c',
    "looks like an escape": "a\\u005bb",
    "empty": "",
    "only spaces": "   ",
    # Not text at all, and a stream that encodes strictly raises on it.
    "lone surrogate": "a\ud800b",
    # Length: PyYAML reads a key on one line only up to 1,024 characters.
    "long ascii": "a" * 2000,
    "long with spaces": "a b " * 500,
    "long accented with one hidden character": "\xe9" * 400 + "\xad",
    "long astral": "\U0001f600" * 150,
    # Ordinary names that must come through untouched.
    "accented": "caf\xe9",
    "astral": "a\U0001f600b",
    "cjk": "服务",
}


def yaml_key(name: str) -> str:
    """``name`` as a YAML double-quoted scalar that loads back as exactly it.

    Hand-written so the fixture says precisely which code points the document
    holds. An emitter would be the thing under test deciding its own input.
    """
    parts = ['"']
    for char in name:
        code = ord(char)
        if char in '"\\':
            parts.append("\\" + char)
        elif 0x20 <= code < 0x7F:
            parts.append(char)
        elif code <= 0xFF:
            parts.append(f"\\x{code:02X}")
        elif code <= 0xFFFF:
            parts.append(f"\\u{code:04X}")
        else:
            parts.append(f"\\U{code:08X}")
    parts.append('"')
    return "".join(parts)


def compose_with(*names: str) -> str:
    """A Compose document whose services are ``names``, each with findings.

    The explicit ``? key`` form, because a name here may be longer than a
    key written on one line may be.
    """
    lines = ["services:"]
    for name in names:
        lines += [
            f"  ? {yaml_key(name)}",
            "  :",
            "    image: nginx:latest",
            "    privileged: true",
        ]
    return "\n".join(lines) + "\n"
