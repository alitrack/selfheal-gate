"""Deterministic risk gate that overrides autonomy.

The source recipe refuses to auto-ship (even at AUTONOMY=L1) a fix that adds
anything a data fix rarely needs: imports, process/file/network/env access,
new hosts, or SQL such as ATTACH / SECRET / GRANT / MD_*.

This module returns the *names* of the triggers so the caller can show them to
a human; it never decides correctness.
"""

from __future__ import annotations

import re

PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("imports", re.compile(r"^\s*(?:import|from)\s+\w+", re.M)),
    ("process", re.compile(r"\b(subprocess\.|os\.system|os\.popen|pty\.spawn)\b")),
    ("file", re.compile(r"\b(open\(|pathlib\.|shutil\.)")),
    ("network", re.compile(r"\b(requests\.|urllib\.|socket\.|http\.client)\b")),
    ("env", re.compile(r"\bos\.environ\b")),
    ("scope", re.compile(r"\b(ATTACH|DETACH|SECRET|GRANT|REVOKE|MD_[A-Z_]+|COPY|INSTALL|LOAD|EXPORT|READ_CSV\w*|READ_PARQUET\w*|PARQUET_SCAN|CSV_SCAN|READ_JSON\w*|READ_NDJSON|READ_TEXT|READ_BLOB|SQLITE_SCAN|POSTGRES_SCAN|MYSQL_SCAN|HTTPFS)\b", re.I)),
)


def risk_flags(added: str) -> list[str]:
    """Return the trigger names found in the added lines, in stable order."""
    flags: list[str] = []
    for name, pattern in PATTERNS:
        if pattern.search(added or "") and name not in flags:
            flags.append(name)
    return flags