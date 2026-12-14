"""Compare software version strings such as 7.4p1, 2.4.49, 1.0.1f or 1.3.5rc1."""

from __future__ import annotations

import re

_TOKEN = re.compile(r"\d+|[a-z]+")


def parse_version(text: str) -> tuple[int, ...]:
    """Turn a version string into a tuple that sorts correctly.

    * "8.5p1"   -> (8, 5, 1)    (OpenSSH "p" is a portable-release marker)
    * "1.0.1f"  -> (1, 0, 1, 6) (a trailing letter means a later patch)
    * "1.1.1zd" -> (1, 1, 1, 26, 4)
    * "1.3.5rc1" -> (1, 3, 5, -1, 1) (release candidates sort before the release)
    """
    text = text.strip().lower().replace("-", ".").replace("_", ".")
    tokens = _TOKEN.findall(text)
    parts: list[int] = []
    index = 0
    while index < len(tokens):
        token = tokens[index]
        if token.isdigit():
            parts.append(int(token))
        elif token == "p" and index + 1 < len(tokens) and tokens[index + 1].isdigit():
            pass  # skip the "p" in 8.5p1
        elif token in ("rc", "beta", "alpha", "pre"):
            parts.append(-1)
        else:
            parts.extend(ord(ch) - ord("a") + 1 for ch in token)
        index += 1
    if not parts:
        raise ValueError(f"not a version: {text!r}")
    return tuple(parts)


def compare(a: str, b: str) -> int:
    """-1, 0 or 1. Missing trailing parts count as zero (2.4 == 2.4.0)."""
    left, right = list(parse_version(a)), list(parse_version(b))
    length = max(len(left), len(right))
    left += [0] * (length - len(left))
    right += [0] * (length - len(right))
    return (left > right) - (left < right)


def in_range(
    version: str,
    introduced: str | None = None,
    fixed: str | None = None,
    last_affected: str | None = None,
) -> bool:
    """introduced <= version < fixed, or introduced <= version <= last_affected."""
    if introduced not in (None, "", "0") and compare(version, introduced) < 0:
        return False
    if fixed and compare(version, fixed) >= 0:
        return False
    if last_affected and compare(version, last_affected) > 0:
        return False
    return True
