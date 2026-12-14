"""Turn advisory fixed versions into minimal upgrade advice."""

from __future__ import annotations

import re
from collections.abc import Sequence

from .models import Component, Vulnerability

_DIGITS = re.compile(r"\d+")


def version_key(text: str) -> tuple[int, ...]:
    """Return the numeric parts of a version string as a comparable tuple."""
    return tuple(int(part) for part in _DIGITS.findall(text))


def _pad(
    left: tuple[int, ...], right: tuple[int, ...]
) -> tuple[tuple[int, ...], tuple[int, ...]]:
    width = max(len(left), len(right))
    return left + (0,) * (width - len(left)), right + (0,) * (width - len(right))


def minimal_fix(current: str, fixed: Sequence[str]) -> str | None:
    """Return the smallest fixed version strictly newer than the current one."""
    current_key = version_key(current)
    candidates: list[tuple[tuple[int, ...], str]] = []
    for candidate in fixed:
        key = version_key(candidate)
        if not key:
            continue
        padded_key, padded_current = _pad(key, current_key)
        if padded_key > padded_current:
            candidates.append((padded_key, candidate))
    if not candidates:
        return None
    candidates.sort()
    return candidates[0][1]


def advise(component: Component, vuln: Vulnerability) -> str | None:
    """Describe the minimal upgrade that leaves the advisory behind."""
    target = minimal_fix(component.version, vuln.fixed_in)
    if target is None:
        return None
    return f"upgrade {component.name} {component.version} -> {target} (first fixed release)"
