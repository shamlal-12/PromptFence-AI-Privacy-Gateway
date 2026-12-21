"""Final leakage check run on the protected prompt before it may leave the app.

Two independent checks:

1. *Known values* – no original value (or name part of a person) that was
   redacted may still appear anywhere in the protected text.
2. *Re-scan* – the protected text is scanned again with the detectors. Anything
   they still recognise as sensitive (a phone number nobody redacted, a name
   after "for ...") counts as a leak.

Results never contain the full leaked value, only a masked preview.
"""
from __future__ import annotations

from typing import Callable, Dict, Iterable, List

from app.detection.regex_detector import detect_regex
from app.protection.redactor import (
    PLACEHOLDER_RE, find_occurrences, person_aliases, placeholder_type,
)

Detector = Callable[[str], List[Dict]]


def mask(value: str) -> str:
    v = value.strip()
    if len(v) <= 3:
        return "•" * len(v)
    return v[:2] + "•" * min(len(v) - 3, 10) + v[-1]


def check_leaks(
    protected: str,
    mapping: Dict[str, str],
    extra_detectors: Iterable[Detector] = (),
) -> List[Dict]:
    leaks: List[Dict] = []

    # 1. known values -------------------------------------------------------
    for placeholder, original in mapping.items():
        etype = placeholder_type(placeholder)
        if etype == "PROMPT_INJECTION" or not etype:
            continue
        terms = {original}
        if etype == "PERSON":
            terms |= person_aliases(original)
        for term in terms:
            hits = find_occurrences(protected, term, ignore_case=etype in {"PERSON", "EMAIL"})
            if hits:
                leaks.append({
                    "type": etype, "kind": "known_value",
                    "preview": mask(term), "count": len(hits),
                })

    # 2. re-scan the protected text ------------------------------------------
    rescan: List[Dict] = list(detect_regex(protected))
    for detector in extra_detectors:
        rescan.extend(detector(protected))
    for hit in rescan:
        if hit["type"] == "PROMPT_INJECTION":
            continue
        if PLACEHOLDER_RE.search(hit["text"]):
            continue
        leaks.append({"type": hit["type"], "kind": "rescan", "preview": mask(hit["text"]), "count": 1})

    # De-duplicate identical findings.
    unique, seen = [], set()
    for leak in leaks:
        sig = (leak["type"], leak["preview"])
        if sig not in seen:
            seen.add(sig)
            unique.append(leak)
    return unique
