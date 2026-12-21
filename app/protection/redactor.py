"""Offset-safe, entity-consistent redaction.

Guarantees
----------
* Every occurrence of an entity is replaced, not only the span a detector
  happened to report. Once "Ahmed Khan" is detected anywhere, every other
  "Ahmed Khan" (any capitalisation, possessive "Ahmed Khan's", ...) is replaced.
* For person names, the parts of a detected full name ("Ahmed", "Khan") are
  treated as aliases of the same person and share one placeholder.
* The same entity always gets the same placeholder, even when written in
  different formats (e.g. 03001234567 and +92-300-1234567).
* Text outside replaced spans (punctuation, spacing, newlines) is untouched.

``redact_text`` returns ``(protected_text, mapping, detections)`` where
``mapping`` is ``{placeholder: original_value}``. The mapping contains the real
values: keep it in memory only and never send it or write it to the audit log.
"""
from __future__ import annotations

import re
from typing import Dict, Iterable, List, Optional, Set, Tuple

from app.detection.regex_detector import NAME_STOPWORDS

PLACEHOLDER_RE = re.compile(r"\[([A-Z][A-Z_]*?)_(\d+)\]")
_WS = re.compile(r"\s+")
_IGNORE_CASE_TYPES = {"PERSON", "EMAIL"}
# Types that are replaced as detected but never searched for elsewhere.
_NO_PROPAGATION = {"PROMPT_INJECTION"}


# --------------------------------------------------------------------------- #
# Helpers shared with the leak checker
# --------------------------------------------------------------------------- #
def normalize_value(entity_type: str, value: str) -> str:
    """Canonical form used to decide whether two surface forms are one entity."""
    v = _WS.sub(" ", value.strip())
    if entity_type == "PHONE":
        d = re.sub(r"\D", "", v)
        if d.startswith("0092"):
            d = d[4:]
        elif d.startswith("92") and len(d) == 12:
            d = d[2:]
        elif d.startswith("0"):
            d = d[1:]
        return d
    if entity_type == "CNIC":
        return re.sub(r"\D", "", v)
    if entity_type in _IGNORE_CASE_TYPES:
        return v.casefold()
    if entity_type in {"IBAN", "BANK_ACCOUNT"}:
        return re.sub(r"\s", "", v).upper()
    return v


def person_aliases(value: str) -> Set[str]:
    """Name parts that identify the same person: 'Ahmed Khan' -> {Ahmed, Khan}."""
    parts = [p for p in _WS.split(value.strip()) if p]
    if len(parts) < 2:
        return set()
    return {p for p in parts if len(p) >= 3 and p.casefold() not in NAME_STOPWORDS}


def find_occurrences(text: str, term: str, ignore_case: bool = False) -> List[Tuple[int, int]]:
    """Whole-token occurrences of ``term`` (so 'Ali' does not match 'Alina')."""
    parts = [p for p in _WS.split(term.strip()) if p]
    if not parts:
        return []
    pattern = r"(?<!\w)" + r"\s+".join(re.escape(p) for p in parts) + r"(?!\w)"
    flags = re.IGNORECASE if ignore_case else 0
    return [(m.start(), m.end()) for m in re.finditer(pattern, text, flags)]


def placeholder_type(placeholder: str) -> Optional[str]:
    m = PLACEHOLDER_RE.fullmatch(placeholder)
    return m.group(1) if m else None


# --------------------------------------------------------------------------- #
# Main entry points
# --------------------------------------------------------------------------- #
def _validate(text: str, detections: Iterable[Dict]) -> List[Dict]:
    valid = []
    for item in detections:
        try:
            start, end = int(item["start"]), int(item["end"])
            entity_type = str(item["type"]).upper().replace(" ", "_")
        except (KeyError, TypeError, ValueError):
            continue
        if not (0 <= start < end <= len(text)):
            continue
        # Do not trust stale or malformed offsets from an upstream detector.
        if text[start:end] != str(item.get("text", "")):
            continue
        valid.append({**item, "start": start, "end": end, "type": entity_type})
    return valid


def _resolve_overlaps(spans: List[Dict]) -> List[Dict]:
    """Left-to-right; at the same start prefer the longer span, then detected ones."""
    spans = sorted(
        spans,
        key=lambda x: (x["start"], -(x["end"] - x["start"]), 1 if x.get("propagated") else 0),
    )
    chosen, cursor = [], -1
    for item in spans:
        if item["start"] >= cursor:
            chosen.append(item)
            cursor = item["end"]
    return chosen


def redact_text(text: str, detections: List[Dict]) -> Tuple[str, Dict[str, str], List[Dict]]:
    """Replace every occurrence of every detected entity with a stable placeholder."""
    detected = _resolve_overlaps(_validate(text, detections))

    # ---- 1. group detected spans into entities --------------------------------
    # Multi-word persons are "anchors"; their name parts become aliases.
    anchors: Dict[str, str] = {}          # entity key -> longest surface form
    alias_owner: Dict[str, Set[str]] = {}  # alias (casefold) -> anchor keys
    for item in detected:
        if item["type"] == "PERSON" and person_aliases(item["text"]):
            key = "PERSON:" + normalize_value("PERSON", item["text"])
            if len(item["text"]) > len(anchors.get(key, "")):
                anchors[key] = item["text"]
    for key, surface in anchors.items():
        for alias in person_aliases(surface):
            alias_owner.setdefault(alias.casefold(), set()).add(key)

    def entity_key(entity_type: str, surface: str) -> str:
        if entity_type == "PERSON":
            own = "PERSON:" + normalize_value("PERSON", surface)
            owners = alias_owner.get(surface.strip().casefold(), set())
            # A lone first/last name that belongs to exactly one detected full
            # name is the same person. Ambiguous parts keep their own placeholder.
            if own not in anchors and len(owners) == 1:
                return next(iter(owners))
            return own
        return f"{entity_type}:{normalize_value(entity_type, surface)}"

    entities: Dict[str, Dict] = {}  # key -> {"type", "value", "surfaces"}
    spans: List[Dict] = []
    for item in detected:
        key = entity_key(item["type"], item["text"])
        ent = entities.setdefault(key, {"type": item["type"], "value": item["text"], "surfaces": set()})
        if len(item["text"]) > len(ent["value"]) and item["type"] == "PERSON":
            ent["value"] = item["text"]
        ent["surfaces"].add(item["text"])
        spans.append({**item, "key": key, "propagated": False})

    # ---- 2. find every other occurrence of each entity -------------------------
    seen = {(s["start"], s["end"]) for s in spans}
    for key, ent in list(entities.items()):  # snapshot: aliases may add entities
        etype = ent["type"]
        if etype in _NO_PROPAGATION:
            continue
        terms: Dict[str, str] = {}  # search term -> entity key it resolves to
        for surface in ent["surfaces"]:
            terms[surface] = key
        if key in anchors:
            for alias in person_aliases(anchors[key]):
                owners = alias_owner.get(alias.casefold(), set())
                if len(owners) == 1:
                    terms.setdefault(alias, key)
                else:
                    # Ambiguous alias (e.g. "Ali" in "Ali Raza" and "Ali Khan"):
                    # still redact it, but as its own entity.
                    own = "PERSON:" + alias.casefold()
                    entities.setdefault(own, {"type": "PERSON", "value": alias, "surfaces": {alias}})
                    terms.setdefault(alias, own)
        for term, target in terms.items():
            for start, end in find_occurrences(text, term, etype in _IGNORE_CASE_TYPES):
                if (start, end) in seen:
                    continue
                seen.add((start, end))
                spans.append({
                    "text": text[start:end], "type": etype, "start": start, "end": end,
                    "source": "propagated", "key": target, "propagated": True,
                })

    chosen = _resolve_overlaps(spans)

    # ---- 3. assign placeholders in order of first appearance --------------------
    placeholders: Dict[str, str] = {}
    counters: Dict[str, int] = {}
    mapping: Dict[str, str] = {}
    for item in chosen:
        key, etype = item["key"], item["type"]
        if key not in placeholders:
            counters[etype] = counters.get(etype, 0) + 1
            placeholders[key] = f"[{etype}_{counters[etype]}]"
            mapping[placeholders[key]] = entities.get(key, {}).get("value", item["text"])
        item["placeholder"] = placeholders[key]

    # ---- 4. apply replacements right-to-left so offsets stay valid --------------
    protected = text
    for item in reversed(chosen):
        protected = protected[: item["start"]] + item["placeholder"] + protected[item["end"]:]

    public = [
        {
            "type": x["type"], "start": x["start"], "end": x["end"],
            "source": x.get("source", "unknown"),
            "placeholder": x["placeholder"], "propagated": bool(x["propagated"]),
        }
        for x in chosen
    ]
    return protected, mapping, public


def restore_text(text: str, mapping: Dict[str, str]) -> str:
    """Put real values back into text (e.g. an AI answer). Local use only."""
    return PLACEHOLDER_RE.sub(lambda m: mapping.get(m.group(0), m.group(0)), text)
