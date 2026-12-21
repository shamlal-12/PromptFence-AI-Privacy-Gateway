"""High-precision recognizers for structured and context-labelled PII.

Patterns identify formats; they do not validate official identity or account
ownership. Keep patterns narrow to avoid redacting ordinary business numbers.
"""
from __future__ import annotations

import re
from typing import Dict, List

PATTERNS = {
    "EMAIL": re.compile(r"(?<![\w.+-])[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}(?![\w.-])", re.I),
    "CNIC": re.compile(r"(?<!\d)\d{5}\s*-\s*\d{7}\s*-\s*\d(?!\d)"),
    # 03xxxxxxxxx, +923xxxxxxxxx, 923xxxxxxxxx and 00923xxxxxxxxx
    "PHONE": re.compile(
        r"(?<!\d)(?:(?:\+|00)?92\s*[-]?\s*|0)3\d{2}\s*[- ]?\s*\d{7}(?!\d)"
    ),
    "IP_ADDRESS": re.compile(
        r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
    ),
    "API_KEY": re.compile(
        r"\b(?:sk-[A-Za-z0-9_-]{12,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{20,})\b"
    ),
    # Capture only the credential value, not the label or surrounding sentence.
    "PASSWORD": re.compile(
        r"(?i)\b(?:password|passwd|pwd)\s*[:=]\s*([^\s,;]{4,})"
    ),
    # Pakistan IBAN format (PK + 2 check digits + 20 alphanumeric chars).
    "IBAN": re.compile(r"(?i)(?<![A-Z0-9])PK\d{2}[A-Z0-9]{20}(?![A-Z0-9])"),
    # Account number only when explicitly labelled.
    "BANK_ACCOUNT": re.compile(
        r"(?i)\baccount\s*(?:number|no\.?)\s*[:#]?\s*(\d{8,20})(?!\d)"
    ),
}

# ---------------------------------------------------------------------------
# Contextual person names
# ---------------------------------------------------------------------------
# Names are only detected when a cue word introduces them AND the name itself is
# written in Title Case. The cue is matched case-insensitively with a *scoped*
# flag, so the name part stays case-sensitive. (A global (?i) flag previously
# made "[A-Z][a-z]+" match ordinary lowercase words such as "again in the
# conclusion" and let real names slip through.)
NAME_STOPWORDS = frozenset("""
a an the this that these those it its our your my his her their we you they he she
and or but if then so as at by for from in into of on onto to with without about
please thanks thank regards sincerely best kind dear hello hi hey sir madam
customer client employee patient user admin manager team department company
report email mail message letter summary invoice account record details data
monday tuesday wednesday thursday friday saturday sunday
january february march april may june july august september october november december
pakistan islamabad lahore karachi peshawar quetta rawalpindi punjab sindh
google microsoft amazon openai chatgpt claude gemini linkedin facebook whatsapp
conclusion introduction agenda meeting project
new york london dubai office street road city branch head
""".split())

_NAME = r"[A-Z][a-z]+(?:[ '\-][A-Z][a-z]+){0,3}"

# Strong cues label the next words as a name: one or more words are enough.
_STRONG_CUE = (
    r"(?:(?i:customer\s+name|client\s+name|employee\s+name|patient\s+name|"
    r"full\s+name|recipient\s+name|name|recipient|dear)\b\s*[:\-]?\s*"
    r"|(?:Mr|Mrs|Ms|Miss|Dr|Prof|Sir|Madam)\b\.?\s*)"
)
# Weak cues are common words ("for", "to", "contact" ...). To avoid guessing
# ordinary Title Case words, at least TWO capitalised words must follow.
_WEAK_CUE = (
    r"(?i:\b(?:for|to|contact|call|email|from|by|about|regarding|with|named|called|"
    r"customer|client|employee|patient|recipient|attn|attention|cc)\b)\s+"
)
STRONG_PERSON = re.compile(_STRONG_CUE + "(" + _NAME + ")")
WEAK_PERSON = re.compile(_WEAK_CUE + "(" + _NAME + ")")
# Backwards-compatible alias used by older code/tests.
PERSON_CONTEXT = STRONG_PERSON


_LIST_NEXT = re.compile(r"\s*(?:,|&|\band\b)\s*(" + _NAME + ")")


def _clean_tokens(raw: str, base: int, min_tokens: int):
    """Return (start, end) of the name inside ``raw`` after trimming stopwords."""
    tokens = list(re.finditer(r"[A-Z][a-z]+", raw))
    # Trim sentence words that follow the name ("Ahmed Khan Please ...").
    while tokens and tokens[-1].group(0).lower() in NAME_STOPWORDS:
        tokens.pop()
    if len(tokens) < min_tokens or not tokens:
        return None
    if tokens[0].group(0).lower() in NAME_STOPWORDS:
        return None
    return base + tokens[0].start(), base + tokens[-1].end()


def _person_spans(text: str):
    """Yield (start, end) spans of person names found through context cues."""
    for pattern, min_tokens in ((STRONG_PERSON, 1), (WEAK_PERSON, 2)):
        for match in pattern.finditer(text):
            span = _clean_tokens(match.group(1), match.start(1), min_tokens)
            if not span:
                continue
            yield span
            # "Email to Ahmed Khan and Ali Raza" / "Ahmed Khan, Sara Noor":
            # names chained after a recognised name are names as well.
            cursor = span[1]
            while True:
                nxt = _LIST_NEXT.match(text, cursor)
                if not nxt:
                    break
                follow = _clean_tokens(nxt.group(1), nxt.start(1), 2)
                if not follow:
                    break
                yield follow
                cursor = follow[1]


def detect_regex(text: str) -> List[Dict]:
    found: List[Dict] = []
    for entity_type, pattern in PATTERNS.items():
        for match in pattern.finditer(text):
            # PASSWORD and BANK_ACCOUNT use capture groups so only the value
            # is replaced; all other recognizers use the complete match.
            if match.lastindex:
                start, end = match.span(1)
            else:
                start, end = match.span(0)
            found.append({
                "text": text[start:end],
                "type": entity_type,
                "start": start,
                "end": end,
                "source": "regex",
            })

    for start, end in _person_spans(text):
        found.append({
            "text": text[start:end],
            "type": "PERSON",
            "start": start,
            "end": end,
            "source": "regex_context",
        })

    # Resolve overlapping matches by preferring the longest, then earliest.
    found.sort(key=lambda x: (-(x["end"] - x["start"]), x["start"]))
    selected = []
    for item in found:
        if not any(item["start"] < old["end"] and item["end"] > old["start"] for old in selected):
            selected.append(item)
    return sorted(selected, key=lambda x: x["start"])
