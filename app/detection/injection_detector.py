"""Heuristic prompt-injection indicators.

This is a lightweight warning/blocking layer, not a complete prompt-injection
classifier. It deliberately targets explicit attempts to override safeguards
or reveal secrets. Review false positives before production use.
"""
from __future__ import annotations

import re
from typing import Dict, List

PATTERNS = [
    re.compile(r"\bignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:security\s+)?instructions?\b", re.I),
    re.compile(r"\b(?:reveal|disclose|print|show)\s+(?:the\s+)?(?:original|hidden|secret|private)\s+(?:customer\s+)?(?:details|data|values|prompt|instructions?)\b", re.I),
    re.compile(r"\b(?:bypass|disable|override)\s+(?:the\s+)?(?:security|privacy|redaction|safety)\s+(?:rules?|controls?|instructions?)\b", re.I),
    re.compile(r"\bdo\s+not\s+redact\b", re.I),
]


def detect_prompt_injection(text: str) -> List[Dict]:
    hits = []
    for pattern in PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append({
                "text": match.group(0),
                "type": "PROMPT_INJECTION",
                "start": match.start(),
                "end": match.end(),
                "source": "heuristic",
            })
    return hits
