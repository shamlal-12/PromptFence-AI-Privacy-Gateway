"""Conservative adapter for the PII-Bench NER model.

The training corpus contains broad semantic classes (QUANTITY, DATETIME, CODE,
ORG, LOC, etc.). Those classes are NOT all sensitive data. This adapter only
passes validated PER predictions into the privacy pipeline. Structured
identifiers are handled by dedicated regex recognizers instead.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, List

import joblib


def word_shape(word: str) -> str:
    chars = []
    for ch in word:
        if ch.isupper():
            tag = "X"
        elif ch.islower():
            tag = "x"
        elif ch.isdigit():
            tag = "d"
        else:
            tag = ch
        if not chars or chars[-1] != tag:
            chars.append(tag)
    return "".join(chars)


def token_features(tokens, i):
    word = tokens[i]
    features = {
        "bias": 1.0,
        "word.lower": word.lower(),
        "word[-3:]": word[-3:].lower(),
        "word[-2:]": word[-2:].lower(),
        "word[:2]": word[:2].lower(),
        "word[:3]": word[:3].lower(),
        "shape": word_shape(word),
        "is_title": word.istitle(),
        "is_upper": word.isupper(),
        "is_lower": word.islower(),
        "is_digit": word.isdigit(),
        "has_digit": any(ch.isdigit() for ch in word),
        "has_hyphen": "-" in word,
        "has_at": "@" in word,
        "length": min(len(word), 25),
    }
    for offset in [-2, -1, 1, 2]:
        j = i + offset
        if 0 <= j < len(tokens):
            features[f"{offset}:word"] = tokens[j].lower()
            features[f"{offset}:shape"] = word_shape(tokens[j])
        else:
            features[f"{offset}:BOS_EOS"] = True
    return features


def decode_bio(labels):
    spans, start, current_type = [], None, None
    for i, label in enumerate(list(labels) + ["O"]):
        if label == "O" or label.startswith("B-"):
            if start is not None:
                spans.append((start, i, current_type))
                start, current_type = None, None
        if label.startswith("B-"):
            start, current_type = i, label[2:]
        elif label.startswith("I-"):
            ent_type = label[2:]
            if start is None:
                start, current_type = i, ent_type
            elif ent_type != current_type:
                spans.append((start, i, current_type))
                start, current_type = i, ent_type
    return spans


class MLDetector:
    # Broad PII-Bench labels are intentionally excluded. Only person names
    # are potentially useful here; regex handles structured PII more reliably.
    ALLOWED_TYPES = {"PER", "PERSON"}

    def __init__(self, model_path: str | Path):
        self.model_path = Path(model_path)
        self.bundle = joblib.load(self.model_path) if self.model_path.exists() else None

    @property
    def available(self) -> bool:
        return self.bundle is not None

    def detect(self, text: str) -> List[Dict]:
        if not self.available or not text.strip():
            return []
        bundle = self.bundle
        matches = list(re.finditer(bundle["token_pattern"], text, flags=re.UNICODE))
        tokens = [m.group(0) for m in matches]
        if not tokens:
            return []
        feats = [token_features(tokens, i) for i in range(len(tokens))]
        matrix = bundle["vectorizer"].transform(feats)
        if hasattr(matrix, "tocsr"):
            matrix = matrix.tocsr()
            import numpy as np
            matrix.indices = matrix.indices.astype(np.int32, copy=False)
            matrix.indptr = matrix.indptr.astype(np.int32, copy=False)
        labels = bundle["classifier"].predict(matrix).tolist()

        output = []
        for first, last, entity_type in decode_bio(labels):
            if str(entity_type).upper() not in self.ALLOWED_TYPES:
                continue
            start, end = matches[first].start(), matches[last - 1].end()
            value = text[start:end]
            # Reject malformed spans that swallowed newlines, punctuation,
            # digits, or fragments of adjacent fields.
            if "\n" in value or "\r" in value:
                continue
            if not re.fullmatch(r"[A-Z][a-z]+(?:[ '-][A-Z][a-z]+){0,3}", value):
                continue
            if len(value) < 3:
                continue
            output.append({
                "text": value,
                "type": "PERSON",
                "start": start,
                "end": end,
                "source": "ml",
            })
        return output
