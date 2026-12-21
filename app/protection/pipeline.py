"""One call that runs detect -> policy -> redact -> verify for a prompt."""
from __future__ import annotations

import time
from collections import Counter
from typing import Dict, Optional

from app.detection.injection_detector import detect_prompt_injection
from app.detection.regex_detector import detect_regex
from app.protection.leak_check import check_leaks
from app.protection.policy_engine import (
    evaluate_policy, get_policy, risk_label, risk_score,
)
from app.protection.redactor import redact_text


def run_pipeline(prompt: str, role: str = "Employee", ml=None, use_ml: bool = True,
                 policy: Optional[Dict[str, str]] = None) -> Dict:
    started = time.perf_counter()
    policy = policy or get_policy(role)

    use_model = bool(ml is not None and use_ml and getattr(ml, "available", False))
    detections = detect_regex(prompt)
    if use_model:
        detections += ml.detect(prompt)
    detections += detect_prompt_injection(prompt)

    # Types the policy explicitly allows are left in the text on purpose.
    detections = [d for d in detections if policy.get(str(d["type"]).upper(), "allow") != "allow"]

    protected, mapping, spans = redact_text(prompt, detections)
    decision, actions = evaluate_policy(spans, role, policy)

    # Final leakage check on exactly what would be sent.
    extra = [ml.detect] if use_model else []
    leaks = check_leaks(protected, mapping, extra)
    reasons = []
    if decision == "BLOCK":
        types = sorted({a["type"] for a in actions if a["action"] == "block"})
        reasons.append("Block rule matched: " + ", ".join(types))
    if leaks:
        decision = "BLOCK"
        reasons.append(f"Leak check failed: {len(leaks)} sensitive value(s) would still be visible")

    entities = _summarize(spans, mapping, policy)
    score = risk_score(actions, leaks)
    return {
        "protected": protected,
        "mapping": mapping,            # real values; keep in memory only
        "detections": spans,
        "entities": entities,
        "decision": decision,
        "actions": actions,
        "leaks": leaks,
        "reasons": reasons,
        "risk": score,
        "risk_label": risk_label(score),
        "can_send": decision != "BLOCK" and not leaks,
        "used_ml": use_model,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
    }


def _summarize(spans, mapping, policy):
    counts = Counter(s["placeholder"] for s in spans)
    out = []
    for placeholder, original in mapping.items():
        etype = placeholder.strip("[]").rsplit("_", 1)[0]
        out.append({
            "placeholder": placeholder, "type": etype, "occurrences": counts[placeholder],
            "action": policy.get(etype, "allow"), "original": original,
        })
    return out
