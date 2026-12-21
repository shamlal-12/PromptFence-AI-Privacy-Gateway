"""Role-based policy engine for the PromptFence prototype."""
from __future__ import annotations

from typing import Dict, Optional

ROLES = ("Employee", "HR", "Finance", "Developer", "Admin")
ACTIONS = ("allow", "warn", "redact", "block")

DEFAULT_ENTITY_POLICY = {
    "PERSON": "redact",
    "EMAIL": "redact",
    "PHONE": "redact",
    "CNIC": "block",
    "API_KEY": "block",
    "PASSWORD": "block",
    "BANK_ACCOUNT": "block",
    "IBAN": "block",
    "IP_ADDRESS": "warn",
    "PROMPT_INJECTION": "block",
}

DEFAULT_POLICIES = {role: dict(DEFAULT_ENTITY_POLICY) for role in ROLES}

# Weight of one unique entity in the 0-100 risk score.
_RISK_WEIGHT = {"block": 35, "redact": 12, "warn": 6}


def get_policy(role: str = "Employee", overrides: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    policy = dict(DEFAULT_POLICIES.get(role, DEFAULT_POLICIES["Employee"]))
    if overrides:
        policy.update({k: v for k, v in overrides.items() if v in ACTIONS})
    return policy


def evaluate_policy(detections, role="Employee", policy: Optional[Dict[str, str]] = None):
    policy = policy or get_policy(role)
    actions = []
    for item in detections:
        entity_type = str(item["type"]).upper()
        # Unknown ML labels are not automatically treated as sensitive.
        action = policy.get(entity_type, "allow")
        if action != "allow":
            actions.append({"type": entity_type, "action": action, "placeholder": item.get("placeholder")})

    if any(x["action"] == "block" for x in actions):
        decision = "BLOCK"
    elif any(x["action"] == "redact" for x in actions):
        decision = "REDACT"
    elif any(x["action"] == "warn" for x in actions):
        decision = "WARN"
    else:
        decision = "ALLOW"
    return decision, actions


def risk_score(actions, leaks=()) -> int:
    """0-100 score from unique entities (repeats of one entity count once)."""
    if leaks:
        return 100
    unique = {}
    for a in actions:
        unique[a.get("placeholder") or id(a)] = a["action"]
    return min(100, sum(_RISK_WEIGHT.get(act, 0) for act in unique.values()))


def risk_label(score: int) -> str:
    if score == 0:
        return "Clear"
    if score < 25:
        return "Low"
    if score < 60:
        return "Elevated"
    return "Critical"
