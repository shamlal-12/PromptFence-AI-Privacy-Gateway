"""Optional OpenAI-compatible chat completion. Only call with the protected prompt."""
import os
from typing import Dict, Optional

import requests

from app.protection.leak_check import check_leaks


class UnsafePromptError(RuntimeError):
    """Raised when a prompt still contains sensitive data."""


def assert_safe_to_send(prompt: str, mapping: Optional[Dict[str, str]] = None) -> None:
    """Last line of defence: refuse to send if anything sensitive remains.

    ``mapping`` (placeholder -> real value) is used locally to look for known
    values; it is never transmitted.
    """
    leaks = check_leaks(prompt, mapping or {})
    if leaks:
        kinds = ", ".join(sorted({x["type"] for x in leaks}))
        raise UnsafePromptError(f"Refusing to send: sensitive data still present ({kinds}).")


def build_payload(prompt: str, model: Optional[str] = None) -> dict:
    model = model or os.getenv("OPENAI_MODEL", "gpt-4o-mini")
    return {"model": model, "messages": [{"role": "user", "content": prompt}]}


def send_protected_prompt(prompt: str, model: Optional[str] = None,
                          mapping: Optional[Dict[str, str]] = None) -> str:
    assert_safe_to_send(prompt, mapping)
    api_key = os.getenv("OPENAI_API_KEY", "").strip()
    if not api_key:
        raise RuntimeError("OPENAI_API_KEY is not configured. Add it to .env and restart the app.")
    endpoint = os.getenv("OPENAI_BASE_URL", "https://api.openai.com/v1").rstrip("/")
    response = requests.post(
        f"{endpoint}/chat/completions",
        headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
        json=build_payload(prompt, model),
        timeout=60,
    )
    response.raise_for_status()
    data = response.json()
    return data["choices"][0]["message"]["content"]
