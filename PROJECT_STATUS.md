# Project status after code review

## Implemented in this revision
- Filtered PII-Bench inference: only validated `PER`/`PERSON` spans are eligible.
- Regex recognizers for CNIC, Pakistani mobile formats (including `0092`),
  email, IP, API-key patterns, password values, IBAN and labelled account IDs.
- Narrow contextual person-name detection for explicit name/recipient phrases.
- Heuristic prompt-injection indicators with BLOCK policy.
- Offset and source-text validation before redaction.
- Policy decisions based on final overlap-resolved detections.
- Stale-scan protection: provider sending is disabled if the prompt or role
  changes after scanning.
- Regression tests for false positives, phone variants, secrets, prompt
  injection, and redaction preservation.
- Trained PKL model and metadata are included under `app/models/`.

- Repeated-entity redaction and final leak check (see CHANGELOG_FIXES.md).
- Interactive UI with self-test tab.

## Important limitations
- The prompt-injection detector is heuristic, not a complete defence.
- Person-name detection is context-based and not comprehensive.
- PII-Bench is not a Pakistan-specific dataset; the reported model metrics
  should not be presented as PromptFence real-world accuracy.
- No browser extension/system-wide interception, user authentication,
  multi-tenant isolation, or production-grade key management is included.
- The application is still a student prototype and requires independent
  security review before handling real customer data.
