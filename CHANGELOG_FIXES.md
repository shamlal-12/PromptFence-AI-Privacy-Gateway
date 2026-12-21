# Fixes applied after inspecting the uploaded project

1. Filtered the PII-Bench ML output to validated `PER`/`PERSON` spans only.
   Broad `QUANTITY`, `DATETIME`, `CODE`, `ORG` and `LOC` predictions no longer
   enter the redaction/policy pipeline. This specifically fixes the arithmetic
   prompt false positives shown in the screenshot.
2. Added narrow contextual person-name detection for explicit labels and
   `email to <name>` phrases.
3. Added Pakistan mobile number support for `0092` formatting and tightened
   password/bank-account extraction to redact only the credential value.
4. Added IBAN pattern recognition.
5. Added heuristic prompt-injection indicators and a BLOCK policy action.
6. Redaction now verifies that each supplied offset exactly matches the source
   text before replacing it. Non-detected punctuation and spacing are kept.
7. Policy is evaluated on the final overlap-resolved detections, not raw
   overlapping ML/regex matches. Unknown entity labels default to allow rather
   than being blindly redacted.
8. Provider sending is disabled if the prompt or employee role changes after
   the last scan.
9. Added regression tests and pinned scikit-learn to 1.6.1, matching the
   serialized model's training environment.
10. Updated README and project status. Removed the accidentally bundled
    virtual environment, cache files, and local audit database from the ZIP.

Validation performed in this environment:
- Python compilation: passed.
- Unit tests: 11 passed.
- The trained model artifact was loaded for a regression test. This runtime
  has scikit-learn 1.8.0 while the artifact was created with 1.6.1, so it
  emitted an InconsistentVersionWarning here. The delivered requirements pin
  1.6.1 to avoid that mismatch after a clean install.

---

## Repeated-entity leak fix + interactive UI (latest revision)

### Bug: protected prompt still contained "Ahmed Khan" three times
Root causes
1. `PERSON_CONTEXT` began with `(?i)`, which also made `[A-Z][a-z]+` case-insensitive. The phrase
   "name again in the conclusion" matched as a person (`again in the conclusion`, offsets 141-164) while
   the real names were missed.
2. Redaction replaced only the spans a detector reported. Nothing searched for other occurrences.
3. No final leakage check existed, and the provider function trusted its input.

Fixes
- `detection/regex_detector.py`: cue words are case-insensitive via a *scoped* flag; the name itself must be
  Title Case. Strong cues (`Name:`, `Dear`, `Mr.`, ...) accept 1+ words, weak cues (`for`, `to`, `contact`, ...)
  need 2+. Stopword trimming, and name lists ("Ahmed Khan and Ali Raza").
- `protection/redactor.py` (rewritten): propagates every detected entity to all its occurrences
  (any capitalisation, possessives, name parts such as "Ahmed"), one placeholder per entity, phone/CNIC numbers
  in different formats share a placeholder, ambiguous name parts get their own placeholder instead of leaking,
  numbering follows first appearance. `mapping` is now `{placeholder: original}` and `restore_text()` was added.
- `protection/leak_check.py` (new): known-value check + re-scan of the protected text. Only masked previews are reported.
- `protection/pipeline.py` (new): detect -> policy -> redact -> verify in one call. A failed leak check forces BLOCK.
- `ai/provider.py`: `assert_safe_to_send()` re-checks right before any network call.
- `protection/policy_engine.py`: editable policy, risk score. Types set to `allow` are left untouched.
- `storage/audit_log.py`: leak counter column (auto-migrates old databases).
- Tests: `tests/test_repeated_entities.py` + `app/selftest.py` (also runnable from the UI).

### New UI
Animated hero, live scan, example prompts, pipeline stepper, decision card, risk gauge, side-by-side original/protected
view where hovering one occurrence lights up all repeats, entity map with reveal toggle, policy editor, dry-run send,
restore-reply tab, self-test tab, audit charts with filters and CSV export.
Theme lives in `.streamlit/config.toml` and `app/ui/theme.py`.
