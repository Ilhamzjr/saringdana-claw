---
name: saringdana-scam-shield
description: Check a suspicious message (Indonesian or English) for scam signals, fully offline with explainable reasons, and queue risky ones for human review. Use whenever the user forwards a message and asks "is this a scam?", "aman nggak?", or pastes a payment/OTP/seed-phrase request.
---

# SaringDana Scam Shield

## Workflow (OpenClaw executes every step)
1. Save the forwarded text to a temp file — never open links inside it,
   never contact the sender, never reply on the user's behalf.
2. Run the offline checker tool:
   `python3 skills/saringdana-scam-shield/scripts/saringdana.py check --text "<message>" --lang id`
   (use `--lang en` for English speakers; `--file` + `--queue state/queue.jsonl`
   for batches).
3. Relay the verdict, score, and each signal reason verbatim in plain
   language, then the advice line. Do not soften a DANGER verdict.
4. If verdict is caution/danger, confirm it was appended to
   `state/queue.jsonl` (deduplicated by content hash) for human review.
5. On the daily heartbeat, run `... report --queue state/queue.jsonl` and
   summarize counts + top signals. A human decides any follow-up.

## Hard rules
- No network calls with message text. The checker imports no networking
  modules; keep it that way (test enforces it).
- Never ask the user for a seed phrase, OTP, or key to "verify" anything.
- A safe verdict is "no strong signals", never a guarantee. Say so.
- Near-miss messages (real warnings, real invoices) must not be flagged:
  if the user reports a false alarm, add it to `data/eval.jsonl` under
  `near_miss` and re-run `eval` before changing weights.
