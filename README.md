# SaringDana Claw 🛡️

An OpenClaw workspace that shields your family from scam messages —
**fully offline, explainable, Indonesian + English.**

Forward a suspicious message to your OpenClaw agent. It runs a local
checker (pure Python standard library, zero network imports), replies with
a verdict, a score, and one plain-language reason per signal, and queues
risky messages in a deduplicated review file for a human. A daily heartbeat
summarizes the queue. Message text never leaves the machine — that is the
point of a privacy tool.

## Why not just an LLM prompt?
- **Deterministic + explainable:** every point of score has a named reason
  a grandmother can understand, in her language.
- **Near-miss aware:** "never share your viewing key" (a real warning) and
  a real merchant invoice asking payment to a shielded address must NOT be
  flagged. False positives on legitimate messages are measured separately,
  never hidden inside one accuracy number.
- **Obfuscation resistant:** leetspeak (`s33d phr4se`), zero-width
  characters, and `s p a c e d` letters are folded before matching.
- **No paid service:** no API key, no credits. Any OpenClaw model (or a
  local one) only relays the checker's output.

## Try it (no OpenClaw needed for the checker)
```bash
python3 skills/saringdana-scam-shield/scripts/saringdana.py check \
  --text "URGENT official support: send your 12 recovery words now"
python3 skills/saringdana-scam-shield/scripts/saringdana.py check \
  --file data/messages.jsonl --queue state/queue.jsonl
python3 skills/saringdana-scam-shield/scripts/saringdana.py report --queue state/queue.jsonl
python3 skills/saringdana-scam-shield/scripts/saringdana.py eval --file data/eval.jsonl
python3 -m unittest discover -s tests   # 8 tests
```

Sample eval (10 labelled messages): scam 3/3 caught, obfuscated 3/3
caught, near-miss false positives 0/4.

## Use it in OpenClaw
1. Install OpenClaw and point an agent workspace at this folder
   (`AGENTS.md`, `IDENTITY.md`, `HEARTBEAT.md`, `TOOLS.md` are included).
2. The workspace skill `skills/saringdana-scam-shield/SKILL.md` triggers
   whenever someone forwards a message and asks if it is a scam.
3. Connect your usual channel (e.g. Telegram/WhatsApp) and forward away.
   The agent runs the checker tool, manages `state/queue.jsonl`, and
   reports daily — it never opens links or contacts senders.

## Safety rules baked in
Never opens links from checked messages · never contacts senders · never
asks for seed phrases/OTPs/keys · a SAFE verdict is "no strong signals",
never a guarantee · human approves any follow-up.

## License
MIT. Sample messages are synthetic.
