# Demo video script (60–90 seconds, screen recording, no face needed)

Record terminal + chat side by side, large font. Burn captions from the
lines below. Mock data only (data/messages.jsonl).

1. (0:00) Title card: "SaringDana Claw — an offline scam shield in OpenClaw"
   Say/caption: "My family forwards me suspicious messages. Now my
   OpenClaw agent checks them — offline, in Indonesian and English."
2. (0:10) Show workspace tree: AGENTS.md, HEARTBEAT.md,
   skills/saringdana-scam-shield/SKILL.md. Caption: "One skill, hard rules:
   never open links, never contact senders, no network."
3. (0:20) Run: check --file data/messages.jsonl --queue state/queue.jsonl
   Zoom msg-1 DANGER 100/100 with reasons. Caption: "Seed-phrase request
   + urgency + fake support = stop."
4. (0:35) Zoom msg-3 SAFE (the "never share your viewing key" warning) and
   msg-4 SAFE (real invoice). Caption: "Near-misses stay safe — false
   alarms on real messages are measured separately."
5. (0:50) Zoom msg-5 leetspeak DANGER. Caption: "Leetspeak and zero-width
   tricks are folded before matching."
6. (1:00) Run report + eval. Caption: "Risky items queue for human review,
   deduplicated. Eval: scam 3/3, obfuscated 3/3, near-miss FP 0/4."
7. (1:15) Run unittest (8 OK). Caption: "Stdlib only, no API key, no paid
   service. A test even forbids network imports."
8. (1:25) End card: repo link + "Forward it before you fund it."

Export MP4, upload unlisted/public (YouTube), embed link in DEV post Demo
section. Keep under ~2 minutes.
