#!/usr/bin/env python3
"""SaringDana Claw - offline, explainable scam-message shield.

Pure Python standard library. No network access: this module imports no
socket/urllib/requests and never opens a connection. Message text stays on
the machine that runs it, which is the whole point for a privacy tool.

Usage:
  saringdana.py check --text "..." [--lang id|en]
  saringdana.py check --file data/messages.jsonl --queue state/queue.jsonl
  saringdana.py report --queue state/queue.jsonl
  saringdana.py eval --file data/eval.jsonl
"""
import argparse
import hashlib
import json
import re
import sys
import unicodedata
from collections import Counter
from pathlib import Path

ZERO_WIDTH = dict.fromkeys(map(ord, "​‌‍⁠﻿­"), None)
LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s",
                      "7": "t", "@": "a", "$": "s", "!": "i"})

# (id, weight, regex, reason_en, reason_id)
PATTERNS = [
    ("seed_phrase", 45,
     r"(seed phrase|recovery (phrase|words)|12 (recovery )?words|24 words|"
     r"frasa (pemulihan|seed)|kata pemulihan|12 kata)",
     "Asks for a seed / recovery phrase - no legitimate service needs it.",
     "Meminta seed phrase / kata pemulihan - layanan resmi tidak pernah membutuhkannya."),
    ("private_key", 45,
     r"(private key|secret key|kunci privat|viewing key)",
     "Mentions a private/viewing key in a request context.",
     "Menyebut private/viewing key dalam konteks permintaan."),
    ("send_crypto", 30,
     r"(send|transfer|kirim|transferkan).{0,40}(zec|btc|eth|usdt|crypto|kripto|"
     r"shielded|wallet|dompet|address|alamat)",
     "Pushes sending crypto to an address supplied in the message.",
     "Mendorong kirim kripto ke alamat dari pesan itu sendiri."),
    ("urgency", 18,
     r"(urgent|immediately|right now|within \d+ (minutes|hours)|segera|"
     r"sekarang juga|dalam \d+ menit|darurat|cepat)",
     "Artificial urgency to stop you thinking.",
     "Urgensi buatan agar kamu tidak sempat berpikir."),
    ("impersonation", 22,
     r"(customer support|support team|official (team|support)|admin|"
     r"tim dukungan|layanan pelanggan|pihak (bank|resmi))",
     "Claims to be official support/admin.",
     "Mengaku sebagai support/admin resmi."),
    ("account_threat", 22,
     r"(account (will be )?(suspended|locked|closed|frozen)|"
     r"akun (akan )?(diblokir|ditutup|dibekukan|dinonaktifkan)|verify (now|your account)|"
     r"verifikasi (sekarang|akun))",
     "Threatens account closure unless you act now.",
     "Mengancam akun ditutup bila tidak bertindak sekarang."),
    ("otp_code", 35,
     r"(otp|one[- ]time (code|password)|kode verifikasi|kode otp).{0,30}"
     r"(send|share|give|kirim|berikan|sebutkan)",
     "Asks you to share a one-time code.",
     "Meminta kode OTP dibagikan."),
    ("guaranteed_profit", 25,
     r"(guaranteed (profit|return)|double your|100% profit|"
     r"keuntungan pasti|dijamin untung|lipat ganda|profit pasti)",
     "Promises guaranteed / doubled returns.",
     "Menjanjikan keuntungan pasti / berlipat."),
    ("gift_card", 25,
     r"(gift card|voucher|pulsa).{0,30}(send|buy|code|kirim|beli|kode)",
     "Payment demanded via gift card / voucher codes.",
     "Pembayaran diminta lewat kode gift card / voucher."),
    ("suspicious_link", 18,
     r"(bit\.ly|tinyurl|t\.co/|rb\.gy|cutt\.ly|shorturl|"
     r"[a-z0-9-]+\.(xyz|top|click|zip|mov)\b)",
     "Shortened or high-risk link hides the real destination.",
     "Tautan pendek / berisiko menyembunyikan tujuan asli."),
    ("family_emergency", 20,
     r"(mom|mum|dad|ibu|ayah|mama|papa).{0,80}(money|transfer|kirim uang|"
     r"butuh uang|need money|send money)",
     "Family-emergency + new number + money pattern.",
     "Pola darurat keluarga + nomor baru + minta uang."),
    ("secrecy", 15,
     r"(don't tell|do not tell|keep (this|it) secret|jangan (bilang|cerita|kasih tahu)|"
     r"rahasiakan)",
     "Asks you to keep it secret from family/bank.",
     "Meminta dirahasiakan dari keluarga/bank."),
]

# Educational / near-miss context: a real warning mentions the same words.
SAFE_CONTEXT = [
    r"(never share|do not share|don't share|we will never ask|"
    r"jangan (pernah )?(bagikan|berikan)|tidak akan pernah meminta|"
    r"kami tidak pernah meminta|waspada|peringatan|hati-hati)",
]


def normalize(text: str) -> str:
    """Fold obfuscation: zero-width chars, leetspeak, s p a c e d letters."""
    text = unicodedata.normalize("NFKC", text).translate(ZERO_WIDTH).lower()
    text = text.translate(LEET)
    # collapse "s e e d  p h r a s e" style spacing (3+ single letters)
    text = re.sub(r"\b(?:[a-z] ){2,}[a-z]\b",
                  lambda m: m.group(0).replace(" ", ""), text)
    text = re.sub(r"[^a-z0-9./: ]+", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def check(text: str) -> dict:
    norm = normalize(text)
    hits, score = [], 0
    for pid, weight, rx, en, idn in PATTERNS:
        if re.search(rx, norm):
            hits.append({"id": pid, "weight": weight,
                         "reason_en": en, "reason_id": idn})
            score += weight
    safe_ctx = any(re.search(rx, norm) for rx in SAFE_CONTEXT)
    # A warning that says "never share your viewing key" is education, not
    # a request: only the key-mention signals are discounted, never an
    # explicit send/OTP demand bundled with it.
    if safe_ctx:
        hard = {"send_crypto", "otp_code", "gift_card"}
        if not hard & {h["id"] for h in hits}:
            discount = sum(h["weight"] for h in hits
                           if h["id"] in ("seed_phrase", "private_key"))
            score = max(0, score - discount)
            hits.append({"id": "safe_context", "weight": -discount,
                         "reason_en": "Reads as a safety warning ('never share...'), not a request.",
                         "reason_id": "Terbaca sebagai peringatan keamanan ('jangan bagikan...'), bukan permintaan."})
    score = min(100, score)
    verdict = "danger" if score >= 50 else "caution" if score >= 25 else "safe"
    return {"score": score, "verdict": verdict, "signals": hits,
            "normalized": norm}


ADVICE = {
    "danger": ("STOP. Do not send money, codes, or keys. Contact the person/"
               "company through a number you already trust, not from this message.",
               "BERHENTI. Jangan kirim uang, kode, atau kunci. Hubungi orang/"
               "perusahaan lewat nomor yang sudah kamu percaya, bukan dari pesan ini."),
    "caution": ("Pause and verify through an official channel before acting.",
                "Jeda dan verifikasi lewat kanal resmi sebelum bertindak."),
    "safe": ("No strong scam signals found. Stay alert - this is a shield, not a guarantee.",
             "Tidak ada sinyal penipuan kuat. Tetap waspada - ini perisai, bukan jaminan."),
}


def render(result: dict, lang: str = "en") -> str:
    i = 0 if lang == "en" else 1
    lines = [f"Verdict: {result['verdict'].upper()}  (score {result['score']}/100)"]
    for h in result["signals"]:
        lines.append(f"  [{h['weight']:+d}] {h['reason_en' if i == 0 else 'reason_id']}")
    lines.append("Advice: " + ADVICE[result["verdict"]][i])
    return "\n".join(lines)


def load_jsonl(path):
    return [json.loads(l) for l in Path(path).read_text().splitlines() if l.strip()]


def cmd_check(args) -> int:
    items = ([{"id": "cli", "text": args.text}] if args.text
             else load_jsonl(args.file))
    queued = 0
    seen = set()
    queue = Path(args.queue) if args.queue else None
    if queue and queue.exists():
        seen = {r["hash"] for r in load_jsonl(queue)}
    for item in items:
        r = check(item["text"])
        print(f"--- {item.get('id', '?')} ---")
        print(render(r, args.lang))
        if queue and r["verdict"] != "safe":
            h = hashlib.sha256(normalize(item["text"]).encode()).hexdigest()[:16]
            if h not in seen:  # state: dedup across runs, agent-managed
                queue.parent.mkdir(parents=True, exist_ok=True)
                with queue.open("a") as f:
                    f.write(json.dumps({"hash": h, "id": item.get("id"),
                                        "score": r["score"],
                                        "verdict": r["verdict"],
                                        "signals": [s["id"] for s in r["signals"]],
                                        "status": "awaiting_human_review"}) + "\n")
                seen.add(h)
                queued += 1
    if queue:
        print(f"\nReview queue: {queued} new item(s) awaiting human review -> {queue}")
    return 0


def cmd_report(args) -> int:
    rows = load_jsonl(args.queue) if Path(args.queue).exists() else []
    print(f"# SaringDana review queue - {len(rows)} item(s)")
    for v, n in Counter(r["verdict"] for r in rows).items():
        print(f"- {v}: {n}")
    top = Counter(s for r in rows for s in r["signals"]).most_common(5)
    if top:
        print("Top signals:", ", ".join(f"{s} x{n}" for s, n in top))
    print("No sender was contacted and no link was opened. A human decides next.")
    return 0


def cmd_eval(args) -> int:
    rows = load_jsonl(args.file)
    buckets = {}
    for r in rows:
        pred = check(r["text"])["verdict"] != "safe"
        b = buckets.setdefault(r["bucket"], Counter())
        b["tp" if pred and r["label"] == "scam" else
          "fp" if pred else
          "fn" if r["label"] == "scam" else "tn"] += 1
    for name, b in sorted(buckets.items()):
        total = sum(b.values())
        print(f"{name:12s} n={total} tp={b['tp']} fp={b['fp']} "
              f"fn={b['fn']} tn={b['tn']}")
    # Near-miss false positives are reported separately, never hidden inside
    # one accuracy number - that is a design requirement, not a nicety.
    nm = buckets.get("near_miss", Counter())
    if sum(nm.values()):
        print(f"near-miss false-positive rate: {nm['fp']}/{sum(nm.values())}")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("check")
    c.add_argument("--text")
    c.add_argument("--file")
    c.add_argument("--queue")
    c.add_argument("--lang", choices=["en", "id"], default="en")
    c.set_defaults(fn=cmd_check)
    r = sub.add_parser("report")
    r.add_argument("--queue", required=True)
    r.set_defaults(fn=cmd_report)
    e = sub.add_parser("eval")
    e.add_argument("--file", required=True)
    e.set_defaults(fn=cmd_eval)
    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
