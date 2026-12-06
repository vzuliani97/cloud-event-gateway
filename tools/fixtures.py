"""Synthetic invoice generator. No real customers, card data or credentials.

Usage:
  python tools/fixtures.py --count 100 --prefix load > fixtures.jsonl
"""

from __future__ import annotations

import argparse
import json
import random
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from gateway import document  # noqa: E402

ITEMS = ["Anillo plata 925", "Cadena oro 18k", "Aretes acero", "Reloj cuarzo", "Pulsera cuero"]


def make(document_id: str, rng: random.Random, currency: str = "COP") -> dict:
    lines = []
    for _ in range(rng.randint(1, 4)):
        qty = rng.randint(1, 5)
        unit = rng.randint(1_000, 900_000) * 100
        lines.append(
            {
                "description": rng.choice(ITEMS),
                "quantity": qty,
                "unit_price_minor": unit,
                "line_total_minor": qty * unit,
            }
        )
    doc = {
        "schema_version": 1,
        "document_id": document_id,
        "event_id": f"evt-{document_id}",
        "invoice_number": f"SYN-{rng.randint(1, 999_999):06d}",
        "currency": currency,
        "issued_at": "2026-12-06",
        "lines": lines,
        "total_minor": sum(line["line_total_minor"] for line in lines),
    }
    doc["checksum_sha256"] = document.digest(doc)
    return doc


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--count", type=int, default=10)
    ap.add_argument("--prefix", default="syn")
    ap.add_argument("--seed", type=int, default=42)
    args = ap.parse_args()
    rng = random.Random(args.seed)
    for i in range(args.count):
        print(json.dumps(make(f"{args.prefix}-{i:06d}", rng)))


if __name__ == "__main__":
    main()
