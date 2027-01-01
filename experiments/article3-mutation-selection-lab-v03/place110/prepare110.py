"""Файлы плана двух частей опыта.

python prepare110.py plan КОММИТ pilot|test ПЛАН.json

Начальное значение генератора берётся из хеша коммита, которым зафиксирован протокол: до коммита план неизвестен.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import plan110
import predict110
import sim110

PARTS = {"pilot": 24, "test": None}      # сколько блоков оставить
START, STEP = 8, 257                      # выбор пробных блоков: признаки уравновешены, попарно связаны слабо


def plan(commit, part):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("нужен полный хеш коммита")
    order, limit = f"{commit}-{part}", PARTS[part]
    blocks = plan110.blocks(order)
    if limit:
        blocks = [blocks[(START + STEP * i) % len(blocks)] for i in range(limit)]
    for b in blocks:
        b["when"] = sim110.moment(b)
    return {"commit": commit, "part": part, "order": order, "rules": list(predict110.LIVE), "blocks": blocks}


def main():
    if len(sys.argv) != 5 or sys.argv[1] != "plan" or sys.argv[3] not in PARTS:
        raise SystemExit("python prepare110.py plan КОММИТ pilot|test ПЛАН.json")
    raw = (json.dumps(plan(sys.argv[2], sys.argv[3]), ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    Path(sys.argv[4]).write_bytes(raw)
    print(Path(sys.argv[4]).name, hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    main()
