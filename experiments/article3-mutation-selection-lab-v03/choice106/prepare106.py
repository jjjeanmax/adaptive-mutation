"""Файлы плана для трёх частей и обучение соперников.

python prepare106.py plan КОММИТ pilot|train ПЛАН.json
python prepare106.py fit ПЛАН_ОБУЧ.json ПАПКА_ОБУЧ ОБУЧЕННОЕ.json
python prepare106.py plan КОММИТ test ПЛАН.json ОБУЧЕННОЕ.json

Начальное значение генератора берётся из хеша коммита, которым зафиксирован протокол: до коммита план неизвестен.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

import plan106
import predict106
import sim106

HERE = Path(__file__).resolve().parent
QUIET = ("none",) + predict106.SINGLE
# часть: (среды, повторов плана из 144 сочетаний, сколько блоков оставить, что исполняется)
PARTS = {"pilot": (("home", "other"), 1, 24, predict106.CONSTANT), "train": (("home",), 2, None, QUIET),
         "test": (("home", "other"), 4, None, predict106.LIVE)}


def sealed():
    """Дополнительные правила обязательны: сумма их файла записана вместе с предсказаниями и сверяется до сбора."""
    digest = predict106.extra()[1]
    if digest is None or digest != json.loads((HERE / "predictions106.json").read_text(encoding="utf-8"))["extra_sha256"]:
        raise ValueError("нет файла дополнительных правил или его контрольная сумма не та, что в predictions106.json")
    return digest


def plan(commit, part, trained=None):
    if not re.fullmatch(r"[0-9a-f]{40}", commit):
        raise ValueError("нужен полный хеш коммита")
    if (trained is None) != (part != "test"):
        raise ValueError("обученные правила нужны только проверочной части")
    environments, repeats, limit, rules = PARTS[part]
    order = f"{commit}-{part}"
    blocks = plan106.blocks(order, environments, repeats)
    if limit:                                     # пробная часть: каждый 25-й блок по кругу, так все признаки уравновешены
        blocks = [blocks[25 * i % len(blocks)] for i in range(limit)]
    for b in blocks:
        b["when"] = sim106.moment(b)
    digest = sealed() if part == "test" else None
    if part == "test" and "extra" not in trained:
        raise ValueError("дополнительные правила не обучены")
    return {"commit": commit, "part": part, "order": order, "rules": list(rules), "trained": trained, "extra_sha256": digest, "blocks": blocks}


def save(path, value):
    raw = (json.dumps(value, ensure_ascii=False, separators=(",", ":")) + "\n").encode()
    Path(path).write_bytes(raw)
    print(path, len(value.get("blocks", [])), hashlib.sha256(raw).hexdigest())


def main():
    if sys.argv[1] == "plan":
        trained = json.loads(Path(sys.argv[5]).read_text(encoding="utf-8")) if len(sys.argv) > 5 else None
        save(sys.argv[4], plan(sys.argv[2], sys.argv[3], trained))
    elif sys.argv[1] == "fit":
        import score106
        sealed()
        data = score106.load(sys.argv[2], sys.argv[3])
        save(sys.argv[4], predict106.fit(score106.samples(data), data["job"]["commit"], predict106.extra()[0]))
    else:
        raise SystemExit("неизвестная команда")


if __name__ == "__main__":
    main()
