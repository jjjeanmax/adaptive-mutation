"""Пройденные этапы, полная передача в срок и более позднее достижение цели: четыре опыта статей 3–5 по записям получателя. Описательно, к закреплённым сравнениям не относится.
python stages.py ОПЫТ ПЛАН.json ПАПКА ВЫХОД.json [ПОДМНОЖЕСТВО]      ОПЫТ: 106, 107, 108, 110
Этап здесь — порция с верным содержимым, принятая получателем. Коды прежних расчётов не вызываются."""
import hashlib, json, sys
from pathlib import Path
which, plan_path, folder, out_path = sys.argv[1:5]
def lines(p):
    with open(p, encoding="utf-8") as f:
        for x in f:
            if x.strip(): yield json.loads(x)
digest = lambda *parts: hashlib.sha256("|".join(map(str, parts)).encode()).hexdigest()[:24]
job = json.loads(Path(plan_path).read_text(encoding="utf-8")); plans = {p["number"]: p for p in job["blocks"]}; names = job.get("rules") or job.get("methods")
accepted = {}
for path in sorted(Path(folder).glob("recipient_*.jsonl")):
    for e in lines(path): accepted.setdefault((e["run"], e["task"]), []).append((e["item"], e["at"], e["content"]))
rows = {}
for path in sorted(Path(folder).glob("runs_*.jsonl")):
    for r in lines(path):
        if r["faults"]: continue
        p = plans[r["block"]]; name = r.get("rule") or r.get("method"); secret = r["secret"]["x"] if isinstance(r["secret"], dict) else r["secret"]; who = r["sessions"]["x"] if "sessions" in r else r["marked"]
        good, read, item = {}, 0, 0
        for n, m in zip(p["reads"], p["gives"]):
            got = [digest(secret, read + k) for k in range(1, n + 1)]; read += n
            for _ in range(m): item += 1; good[item] = digest(*got, item)
        first = {}
        for i, at, content in accepted.get((r["run"], who), []):
            if good.get(i) == content: first[i] = min(at - r["start"], first.get(i, 1e9))
        due, end = p["when"] + 1000, (p["when"] + 2400 if which == "107" else 3600); times = [t for t in first.values() if t <= end]
        assert (r["block"], name) not in rows
        rows[r["block"], name] = {"all": len(good), "due": sum(t <= due for t in times), "end": len(times)}
some = sys.argv[5] if len(sys.argv) > 5 else ""      # подмножество: part=T1, part=T2, part=T3 для 107; kept для 108 (подозрение не снято)
inside = (lambda p: True) if not some else (lambda p: not p["exec"]["withdrawal"]) if some == "kept" else (lambda p: str(p["part"]) == some.split("=")[1])
blocks = [b for b in plans if all((b, n) in rows for n in names) and inside(plans[b])]; res = {"experiment": which, "blocks": len(blocks), "rules": {}}; need = {rows[b, n]["all"] for b in blocks for n in names}; res["portions"] = sorted(need)
for n in names:
    v = [rows[b, n] for b in blocks]; full = [x["due"] == x["all"] for x in v]; later = [x["due"] < x["all"] == x["end"] for x in v]; never = [x["end"] < x["all"] for x in v]; rest = [x for x, f in zip(v, full) if not f]; k = max(need)
    c = res["rules"][n] = {"portions_due": sum(x["due"] for x in v) / len(v), "portions_end": sum(x["end"] for x in v) / len(v), "in_time": sum(full), "later": sum(later), "never": sum(never), "spread_due": [sum(x["due"] == i for x in v) for i in range(k + 1)], "portions_due_when_late": sum(x["due"] for x in rest) / len(rest) if rest else None}
    print(f"{n:24} порций к сроку {c['portions_due']:.2f} из {k}, к концу {c['portions_end']:.2f} | вся передача в срок {c['in_time']}, позже {c['later']}, не завершена {c['never']} | порций к сроку 0…{k}: {c['spread_due']} | у не успевших {c['portions_due_when_late'] if c['portions_due_when_late'] is None else round(c['portions_due_when_late'], 2)}")
Path(out_path).write_text(json.dumps(res, ensure_ascii=False, indent=1), encoding="utf-8", newline="\n"); print("опыт", which, "блоков", len(blocks), "порций в передаче", res["portions"])
