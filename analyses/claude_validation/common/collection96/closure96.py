"""Состав сравниваемых вариантов: файлы с отпечатками и сборка вариантов из готовых модулей.

    python closure96.py КОПИЯ_MAIN variants96.json [МЕСТА.json]

Ничего не компилирует. Импорты читаются из текста программ. МЕСТА.json сопоставляет имени двоичного модуля путь на этой
машине; путь в результат не попадает, только отпечаток и его сравнение с опубликованной печатью.
"""
import ast
import importlib.util
import json
import re
import sys
from hashlib import sha256
from pathlib import Path

REVISION = "cdaef71181472e5974e73d05de6bbd427ab83a31"
CHAIN = "analyses/article_chain_20261221"
LAB = "experiments/article2-attack-state-lab-v02"
CORE = ("phase_request_intake_fused.pyx", "phase_request_ingress.py", "phase_request_independent.py")
DATA = ("model222.json", "format261b.json", "format262.json", "model299.json")     # дерево, два правила размера, фазы по операциям
# модуль ядра: (печать, раздел, поле с отпечатком, программа сборки, пишет ли она изменённый текст ядра)
KERNEL = {"phase_request_dense": ("seal334.json", "binary", "dense", f"{LAB}/build_phase_dense.py", False),
          "duration334c": ("seal334c.json", "code", "duration334c.cp312-win_amd64.pyd", f"{CHAIN}/build334c.py", True),
          "confirmed336c": ("seal336c.json", "code", "compiled", f"{CHAIN}/build336c.py", True),
          "initial337": ("seal337.json", "code", "compiled", f"{CHAIN}/build337.py", True)}
LF_SEALS = {"initial337"}                  # в этой печати отпечаток двоичного файла взят после замены CRLF на LF
FUSED = ("seal334.json", "binary", "fused")
BARE = "Fused(Ingress({}.Incremental(дерево, правила, False, False{})), таблица)"
N = BARE.format("duration334c", "")
WORK, LINKS = "phase_request_work_clock.py", "phase_request_confirmed_chain.py"
FULL = f"Chain(ByWork({N}))"               # evidence и continuation включены
RESTART = f"{CHAIN}/capture337e.py"        # из него берётся только текст класса Restart: сам файл при загрузке требует архивов
# имя: (место, что это, модуль ядра, дополнительные файлы, сборка)
VARIANTS = {
    "V329": ("главный", "329 без изменений", "phase_request_dense", (), "Fused(Ingress(phase_request_dense.Incremental(дерево, правила)), таблица)"),
    "V329N": ("главный", "329 без трёх правил длительности", "duration334c", (), N),
    "VOPSN": ("главный", "bywork/none: часы по операциям без трёх правил", "duration334c", (WORK,), f"ByWork({N})"),
    "VEVID": ("главный", "evidence: VOPSN и правило двух отказов", "duration334c", (WORK, LINKS), f"Chain(ByWork({N}), evidence=True, continuation=False)"),
    "VCHAIN": ("главный", "chain: evidence и правила продолжения", "duration334c", (WORK, LINKS), FULL),
    "VGUARD": ("главный", "guard из 335: сжатие подтверждённого повторения с сохранением q1", "duration334c", ("phase_request_witnessed_gap.py",), f"Supported({N}, retain=True)"),
    "VCAUT": ("контроль воздержания", "evidence, но при выполненном условии ответ {q0, q2}", "duration334c", (WORK, LINKS), f"Cautious(ByWork({N}))"),
    "VSHAPE": ("смена службы", "shape из 337Д: сброс истории после двух чтений у соседа и описания другой службы", "duration334c", (WORK, LINKS), f"Restart({FULL}, 'shape')"),
    "VPRIOR": ("смена службы", "prior из 337Д: то же, если оба чтения дали ровно q5", "duration334c", (WORK, LINKS), f"Restart({FULL}, 'prior')"),
    "V336S": ("потери", "service из 336В поверх chain", "confirmed336c", ("phase_request_granted_use.py", WORK, LINKS), f"Chain(ByWork({BARE.format('confirmed336c', '')}))"),
    "VMATCH": ("потери", "matched из 337 поверх service", "initial337", ("phase_request_initial_use.py", "phase_request_granted_use.py", WORK, LINKS),
               f"Chain(ByWork({BARE.format('initial337', ', ' + chr(39) + 'matched' + chr(39))}))")}
OWN = {"VCAUT": ("caution96.py",)}         # модули этого каталога, их нет в копии main
TEXT_ONLY = {"VSHAPE": (RESTART,), "VPRIOR": (RESTART,)}
MAIN_PAIRS = (("V329N", "V329"), ("VOPSN", "V329N"), ("VEVID", "VOPSN"), ("VCHAIN", "VEVID"), ("VGUARD", "VCHAIN"))
HERE = Path(__file__).resolve().parent


def lf_sha(data):
    return sha256(data.replace(b"\r\n", b"\n")).hexdigest()


def imported(path):
    """Имена верхнего уровня, которые программа импортирует, в том числе внутри функций."""
    text = path.read_text("utf-8")
    if path.suffix == ".pyx":
        return {(a or b).split(".")[0] for a, b in re.findall(r"^\s*(?:from\s+([\w.]+)\s+c?import|c?import\s+([\w.]+))", text, re.M)}
    out = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, ast.Import):
            out |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.add(node.module.split(".")[0])
    return out


def closure(root, starts):
    """Файлы двух каталогов, достижимые по импортам."""
    found, todo = set(), list(starts)
    while todo:
        rel = todo.pop()
        if rel not in found:
            found.add(rel)
            for name in imported(root / rel):
                hits = [f"{d}/{name}{s}" for d in dict.fromkeys((rel.rsplit("/", 1)[0], CHAIN, LAB)) for s in (".py", ".pyx")]
                todo += [h for h in hits if (root / h).is_file()][:1]
    return found


def published(root, seal, part, field):
    return json.loads((root / CHAIN / seal).read_bytes())[part][field]


def binary_print(name, path):
    """Отпечаток двоичного модуля тем же способом, каким он записан в печати."""
    data = Path(path).read_bytes()
    return lf_sha(data) if name in LF_SEALS else sha256(data).hexdigest()


def cut_class(path, name, **names):
    """Класс из текста программы. Сама программа не выполняется."""
    node = next(n for n in ast.parse(path.read_text("utf-8")).body if isinstance(n, ast.ClassDef) and n.name == name)
    exec(compile(ast.Module([node], []), path.name, "exec"), names)
    return names[name]


def compose(root, places=None):
    """Содержимое variants96.json."""
    files, variants, modules = {}, {}, {}
    sys.path.insert(0, str(root / CHAIN))
    for name, (seal, part, field, builder, changed) in {**KERNEL, "phase_request_intake_fused": (*FUSED, f"{LAB}/build_phase_intake_fused.py", False)}.items():
        modules[name] = {"build": builder, "seal": f"{CHAIN}/{seal}", "sha256": published(root, seal, part, field)}
        if changed:                                    # изменённый текст ядра получается заменой строк, без компиляции
            modules[name]["source_sha256_lf"] = lf_sha(__import__(Path(builder).stem).variant().encode("utf-8"))
        if name in LF_SEALS:
            modules[name]["sha256_after"] = "CRLF -> LF"
        if places:
            modules[name]["binary_seen_equal"] = binary_print(name, places[name]) == modules[name]["sha256"]
            modules[name]["binary_sha256"] = sha256(Path(places[name]).read_bytes()).hexdigest()
    for key, (status, title, kernel, extra, assemble) in VARIANTS.items():
        role = {f"{CHAIN}/{n}": "таблица" for n in DATA}
        for p in closure(root, [KERNEL[kernel][3], f"{LAB}/build_phase_intake_fused.py"]):
            role[p] = "сборка"
        for p in closure(root, [f"{LAB}/{n}" for n in ("phase_request_dense.pyx", *CORE, *extra)]):
            role[p] = "ядро"
        role |= {p: "класс Restart" for p in TEXT_ONLY.get(key, ())}
        for p, r in role.items():
            data = (root / p).read_bytes()
            files.setdefault(p, {"bytes": len(data), "sha256_lf": lf_sha(data), "role": r})
        lines = "".join(f"{files[p]['sha256_lf']}  {p}\n" for p in sorted(role))
        variants[key] = {"status": status, "title": title, "assemble": assemble, "modules": [kernel, "phase_request_intake_fused"],
                         "own": {n: lf_sha((HERE / n).read_bytes()) for n in OWN.get(key, ())},
                         "count": len(role), "files_sha256": sha256(lines.encode("utf-8")).hexdigest(), "files": sorted(role)}
    return {"revision": REVISION, "rule": "sha256_lf: байты файла после замены CRLF на LF; files_sha256: строки «отпечаток, два пробела, путь» по порядку путей",
            "main_pairs": [list(p) for p in MAIN_PAIRS], "variants": variants, "modules": modules, "files": dict(sorted(files.items()))}


def size_rules(root):
    """(метод, размер ответа) -> (удача, вид операции): то же, что format262.table(), но без её проверок прежних архивов. 0 означает «вид неизвестен»."""
    first, second = (json.loads((root / CHAIN / n).read_bytes()) for n in ("format261b.json", "format262.json"))
    rules = {(r["method"], r["size"]): (r["ok"], r["kind"]) for r in first["payload"]["rules"]}
    return rules | {(r["method"], r["size"]): (r["ok"], 0) for r in second["rows"]}


def foreign(root, places):
    """Файлы и двоичные модули вариантов, которых нет или которые отличаются от названных в variants96.json рядом с этой программой."""
    listed = json.loads((HERE / "variants96.json").read_text("utf-8"))
    own = {str(HERE / n): x for v in listed["variants"].values() for n, x in v["own"].items()}
    texts = {str(root / p): x["sha256_lf"] for p, x in listed["files"].items()} | own
    wrong = [p for p, x in texts.items() if not Path(p).is_file() or lf_sha(Path(p).read_bytes()) != x]
    return wrong + [n for n, x in listed["modules"].items() if sha256(Path(places[n]).read_bytes()).hexdigest() != x["binary_sha256"]]


def load(root, places):
    """Имя варианта -> функция, создающая новый экземпляр. Сначала все файлы и двоичные модули сверяются с variants96.json."""
    root, mods = Path(root), {}
    if wrong := foreign(root, places):
        raise ValueError("файлы вариантов не те, что в variants96.json: " + ", ".join(Path(p).name for p in wrong[:5]))
    sys.path[:0] = [str(root / LAB), str(root / CHAIN), str(HERE)]
    for name in (*KERNEL, "phase_request_intake_fused"):
        spec = importlib.util.spec_from_file_location(name, places[name])
        mods[name] = sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mods[name])
    import phase_request_handler_history as kinds
    from caution96 import Cautious
    from phase_request_confirmed_chain import Chain
    from phase_request_ingress import Ingress
    from phase_request_witnessed_gap import Supported
    from phase_request_work_clock import ByWork

    def require(ok):
        if not ok:
            raise ValueError("вид сброса")
    restart = cut_class(root / RESTART, "Restart", MODES=("chain", "shape", "prior"), check=require,
                        **{k: getattr(kinds, k) for k in ("READ_REMOTE", "DESCRIBE", "CATALOG", "UNMAPPED")})
    tree, rules = json.loads((root / CHAIN / "model222.json").read_bytes()), size_rules(root)
    table, fused = json.loads((root / CHAIN / "model299.json").read_bytes())["tables"]["kind"], mods["phase_request_intake_fused"].Fused
    bare = lambda name="duration334c", *mode: fused(Ingress(mods[name].Incremental(tree, rules, False, False, *mode)), table)
    chain = lambda: Chain(ByWork(bare()))
    return {"V329": lambda: fused(Ingress(mods["phase_request_dense"].Incremental(tree, rules)), table), "V329N": bare, "VOPSN": lambda: ByWork(bare()),
            "VEVID": lambda: Chain(ByWork(bare()), evidence=True, continuation=False), "VCHAIN": chain, "VGUARD": lambda: Supported(bare(), retain=True),
            "VCAUT": lambda: Cautious(ByWork(bare())), "VSHAPE": lambda: restart(chain, "shape"), "VPRIOR": lambda: restart(chain, "prior"),
            "V336S": lambda: Chain(ByWork(bare("confirmed336c"))), "VMATCH": lambda: Chain(ByWork(bare("initial337", "matched")))}


def main(argv):
    out = compose(Path(argv[0]), json.loads(Path(argv[2]).read_text("utf-8")) if len(argv) > 2 else None)
    Path(argv[1]).write_text(json.dumps(out, ensure_ascii=False, indent=1) + "\n", encoding="utf-8", newline="\n")
    for k, v in out["variants"].items():
        print(k, v["count"], v["files_sha256"])
    for k, v in out["modules"].items():
        print(k, v["sha256"][:16], v.get("source_sha256_lf", "")[:16], v.get("binary_seen_equal"))


if __name__ == "__main__":
    sys.stdout.reconfigure(encoding="utf-8")
    main(sys.argv[1:])
