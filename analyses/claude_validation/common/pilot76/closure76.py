"""Closed set of files the frozen programs read at import (and, for Codex's estimator, at model load).

Each root runs in its own fresh interpreter (-I -B).  An audit hook records every file opened and refuses any
write, any process start and any socket, so the roots can only read.  Output: closure76.json (repo-relative paths
with SHA-256 of the worktree bytes and of the git blob at the checkout's HEAD) and the two lists
manifest76_branch.txt (every branch file of the closure) and manifest76_live96.txt (the closure of live96.py),
lines "<sha256>  <path>" sorted by path.

Branch copy of the first program (common/pilot76).  The root of this checkout is found from this file, as in
common/paths.py; the checkout of main is named by the environment variable CV_MAIN_ROOT (main 5c6c7516).  Keys:
"branch:<path>" and "main@<first 8 hex digits of HEAD of CV_MAIN_ROOT>:<path>".  Git is only read (rev-parse,
show).  Nothing is written unless --out-dir is given.

    CV_MAIN_ROOT=<checkout of main 5c6c7516> python -X utf8 -B closure76.py --check          # compare with this folder
    CV_MAIN_ROOT=<checkout of main 5c6c7516> python -X utf8 -B closure76.py --out-dir <dir>  # write the three files
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent              # analyses/claude_validation/common/pilot76
CV_ROOT = HERE.parents[1]                           # analyses/claude_validation
BR = CV_ROOT.parents[1]                             # root of this checkout
NAMES = ("closure76.json", "manifest76_branch.txt", "manifest76_live96.txt")
LIVE96 = "analyses/article_chain_20261221/live96.py"
DRIVER = r'''
import sys, os, json, importlib.util
root, path, extra = sys.argv[1], sys.argv[2], sys.argv[3]
seen = set()
def hook(ev, args):
    if ev == "open":
        p, mode, flags = args[0], args[1], args[2]
        if isinstance(p, (str, bytes, os.PathLike)):
            p = os.fsdecode(p)
            if isinstance(mode, str) and any(c in mode for c in "wax+"):
                raise PermissionError("write refused: " + p)
            if isinstance(flags, int) and flags & (os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_APPEND | os.O_TRUNC):
                raise PermissionError("write refused: " + p)
            seen.add(os.path.abspath(p))
    elif ev in ("subprocess.Popen", "os.system", "os.exec", "os.spawn", "os.posix_spawn") or ev.startswith("socket."):
        raise PermissionError("refused: " + ev)
    elif ev in ("os.mkdir", "os.remove", "os.rename", "shutil.rmtree", "os.rmdir"):
        raise PermissionError("refused: " + ev)
sys.addaudithook(hook)
sys.dont_write_bytecode = True
d = os.path.dirname(path)
sys.path.insert(0, d)
spec = importlib.util.spec_from_file_location("frozen_root_" + os.path.basename(path)[:-3], path)
m = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = m
spec.loader.exec_module(m)
if extra == "load_model":
    m.frozen.load(m.frozen.PIN)
files = set(seen)
for mod in list(sys.modules.values()):
    f = getattr(mod, "__file__", None)
    if f:
        files.add(os.path.abspath(f))
r = os.path.abspath(root)
print(json.dumps(sorted(f for f in files if os.path.normcase(f).startswith(os.path.normcase(r)))))
'''


def roots(mn: Path) -> list:
    st = BR / "analyses/claude_validation/common/stand"
    ac = mn / "analyses/article_chain_20261221"
    return [
        (BR, st / "as_v36.py", None), (BR, st / "run_controls_v37.py", None), (BR, st / "run_controls_v35.py", None),
        (BR, st / "loop_v35.py", None), (BR, st / "evaluate_v37.py", None), (BR, st / "reference_v37.py", None),
        (BR, st / "final73/final73.py", None), (BR, st / "final73/primary73.py", None),
        (BR, st / "final74/prefix74.py", None), (BR, st / "final74/inner74.py", None),
        (BR, st / "node_v3.py", None), (BR, st / "client_v3.py", None), (BR, st / "recipient_v3.py", None),
        (BR, st / "meter_v3.py", None), (BR, st / "service_v3.py", None), (BR, st / "as_v35.py", None),
        (BR, st.parent / "tests/test_stand_controls_v35.py", None),
        (BR, st.parent / "tests/test_stand_controls_v37.py", None),
        (mn, ac / "recipient_controls55/wire56.py", None),
        (mn, ac / "live96.py", "load_model"),
    ]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def git(repo: Path, *args: str) -> subprocess.CompletedProcess:
    env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory", "GIT_CONFIG_VALUE_0": "*",
           "PATH": os.environ.get("PATH", ""), "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}
    return subprocess.run(["git", "-c", "core.longpaths=true", "-C", str(repo), *args], capture_output=True, env=env)


def blob(repo: Path, rel: str):
    r = git(repo, "show", f"HEAD:{rel}")
    return sha(r.stdout) if r.returncode == 0 else None


def compute(mn: Path) -> dict:
    head = git(mn, "rev-parse", "HEAD")
    main_label = "main@" + (head.stdout.decode("ascii", "replace").strip()[:8] if head.returncode == 0 else "unknown")
    label = {BR: "branch", mn: main_label}
    out = {"roots": {}, "files": {}}
    for repo, path, extra in roots(mn):
        key_root = f"{label[repo]}:{path.relative_to(repo).as_posix()}"
        r = subprocess.run([sys.executable, "-I", "-B", "-c", DRIVER, str(repo), str(path), extra or "-"],
                           capture_output=True, text=True)
        if r.returncode != 0:
            err = r.stderr[-2000:].replace(str(BR), "<branch>").replace(str(mn), "<main>")
            out["roots"][key_root] = {"error": err}
            continue
        rels = []
        for f in json.loads(r.stdout.strip().splitlines()[-1]):
            p = Path(f)
            if not p.is_file():
                continue
            rel = p.relative_to(repo).as_posix()
            rels.append(rel)
            key = f"{label[repo]}:{rel}"
            if key not in out["files"]:
                raw = p.read_bytes()
                out["files"][key] = {"sha256": sha(raw), "blob_sha256": blob(repo, rel), "bytes": len(raw)}
        out["roots"][key_root] = sorted(rels)
    out["files"] = dict(sorted(out["files"].items()))
    live = out["roots"].get(f"{main_label}:{LIVE96}", [])
    branch = sorted(k.split(":", 1)[1] for k in out["files"] if k.startswith("branch:"))
    return {
        "closure76.json": json.dumps(out, indent=1, ensure_ascii=False) + "\n",
        "manifest76_branch.txt": "".join(f"{out['files']['branch:' + p]['sha256']}  {p}\n" for p in branch),
        "manifest76_live96.txt": "".join(f"{out['files'][main_label + ':' + p]['sha256']}  {p}\n"
                                         for p in live if isinstance(live, list)),
    }


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    env = os.environ.get("CV_MAIN_ROOT")
    if not env or not (Path(env) / LIVE96).is_file():
        print("set CV_MAIN_ROOT to a checkout of main 5c6c7516 (with " + LIVE96 + ")", file=sys.stderr)
        return 2
    if argv not in (["--check"],) and not (len(argv) == 2 and argv[0] == "--out-dir"):
        print(__doc__, file=sys.stderr)
        return 2
    texts = compute(Path(env).resolve())
    files = json.loads(texts["closure76.json"])["files"]
    errors = sum(1 for v in json.loads(texts["closure76.json"])["roots"].values() if isinstance(v, dict))
    print(len(files), "files;", errors, "root errors")
    if argv[0] == "--out-dir":
        out = Path(argv[1])
        out.mkdir(parents=True, exist_ok=True)
        for name in NAMES:
            (out / name).write_bytes(texts[name].encode("utf-8"))
        return 0 if errors == 0 else 1
    different = [n for n in NAMES if not (HERE / n).is_file() or (HERE / n).read_bytes() != texts[n].encode("utf-8")]
    for n in NAMES:
        print(("differs: " if n in different else "same: ") + n)
    return 1 if different or errors else 0


if __name__ == "__main__":
    raise SystemExit(main())
