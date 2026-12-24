"""Rerun the checks of limits86.py and lag86.py of Codex (message 55) in a private copy.

    python -I -X utf8 -B run_checks.py <repository> <output directory>

The files of Codex are taken from commit ca1dcc30 of <repository> with ``git show`` into a temporary
directory, next to the stubs of this directory that replace the archive-dependent modules (the lab02
r05/r06 archives stay with the owner, so no archive is read).  The stub ``check/stub_lag/cadence85.py``
holds verbatim copies of four functions of Codex (named in its docstring) with the archive access
removed.  The programs run in separate interpreters with ``-I``; their outputs are written to
<output directory> as text files with LF line endings.  Nothing is written elsewhere.
"""
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
COMMIT = "ca1dcc30"
CHAIN = "analyses/article_chain_20261221/"
REPLAY = "experiments/article2-attack-state-lab-v02/phase_replay/"
CODE = {"limits86.py": CHAIN + "limits86.py", "test_limits86.py": CHAIN + "test_limits86.py", "lag86.py": CHAIN + "lag86.py"}
DATA = {"limits86.json": CHAIN + "limits86.json", "lag86.json": CHAIN + "lag86.json",
        "traces/pace86_trace.json": CHAIN + "pace86_trace.json",
        "traces/delivery_trace.json": REPLAY + "delivery_trace.json",
        "traces/background_trace.json": REPLAY + "background_trace.json"}
RUNS = (  # name, working subdirectory, arguments
    # -I leaves the working directory off sys.path, so it is added explicitly
    ("test_limits86", "run", ["-c", "import sys, unittest; sys.path.insert(0, '.'); unittest.main(module=None, argv=['unittest', 'test_limits86'])"]),
    ("synth_check", "run", ["synth_check.py", "400"]),
    ("edge_check", "run", ["edge_check.py"]),
    ("lag_synth", "run_lag", ["lag_synth.py", "4"]),
    ("chk_json", ".", ["check/chk_json.py", "src/limits86.json", "src/lag86.json"]),
    ("chk_trace", ".", ["check/chk_trace.py", "src/lag86.json"]),
)


def show(repo, path):
    r = subprocess.run(["git", "-C", repo, "show", "%s:%s" % (COMMIT, path)], capture_output=True, timeout=600)
    if r.returncode:
        raise SystemExit("git show %s:%s failed: %s" % (COMMIT, path, r.stderr.decode("utf-8", "replace")[:300]))
    return r.stdout


def main(repo, out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        shutil.copytree(HERE / "check" / "stub_limits", tmp / "run")
        shutil.copytree(HERE / "check" / "stub_lag", tmp / "run_lag")
        shutil.copytree(HERE / "check", tmp / "check", ignore=shutil.ignore_patterns("stub_*"))
        for name in ("synth_check.py", "edge_check.py"):
            shutil.copy(HERE / "check" / name, tmp / "run" / name)
        shutil.copy(HERE / "check" / "lag_synth.py", tmp / "run_lag" / "lag_synth.py")
        for name, path in CODE.items():
            target = tmp / ("run_lag" if name == "lag86.py" else "run") / name
            target.write_bytes(show(repo, path))
        for name, path in DATA.items():
            target = tmp / "src" / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(show(repo, path))
        status = 0
        for name, sub, args in RUNS:
            r = subprocess.run([sys.executable, "-I", "-X", "utf8", "-B"] + args, cwd=tmp / sub,
                               capture_output=True, timeout=3600)
            text = (r.stdout + r.stderr).decode("utf-8", "replace").replace("\r\n", "\n")
            if name == "test_limits86":  # unittest prints timing; keep only the stable lines
                text = "\n".join(line for line in text.splitlines() if not line.startswith("Ran ")) + "\n"
            (out / (name + ".out")).write_bytes(text.encode("utf-8"))
            print(name, "exit", r.returncode)
            status = status or r.returncode
    return status


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit(__doc__)
    sys.exit(main(sys.argv[1], sys.argv[2]))
