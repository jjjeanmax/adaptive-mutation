"""common/pilot76: the closed freeze list proposed by Claude in message 33 (freeze76.json), its sums and the
reproduction of the divergence analysis of the pilot plan (enum76_r3, zeros76_r4).

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_pilot76 -v
    CV_MAIN_ROOT=<checkout of main 5c6c7516> python -X utf8 -B -m unittest tests.test_pilot76 -v

Entries of the branch are checked against this checkout; their fields same_at_6e51a94 and sha256_at_6e51a94 against
the git blobs of 6e51a94 in this checkout (skipped with a message when git cannot read them).  FREEZE76.md is not an
entry: the tests check that it shows list_sha256 and the six group sums of freeze76.json and that its section 7 lists
the items of not_yet_frozen word for word.  The addendum of 3.8 in this folder (addendum76.json, ADDENDUM76.md;
Codex message 78) and the second addendum (addendum76_2.json, ADDENDUM76_2.md; before stage 2) are not entries either
(NOT_ENTRIES): each is a list of its own, checked by tests/test_stand_v38c.py.
Entries of main are checked only when CV_MAIN_ROOT names a checkout of main (common/paths.py) that holds
analyses/article_chain_20261221/live96.py: the entries of 5c6c7516 and the chain rules of c10df67 against its files
when its HEAD is 5c6c7516 (a rule whose bytes differ at 5c6c7516 against the sum recorded for 5c6c7516), and the chain
rules against the git blobs of c10df67 (git is only read).
Otherwise they are skipped with a message; a skip is not a pass.  The programs of the plan run only on copies in a
temporary directory; no stand process is started and nothing is written into the checkout.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
COMMON = TESTS.parent
CV_ROOT = COMMON.parent
REPO_ROOT = CV_ROOT.parents[1]
PILOT = COMMON / "pilot76"
STAND = COMMON / "stand"
FREEZE = PILOT / "freeze76.json"
NOT_ENTRIES = {"freeze76.json", "README.md", "FREEZE76.md",
               # the addendum of 3.8 (Codex message 78): a separate list with its own sum, not entries of this one
               # (checked by tests/test_stand_v38c.py)
               "addendum76.json", "ADDENDUM76.md",
               # the second addendum before stage 2: the same (tests/test_stand_v38c.py)
               "addendum76_2.json", "ADDENDUM76_2.md"}
GROUPS = {"closure76": 102, "closure76_record": 4, "final75": 4, "criteria": 6, "plan76": 5, "codex_chain_rules": 57}
MAIN_5C = "5c6c7516e68fe78d08673fb8c527c2a189dbe37d"
BRANCH_6E = "6e51a949e75fedf09bff767b5956c302627c4334"
LIVE96 = "analyses/article_chain_20261221/live96.py"
MANIFESTS = {"manifest76_branch.txt": "f84f8fa926197d04166df77e9b37ef48374edecf87a5e690bc277dcb5a7d2d9a",
             "manifest76_live96.txt": "29d57426671bf1e618fe993ce1836fd432a4aba5d3641be72a7fb89b62d8381a"}
MARKS = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
SKIP_MAIN = ("CV_MAIN_ROOT does not name a checkout of main with " + LIVE96 + " (main 5c6c7516): entries of main "
             "are not checked; a skip is not a pass")


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def freeze() -> dict:
    return json.loads(FREEZE.read_text(encoding="utf-8"))


def list_sha(entries) -> str:
    return sha("".join(sorted(f"{e['sha256']}  {e['source']}:{e['path']}\n" for e in entries)).encode("utf-8"))


def main_root():
    env = os.environ.get("CV_MAIN_ROOT")
    if env and (Path(env) / LIVE96).is_file():
        return Path(env)
    return None


def git(repo: Path, args, data=None):
    env = dict(os.environ, GIT_CONFIG_COUNT="3", GIT_CONFIG_KEY_0="safe.directory", GIT_CONFIG_VALUE_0="*",
               GIT_CONFIG_KEY_1="core.longpaths", GIT_CONFIG_VALUE_1="true",
               GIT_CONFIG_KEY_2="core.autocrlf", GIT_CONFIG_VALUE_2="false")
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], input=data, capture_output=True, env=env, timeout=600)
    except (OSError, subprocess.TimeoutExpired):
        return None
    return r.stdout if r.returncode == 0 else None


class FreezeList(unittest.TestCase):
    def test_groups_counts_and_fields(self):
        f = freeze()
        entries = f["entries"]
        self.assertEqual({g: v["files"] for g, v in f["groups"].items()}, GROUPS)
        self.assertEqual({g: sum(e["group"] == g for e in entries) for g in GROUPS}, GROUPS)
        self.assertEqual(f["files"], len(entries))
        self.assertEqual(len(entries), sum(GROUPS.values()))
        self.assertEqual(len({(e["source"], e["rev"], e["path"]) for e in entries}), len(entries))
        self.assertEqual(len({(e["source"], e["path"]) for e in entries}), len(entries))
        for e in entries:
            self.assertTrue({"source", "rev", "path", "sha256", "bytes", "group"} <= set(e), e["path"])
            self.assertIn((e["source"], e["rev"]), {("branch", "d1f2c329"), ("branch", "this_commit"),
                                                    ("main", "5c6c7516"), ("main", "c10df67")})
            self.assertRegex(e["sha256"], "^[0-9a-f]{64}$")
            self.assertFalse(e["path"].startswith("/") or "\\" in e["path"] or ".." in e["path"].split("/"))

    def test_list_sha256_recomputed(self):
        f = freeze()
        self.assertEqual(list_sha(f["entries"]), f["list_sha256"])
        for g, v in f["groups"].items():
            self.assertEqual(list_sha([e for e in f["entries"] if e["group"] == g]), v["list_sha256"], g)

    def test_folder_is_closed(self):
        """Every file of common/pilot76 is an entry, except NOT_ENTRIES: freeze76.json, README.md and FREEZE76.md, the
        two files of the addendum of 3.8, addendum76.json and ADDENDUM76.md (a list of its own with its own sum,
        written by stand/addendum_v38.py), and the two files of the second addendum, addendum76_2.json and
        ADDENDUM76_2.md (written and checked by stand/addendum2_v38.py); both tested by tests/test_stand_v38c.py; and
        only they."""
        rel = {p.relative_to(REPO_ROOT).as_posix() for p in PILOT.rglob("*") if p.is_file()}
        listed = {e["path"] for e in freeze()["entries"] if e["path"].startswith(PILOT.relative_to(REPO_ROOT).as_posix())}
        prefix = PILOT.relative_to(REPO_ROOT).as_posix() + "/"
        self.assertEqual(rel - listed, {prefix + n for n in NOT_ENTRIES})
        self.assertEqual(listed - rel, set())

    def test_branch_entries_have_the_frozen_bytes(self):
        bad = []
        for e in freeze()["entries"]:
            if e["source"] != "branch":
                continue
            p = REPO_ROOT / e["path"]
            if not p.is_file():
                bad.append(("missing", e["path"]))
                continue
            raw = p.read_bytes()
            if sha(raw) != e["sha256"] or len(raw) != e["bytes"]:
                bad.append(("differs", e["path"]))
        self.assertEqual(bad, [])

    def test_closure_record_is_the_closure_group(self):
        f = freeze()
        c = json.loads((PILOT / "closure76.json").read_text(encoding="utf-8"))
        label = {"branch": ("branch", "d1f2c329"), "main@5c6c7516": ("main", "5c6c7516")}
        from_closure = {(*label[k.split(":", 1)[0]], k.split(":", 1)[1]): (v["sha256"], v["bytes"])
                        for k, v in c["files"].items()}
        self.assertTrue(all(v["sha256"] == v["blob_sha256"] for v in c["files"].values()))
        group = {(e["source"], e["rev"], e["path"]): (e["sha256"], e["bytes"]) for e in f["entries"]
                 if e["group"] == "closure76"}
        self.assertEqual(from_closure, group)
        self.assertTrue(all(isinstance(v, list) for v in c["roots"].values()))     # no root failed
        self.assertTrue(all(e["same_at_6e51a94"] for e in f["entries"]
                            if e["group"] == "closure76" and e["source"] == "branch"))
        for name, frozen in MANIFESTS.items():                                     # sums cited in PILOT76.md, sec. 7
            self.assertEqual(sha((PILOT / name).read_bytes()), frozen, name)
        branch = sorted(k.split(":", 1)[1] for k in c["files"] if k.startswith("branch:"))
        live = c["roots"]["main@5c6c7516:" + LIVE96]
        self.assertEqual((PILOT / "manifest76_branch.txt").read_text(encoding="utf-8"),
                         "".join(f"{c['files']['branch:' + p]['sha256']}  {p}\n" for p in branch))
        self.assertEqual((PILOT / "manifest76_live96.txt").read_text(encoding="utf-8"),
                         "".join(f"{c['files']['main@5c6c7516:' + p]['sha256']}  {p}\n" for p in live))
        self.assertEqual(sum(p.endswith(".md") for p in live), 5)

    def test_freeze76_md_shows_the_sums_of_freeze76_json(self):
        """FREEZE76.md is not an entry: its table of section 2 must carry list_sha256 and every group sum."""
        f = freeze()
        text = (PILOT / "FREEZE76.md").read_text(encoding="utf-8")
        self.assertEqual(len(f["groups"]), 6)
        for g, v in f["groups"].items():
            self.assertRegex(text, r"\| \S+ `" + re.escape(g) + r"` \| [^|\n]+ \| " + str(v["files"]) + r" \| `"
                             + v["list_sha256"] + r"` \|", g)
        self.assertIn(f"**{f['files']}** | **`{f['list_sha256']}`**", text)

    def test_section_7_of_freeze76_md_is_not_yet_frozen(self):
        """The items of FREEZE76.md, section 7, and not_yet_frozen of freeze76.json are the same, word for word."""
        text = (PILOT / "FREEZE76.md").read_text(encoding="utf-8")
        section = text.split("\n## 7. ", 1)[1].split("\n## ", 1)[0]
        items = []
        for line in section.splitlines():
            m = re.match(r"^(\d+)\. (.*)$", line)
            if m:
                self.assertEqual(int(m.group(1)), len(items) + 1)
                items.append(m.group(2))
            elif items and line.startswith("   ") and line.strip():
                items[-1] += " " + line.strip()
            elif items and line.strip():
                break
        self.assertGreaterEqual(len(items), 7)
        self.assertEqual([i.rstrip(";.") for i in items], freeze()["not_yet_frozen"])

    def test_branch_entries_at_6e51a94_by_git(self):
        """same_at_6e51a94 and sha256_at_6e51a94 of the entries of d1f2c329 against the git blobs of 6e51a94."""
        entries = [e for e in freeze()["entries"] if e["source"] == "branch" and e["rev"] == "d1f2c329"]
        self.assertEqual(len(entries), 40)
        if git(REPO_ROOT, ["cat-file", "-e", BRANCH_6E + "^{commit}"]) is None:
            self.skipTest("git cannot read commit 6e51a94 in this checkout; a skip is not a pass")
        out = git(REPO_ROOT, ["cat-file", "--batch"],
                  "".join(f"{BRANCH_6E}:{e['path']}\n" for e in entries).encode("utf-8"))
        if out is None:
            self.skipTest("git cannot read the blobs of 6e51a94 in this checkout; a skip is not a pass")
        pos = 0
        for e in entries:
            end = out.index(b"\n", pos)
            header = out[pos:end]
            pos = end + 1
            if header.endswith(b" missing"):
                old = None
            else:
                fields = header.split()
                self.assertEqual(fields[1:2], [b"blob"], e["path"])
                size = int(fields[2])
                old = out[pos:pos + size]
                pos += size + 1
            same = old is not None and sha(old) == e["sha256"]
            self.assertEqual(e["same_at_6e51a94"], same, e["path"])
            if same:
                self.assertNotIn("sha256_at_6e51a94", e, e["path"])
            else:
                self.assertEqual(e["sha256_at_6e51a94"], None if old is None else sha(old), e["path"])
        self.assertEqual(pos, len(out))
        self.assertEqual(sum(not e["same_at_6e51a94"] for e in entries), 5)

    def test_chain_rules_are_the_listed_ones(self):
        rules = {e["path"]: e for e in freeze()["entries"] if e["group"] == "codex_chain_rules"}
        frozen = json.loads((CV_ROOT / "article3/joint/phase_direct.json").read_text(encoding="utf-8"))
        frozen = frozen["frozen_rules"]["files"]
        row = re.compile(r"^\| `([^`]+)` \| [^|]+ \| `([0-9a-f]{64})` \|$")
        table = {m.group(1): m.group(2) for m in (row.match(line.strip()) for line in
                 (CV_ROOT / "article3/NEXT_COMPARISON.md").read_text(encoding="utf-8").splitlines()) if m}
        self.assertEqual(len(frozen), 56)
        self.assertEqual(table, {p: v["sha256_raw"] for p, v in frozen.items()})
        extra = set(rules) - set(frozen)
        self.assertEqual(len(extra), 1)
        status = (CV_ROOT / "article3/NEXT_COMPARISON_STATUS.md").read_text(encoding="utf-8")
        for p, e in rules.items():
            self.assertEqual(e["rev"], "c10df67")
            if p in frozen:
                self.assertEqual((e["sha256"], e["bytes"]), (frozen[p]["sha256_raw"], frozen[p]["bytes"]), p)
            else:
                self.assertIn(e["sha256"], status)
                self.assertIn(p.split("/")[-2] + "/" + p.split("/")[-1], status)


class MainEntries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.root, cls.head = main_root(), None
        if cls.root is not None:
            head = git(cls.root, ["rev-parse", "HEAD"])
            cls.head = head.decode("ascii", "replace").strip() if head else None

    def setUp(self):
        if self.root is None:
            self.skipTest(SKIP_MAIN)

    def checkout_at_5c(self):
        if self.head is not None and self.head != MAIN_5C:
            self.skipTest(f"CV_MAIN_ROOT is at {self.head[:8]}, the entries describe main 5c6c7516; "
                          "a skip is not a pass")

    def test_entries_of_5c6c7516(self):
        self.checkout_at_5c()
        bad = []
        for e in freeze()["entries"]:
            if e["source"] == "main" and e["rev"] == "5c6c7516":
                p = self.root / e["path"]
                raw = p.read_bytes() if p.is_file() else None
                if raw is None or sha(raw) != e["sha256"] or len(raw) != e["bytes"]:
                    bad.append(e["path"])
        self.assertEqual(bad, [])

    def test_chain_rules_in_the_checkout_of_5c6c7516(self):
        self.checkout_at_5c()
        bad, changed = [], 0
        for e in freeze()["entries"]:
            if e["rev"] != "c10df67":
                continue
            p = self.root / e["path"]
            now = sha(p.read_bytes()) if p.is_file() else None
            expected = e["sha256"] if e["same_at_5c6c7516"] else e["sha256_at_5c6c7516"]
            changed += not e["same_at_5c6c7516"]
            if now != expected:
                bad.append(e["path"])
        self.assertEqual(bad, [])
        self.assertEqual(changed, 5)

    def test_chain_rules_at_c10df67_by_git(self):
        rules = [e for e in freeze()["entries"] if e["rev"] == "c10df67"]
        out = git(self.root, ["cat-file", "--batch"],
                  "".join(f"c10df67:{e['path']}\n" for e in rules).encode("utf-8"))
        if out is None:
            self.skipTest("git cannot read the blobs of c10df67 in CV_MAIN_ROOT; a skip is not a pass")
        pos = 0
        for e in rules:
            end = out.index(b"\n", pos)
            header = out[pos:end].split()
            self.assertEqual(header[1:2], [b"blob"], e["path"])
            size = int(header[2])
            body = out[end + 1:end + 1 + size]
            pos = end + 1 + size + 1
            self.assertEqual((sha(body), size), (e["sha256"], e["bytes"]), e["path"])
        self.assertEqual(pos, len(out))


class PlanPrograms(unittest.TestCase):
    def run_copy(self, script: Path, cwd: Path):
        r = subprocess.run([sys.executable, "-X", "utf8", "-B", "-I", str(script)], cwd=str(cwd),
                           capture_output=True, timeout=600)
        self.assertEqual(r.returncode, 0, r.stderr.decode("utf-8", "replace")[-2000:])

    def test_zeros76_r4_reproduced_from_the_stored_enumeration(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            for n in ("zeros76_r4.py", "enum76_r3_result.json"):
                shutil.copyfile(PILOT / n, d / n)
            self.run_copy(d / "zeros76_r4.py", d)
            self.assertEqual((d / "zeros76_r4_result.json").read_bytes(),
                             (PILOT / "zeros76_r4_result.json").read_bytes())
        z = json.loads((PILOT / "zeros76_r4_result.json").read_text(encoding="utf-8"))
        self.assertEqual({k: len(v) for k, v in z["summary"].items()},
                         {"zero_by_construction": 27, "zero_only_with_correct_label": 3,
                          "difference_with_correct_label": 6})

    def test_enum76_r3_reproduced_with_the_frozen_decide(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "stand").mkdir()
            (d / "pilot76").mkdir()
            for n in ("loop_v35.py", "stand_common_v3.py"):
                shutil.copyfile(STAND / n, d / "stand" / n)
            shutil.copyfile(PILOT / "enum76_r3.py", d / "pilot76" / "enum76_r3.py")
            self.run_copy(d / "pilot76" / "enum76_r3.py", d)
            self.assertEqual((d / "pilot76" / "enum76_r3_result.json").read_bytes(),
                             (PILOT / "enum76_r3_result.json").read_bytes())
        res = json.loads((PILOT / "enum76_r3_result.json").read_text(encoding="utf-8"))
        loop = next(e for e in freeze()["entries"] if e["path"].endswith("common/stand/loop_v35.py"))
        self.assertEqual(res["program"]["sha256"], loop["sha256"])


class Hygiene76(unittest.TestCase):
    def test_no_machine_path_marks_and_no_bytecode(self):
        files = [p for p in PILOT.rglob("*") if p.is_file()] + [Path(__file__)]
        self.assertGreaterEqual(len(files), 13)
        for p in files:
            text = p.read_bytes().decode("utf-8")
            for m in MARKS:
                self.assertNotIn(m, text, p.name)
        self.assertEqual([p for p in PILOT.rglob("__pycache__")], [])
        self.assertFalse((TESTS / "__pycache__" / "test_pilot76.cpython-312.pyc").exists())


if __name__ == "__main__":
    unittest.main()
