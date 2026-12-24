#!/usr/bin/env python3
"""Tests of inventory66.py.

Unit tests build a tiny temporary git repository (skipped with a message if git is absent).
The stored-data test runs only when the environment variable INVENTORY66_REPO names a copy of
the project repository; it recomputes the inventory and compares it with inventory66.json.
Standard library only.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from contextlib import redirect_stdout
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("inventory66", HERE / "inventory66.py")
inv66 = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(inv66)

HAVE_GIT = shutil.which("git") is not None
REAL_REPO = os.environ.get("INVENTORY66_REPO")


def _rm(func, path, _exc):
    os.chmod(path, stat.S_IWRITE)
    func(path)


class TinyRepo:
    """A -> B -> M -> C -> D, and a side commit S on A.

    A holds the lab (the referenced revision), B the executed code, C the archive. D (later
    revision of the branch) and S (a "main" outside the history of C) belong to the context only."""

    def __init__(self, root: Path):
        self.root = root
        self.dir = root / "repo"
        self.dir.mkdir()
        empty = root / "empty.gitconfig"
        empty.write_text("", encoding="utf-8")
        self.env = dict(os.environ)
        for k in [k for k in self.env if k.startswith("GIT_")]:
            del self.env[k]
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=str(empty),
                        GIT_AUTHOR_NAME="Test Author", GIT_AUTHOR_EMAIL="a@example.invalid",
                        GIT_COMMITTER_NAME="Test Committer", GIT_COMMITTER_EMAIL="c@example.invalid")
        self.git("init", "-q")
        self.git("config", "core.autocrlf", "false")
        self.n = 0
        self.write("lab/plan.py", b"print('plan')\n")
        self.write("lab/protocol.json", b'{"p": 1}\n')
        self.write("lab/sub/other.txt", b"other\n")
        self.A = self.commit("Freeze the plan")
        self.git("branch", "plan-only")
        self.write("art/exec.py", b"print('exec')\n")
        self.write("art/README.md", b"readme v1\n")
        self.write(".github/workflows/a1-main.yml", b"name: a1\n")
        self.write(".github/workflows/other.yml", b"name: other\n")
        self.B = self.commit("Add the executor\n\nbody line")
        self.write("art/README.md", b"readme v2\n")
        self.M = self.commit("Change the readme")
        files = {p: hashlib.sha256((self.dir / p).read_bytes()).hexdigest()
                 for p in ("art/exec.py", "lab/plan.py")}
        snap = {"files": files,
                "combined_sha256": hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest(),
                "git_commit_env": self.B}
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("source_snapshot.json", json.dumps(snap))
            z.writestr("main/a.txt", "a")
        self.zip_bytes = buf.getvalue()
        self.write("art/evidence/ev.zip", self.zip_bytes)
        self.C = self.commit("Add the archive")
        self.write("note.txt", b"later\n")
        self.D = self.commit("Later revision")
        # A side commit outside the history of C, made without touching the working tree.
        self.env["GIT_AUTHOR_DATE"] = self.env["GIT_COMMITTER_DATE"] = "1700009999 +0300"
        self.S = self.git("commit-tree", self.A + "^{tree}", "-p", self.A, "-m", "Side main")
        self.git("branch", "side", self.S)

    def git(self, *args) -> str:
        p = subprocess.run(["git", "-C", str(self.dir), *args], capture_output=True, env=self.env)
        if p.returncode != 0:
            raise RuntimeError(p.stderr.decode("utf-8", "replace"))
        return p.stdout.decode("utf-8").strip()

    def write(self, rel: str, data: bytes):
        p = self.dir / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data)

    def commit(self, msg: str) -> str:
        self.n += 1
        date = "%d +0300" % (1700000000 + 60 * self.n)
        self.env["GIT_AUTHOR_DATE"] = self.env["GIT_COMMITTER_DATE"] = date
        self.git("add", "-A")
        self.git("commit", "-q", "-m", msg)
        return self.git("rev-parse", "HEAD")

    def spec(self, **over) -> dict:
        s = {
            "name": "tiny",
            "primary": [{"sha": self.C, "role": "archive"}, {"sha": self.B, "role": "executed"}],
            "referenced": [{"sha": self.A, "role": "plan"}],
            "ancestor": self.B, "descendant": self.C,
            "listed_trees": ["art"],
            "listed_globs": [[".github/workflows", "a1-*.yml"]],
            "lab": {"path": "lab", "revisions": [self.A, self.B, self.C],
                    "listed_files": ["plan.py", "protocol.json"]},
            "archive": {"path": "art/evidence/ev.zip", "at": self.C,
                        "expected_sha256": hashlib.sha256(self.zip_bytes).hexdigest(),
                        "expected_size": len(self.zip_bytes),
                        "snapshot_member": "source_snapshot.json", "snapshot_against": self.B},
            "context": {"archive_later": [self.D],
                        "archive_informational": [{"sha": self.S, "role": "main"}]},
            "links": ["https://example.invalid/r/tree/%s/art/evidence" % self.C,
                      "https://example.invalid/r/tree/%s/lab" % self.A],
        }
        s.update(over)
        return s


def run_main(args, env):
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = inv66.main(args, env=env)
    return rc, buf.getvalue()


@unittest.skipUnless(HAVE_GIT, "git is not installed: the tests with a temporary repository are skipped")
class TinyRepoTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="inv66t-"))
        self.r = TinyRepo(self.tmp)
        self.env = self.r.env

    def tearDown(self):
        shutil.rmtree(self.tmp, onerror=_rm)

    def build(self, **over):
        return inv66.build(self.r.dir, self.r.spec(**over), env=self.env)

    def write_spec(self, **over) -> Path:
        p = self.tmp / "spec.json"
        p.write_text(json.dumps(self.r.spec(**over)), encoding="utf-8")
        return p

    def test_all_checks_pass_and_values(self):
        inv = self.build()
        c = inv["checks"]
        self.assertTrue(c["all_checks_pass"], c)
        self.assertEqual(c["git_object_hash_failures"], 0)
        self.assertGreater(inv["context"]["git_objects_rehashed"]["core"], 10)
        anc = inv["ancestry"]
        self.assertTrue(anc["is_ancestor"])
        self.assertEqual([x["sha"] for x in anc["commits_after_ancestor"]], [self.r.M, self.r.C])
        self.assertEqual(anc["strictly_between"], 1)
        self.assertEqual(anc["commits_after_ancestor"][0]["subject"], "Change the readme")
        rev_b = [x for x in inv["revisions"] if x["sha"] == self.r.B][0]
        self.assertEqual(rev_b["subject"], "Add the executor")
        self.assertEqual(rev_b["author"]["name"], "Test Author")
        self.assertEqual(rev_b["committer"]["name"], "Test Committer")
        self.assertEqual(rev_b["author"]["git_date"], "1700000120 +0300")
        self.assertEqual(rev_b["tree"], self.r.git("rev-parse", self.r.B + "^{tree}"))
        self.assertNotIn("example.invalid", json.dumps(inv["revisions"]))  # e-mail not copied
        files = inv["files_by_revision"][self.r.C]["trees"]["art"]["files"]
        self.assertEqual([f["path"] for f in files],
                         ["art/README.md", "art/evidence/ev.zip", "art/exec.py"])
        for f in files:
            data = (self.r.dir / f["path"]).read_bytes()
            self.assertEqual(f["sha256"], hashlib.sha256(data).hexdigest())
            self.assertEqual(f["size"], len(data))
            self.assertEqual(f["blob"], self.r.git("hash-object", f["path"]))
        globs = inv["files_by_revision"][self.r.B]["globs"][".github/workflows/a1-*.yml"]
        self.assertEqual([g["path"] for g in globs], [".github/workflows/a1-main.yml"])
        d = inv["file_diff"]
        self.assertEqual(d["changed"], ["art/README.md"])
        self.assertEqual(d["only_in_second"], ["art/evidence/ev.zip"])
        self.assertEqual(d["same"], 2)
        self.assertEqual(d["same_by_set"], {"art": 1, ".github/workflows/a1-*.yml": 1})
        self.assertEqual(inv["ancestry"]["referenced_ancestry"],
                         [{"sha": self.r.A, "is_ancestor_of": self.r.B, "result": True}])
        # listed: 3 art + 1 workflow + 2 lab at C; 2 + 1 + 2 at B. Whole trees: 8 and 7 files.
        self.assertEqual(inv["verify_dir_scope"],
                         {self.r.C: {"listed_files_checked": 6, "revision_tree_files": 8},
                          self.r.B: {"listed_files_checked": 5, "revision_tree_files": 7}})
        a = inv["archive"]
        self.assertTrue(a["sha256_ok"] and a["size_ok"] and not a["copy_made"])
        ctx = inv["context"]
        self.assertTrue(ctx["archive_at_later_revisions"][0]["same_blob"])
        self.assertIsNone(ctx["archive_informational"][0]["archive_blob"])
        self.assertTrue(ctx["archive_informational"][0]["present_commit"])
        self.assertTrue(ctx["checks"]["context_checks_pass"])
        r = ctx["git_objects_rehashed"]
        self.assertGreater(r["total"], r["core"])
        self.assertEqual(a["zip"]["members"], 2)
        s = a["source_snapshot"]
        self.assertEqual((s["files_matched"], s["files_total"]), (2, 2))
        self.assertTrue(s["combined_matches"] and s["git_commit_env_matches"])
        lab = inv["lab_directory"]
        self.assertTrue(lab["same_tree_at_all_revisions"])
        self.assertEqual(lab["revisions"][0]["file_count"], 3)
        self.assertTrue(all(x["exists_in_local_copy"] for x in inv["links"]))

    def test_cli_write_then_check_byte_for_byte(self):
        out = self.tmp / "inv.json"
        spec = self.write_spec()
        rc, _ = run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec)], self.env)
        self.assertEqual(rc, 0)
        first = out.read_bytes()
        rc, msg = run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec), "--check"], self.env)
        self.assertEqual(rc, 0, msg)
        self.assertEqual(out.read_bytes(), first)  # --check does not rewrite
        out.write_bytes(first[:-1] + b" \n")  # one extra byte, same JSON content
        rc, msg = run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec), "--check"], self.env)
        self.assertEqual(rc, 1, msg)

    def test_check_immutable_only_ignores_new_branches(self):
        out = self.tmp / "inv.json"
        spec = self.write_spec()
        self.assertEqual(run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec)], self.env)[0], 0)
        self.r.git("branch", "new-branch", self.r.C)
        self.r.git("update-ref", "refs/remotes/origin/keep", self.r.C)
        rc, msg = run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec), "--check"], self.env)
        self.assertEqual(rc, 1)
        self.assertIn("context", msg)
        rc, msg = run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec), "--check",
                            "--immutable-only"], self.env)
        self.assertEqual(rc, 0, msg)

    def test_remote_tracking_refs_reported(self):
        self.r.git("update-ref", "refs/remotes/origin/work", self.r.D)
        self.r.git("update-ref", "refs/remotes/origin/exec", self.r.B)
        self.r.git("symbolic-ref", "refs/remotes/origin/HEAD", "refs/remotes/origin/work")
        inv = self.build()
        refs_c = [x["ref"] for x in inv["context"]["local_copy"]["contains"][self.r.C]["remote_tracking"]]
        refs_b = [x["ref"] for x in inv["context"]["local_copy"]["contains"][self.r.B]["remote_tracking"]]
        self.assertEqual(refs_c, ["refs/remotes/origin/work"])
        self.assertEqual(refs_b, ["refs/remotes/origin/exec", "refs/remotes/origin/work"])

    def test_reversed_ancestry_fails(self):
        inv = self.build(ancestor=self.r.C, descendant=self.r.B)
        self.assertFalse(inv["ancestry"]["is_ancestor"])
        self.assertFalse(inv["checks"]["ancestry_ok"])
        self.assertFalse(inv["checks"]["all_checks_pass"])

    def test_wrong_expected_archive_checksum_fails(self):
        spec = self.r.spec()
        spec["archive"]["expected_sha256"] = "0" * 64
        inv = inv66.build(self.r.dir, spec, env=self.env)
        self.assertFalse(inv["archive"]["sha256_ok"])
        self.assertTrue(inv["archive"]["size_ok"])
        self.assertFalse(inv["checks"]["all_checks_pass"])

    def test_snapshot_against_wrong_revision_fails(self):
        spec = self.r.spec()
        spec["archive"]["snapshot_against"] = self.r.A  # art/exec.py does not exist there
        spec["referenced"] = [{"sha": self.r.A, "role": "plan"}]
        inv = inv66.build(self.r.dir, spec, env=self.env)
        s = inv["archive"]["source_snapshot"]
        self.assertEqual((s["files_matched"], s["files_total"]), (1, 2))
        self.assertFalse(s["git_commit_env_matches"])
        self.assertFalse(inv["checks"]["source_snapshot_ok"])

    def test_missing_link_path_fails(self):
        inv = self.build(links=["https://example.invalid/r/tree/%s/no/such/dir" % self.r.C])
        self.assertFalse(inv["links"][0]["exists_in_local_copy"])
        self.assertFalse(inv["checks"]["links_exist_in_local_copy"])

    def test_later_revision_without_archive_is_context_only(self):
        spec = self.r.spec()
        spec["context"]["archive_later"] = [self.r.D, self.r.M]
        inv = inv66.build(self.r.dir, spec, env=self.env)
        ctx = inv["context"]
        self.assertEqual([x["same_blob"] for x in ctx["archive_at_later_revisions"]], [True, False])
        self.assertFalse(ctx["checks"]["context_checks_pass"])
        self.assertTrue(inv["checks"]["all_checks_pass"])  # the core does not depend on later revisions

    def test_core_holds_no_context_revisions(self):
        core = inv66.dumps(inv66.immutable(self.build())).decode("utf-8")
        for sha in (self.r.D, self.r.S):
            self.assertNotIn(sha, core)

    def _write_inventory(self):
        out = self.tmp / "inv.json"
        spec = self.write_spec()
        self.assertEqual(run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec)], self.env)[0], 0)
        return out, spec

    def test_copy_with_only_the_two_revisions_gives_code_0(self):
        out, spec = self._write_inventory()
        # A bundle with one ref at C: C and its history (B, and A that B descends from), without D and S.
        self.r.git("branch", "archive-only", self.r.C)
        bundle = self.tmp / "c.bundle"
        self.r.git("bundle", "create", str(bundle), "archive-only")
        listed = self.r.git("bundle", "list-heads", str(bundle))
        self.assertEqual(listed.split()[0], self.r.C)
        rc, msg = run_main(["--out", str(out), "--spec", str(spec), "--verify-bundle", str(bundle)], self.env)
        res = json.loads(msg)
        self.assertEqual(rc, 0, msg)
        self.assertEqual(res["differing_sections"], [])
        self.assertTrue(res["all_checks_pass"])
        self.assertFalse(res["context_checks_pass"])  # D is not in the bundle: context only
        # The same copy as a clone: the core check gives 0, the full check names the context.
        clone = self.tmp / "clone.git"
        subprocess.run(["git", "clone", "--bare", "--quiet", str(bundle), str(clone)], check=True,
                       capture_output=True, env=self.env)
        self.assertNotEqual(subprocess.run(["git", "-C", str(clone), "cat-file", "-e", self.r.D],
                                           capture_output=True, env=self.env).returncode, 0)
        for flag in ("--immutable-only", "--core"):
            rc, msg = run_main([str(clone), "--out", str(out), "--spec", str(spec), "--check", flag], self.env)
            self.assertEqual(rc, 0, msg)
        rc, msg = run_main([str(clone), "--out", str(out), "--spec", str(spec), "--check"], self.env)
        self.assertEqual(rc, 1, msg)
        self.assertIn("context", msg)
        self.assertNotIn("archive", msg)

    def test_changed_stored_value_is_detected(self):
        out, spec = self._write_inventory()
        original = out.read_bytes()
        base = [str(self.r.dir), "--out", str(out), "--spec", str(spec), "--check"]
        inv = json.loads(original.decode("utf-8"))
        inv["archive"]["sha256"] = "0" * 64  # a core value
        out.write_bytes(inv66.dumps(inv))
        rc, msg = run_main(base + ["--immutable-only"], self.env)
        self.assertEqual(rc, 1, msg)
        self.assertIn("archive", msg)
        self.assertEqual(run_main(base, self.env)[0], 1)
        inv = json.loads(original.decode("utf-8"))
        inv["context"]["local_copy"]["contains"][self.r.C]["tags"].append(
            {"ref": "refs/tags/x", "points_to": "0" * 40})  # a context value
        out.write_bytes(inv66.dumps(inv))
        rc, msg = run_main(base + ["--immutable-only"], self.env)
        self.assertEqual(rc, 0, msg)
        rc, msg = run_main(base, self.env)
        self.assertEqual(rc, 1, msg)
        self.assertIn("context", msg)

    def test_pinned_inventory_sha256(self):
        out, spec = self._write_inventory()
        good = hashlib.sha256(out.read_bytes()).hexdigest()
        args = ["--out", str(out), "--verify-dir", str(self.r.dir), "--rev", self.r.C]
        self.assertEqual(run_main(args + ["--inventory-sha256", good], self.env)[0], 0)
        rc, msg = run_main(args + ["--inventory-sha256", "0" * 64], self.env)
        self.assertEqual(rc, 1)
        self.assertIn("pinned", msg)

    def test_verify_dir(self):
        out = self.tmp / "inv.json"
        spec = self.write_spec()
        self.assertEqual(run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec)], self.env)[0], 0)
        # The working tree is at D; art/ and the workflows are the same as at C.
        rc, msg = run_main(["--out", str(out), "--verify-dir", str(self.r.dir), "--rev", self.r.C[:7]], self.env)
        self.assertEqual(rc, 0, msg)
        res = json.loads(msg)
        # 3 files of art/, 1 workflow, 2 listed lab files; the whole tree of C has 8
        self.assertEqual((res["match"], res["checked"]), (6, 6))
        self.assertEqual(res["revision_tree_files"], 8)
        (self.r.dir / "art/extra.txt").write_bytes(b"x")
        res = json.loads(run_main(["--out", str(out), "--verify-dir", str(self.r.dir), "--rev", self.r.C], self.env)[1])
        self.assertTrue(res["ok"])
        self.assertEqual(res["extra_not_in_inventory"], ["art/extra.txt"])
        (self.r.dir / "art/exec.py").write_bytes(b"print('exec')\r\n")  # a line-ending change is a difference
        (self.r.dir / "art/README.md").unlink()
        rc, msg = run_main(["--out", str(out), "--verify-dir", str(self.r.dir), "--rev", self.r.C], self.env)
        res = json.loads(msg)
        self.assertEqual(rc, 1)
        self.assertEqual(res["differs"], ["art/exec.py"])
        self.assertEqual(res["missing"], ["art/README.md"])

    def test_verify_bundle(self):
        out = self.tmp / "inv.json"
        spec = self.write_spec()
        self.assertEqual(run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec)], self.env)[0], 0)
        full = self.tmp / "all.bundle"
        self.r.git("bundle", "create", str(full), "--all")
        rc, msg = run_main(["--out", str(out), "--spec", str(spec), "--verify-bundle", str(full)], self.env)
        self.assertEqual(rc, 0, msg)
        part = self.tmp / "plan.bundle"
        self.r.git("bundle", "create", str(part), "plan-only")
        rc, msg = run_main(["--out", str(out), "--spec", str(spec), "--verify-bundle", str(part)], self.env)
        self.assertEqual(rc, 1, msg)
        self.assertIn("revisions", json.loads(msg)["differing_sections"])

    def test_corrupted_object_is_detected(self):
        # Replace the loose object of art/exec.py by an object with other content.
        oid = self.r.git("rev-parse", self.r.C + ":art/exec.py")
        path = self.r.dir / ".git" / "objects" / oid[:2] / oid[2:]
        self.assertTrue(path.is_file())
        os.chmod(path, stat.S_IWRITE | stat.S_IREAD)
        path.write_bytes(zlib.compress(b"blob 14\0print('EXEC')\n"))
        try:
            inv = self.build()
        except inv66.GitError:
            return  # git itself refused the object: also a detection
        self.assertFalse(inv["checks"]["all_checks_pass"])
        self.assertGreater(inv["checks"]["git_object_hash_failures"], 0)
        self.assertIn(oid, inv["git_object_hash_failure_ids"])

    def test_not_a_repository(self):
        rc, _ = run_main([str(self.tmp / "nothing"), "--out", str(self.tmp / "x.json")], self.env)
        self.assertEqual(rc, 2)
        self.assertFalse((self.tmp / "x.json").exists())

    def test_no_files_written_besides_output(self):
        before = sorted(p.relative_to(self.tmp).as_posix() for p in self.tmp.rglob("*"))
        out = self.tmp / "inv.json"
        spec = self.write_spec()
        run_main([str(self.r.dir), "--out", str(out), "--spec", str(spec)], self.env)
        after = sorted(p.relative_to(self.tmp).as_posix() for p in self.tmp.rglob("*"))
        self.assertEqual(sorted(set(after) - set(before)), ["inv.json", "spec.json"])


class ParseTests(unittest.TestCase):
    def test_parse_commit_with_signature_and_two_line_subject(self):
        raw = (b"tree " + b"a" * 40 + b"\nparent " + b"b" * 40 + b"\nparent " + b"c" * 40 +
               b"\nauthor Ann Lee <ann@example.invalid> 1798041508 +0300"
               b"\ncommitter Bob <bob@example.invalid> 1798041509 -0130"
               b"\ngpgsig -----BEGIN PGP SIGNATURE-----\n line\n -----END PGP SIGNATURE-----"
               b"\n\nFirst line\nsecond line\n\nBody\n")
        c = inv66.parse_commit(raw)
        self.assertEqual(c["tree"], "a" * 40)
        self.assertEqual(c["parents"], ["b" * 40, "c" * 40])
        self.assertEqual(c["subject"], "First line second line")
        self.assertEqual(c["author"], {"name": "Ann Lee", "git_date": "1798041508 +0300",
                                       "iso": "2026-12-23T18:58:28+03:00"})
        self.assertEqual(c["committer"]["iso"], "2026-12-23T14:28:29-01:30")

    def test_git_blob_id(self):
        # Known value: git hash-object of an empty file.
        self.assertEqual(inv66.git_blob_id(b""), "e69de29bb2d1d6434b8b29ae775ad8c2e48c5391")

    def test_inventory66_md_pins_the_stored_json(self):
        md, js = HERE / "INVENTORY66.md", HERE / "inventory66.json"
        if not (md.is_file() and js.is_file()):
            self.skipTest("INVENTORY66.md or inventory66.json is absent")
        text = md.read_text(encoding="utf-8")
        marker = "SHA-256 файла `inventory66.json`: "
        self.assertIn(marker, text)
        pinned = text.split(marker, 1)[1][:64]
        self.assertEqual(pinned, hashlib.sha256(js.read_bytes()).hexdigest())

    def test_stored_core_holds_no_later_revisions(self):
        js = HERE / "inventory66.json"
        if not js.is_file():
            self.skipTest("inventory66.json is absent")
        stored = json.loads(js.read_text(encoding="utf-8"))
        core = inv66.dumps(inv66.immutable(stored)).decode("utf-8")
        ctx = inv66.DEFAULT_SPEC["context"]
        for sha in ctx["archive_later"] + [x["sha"] for x in ctx["archive_informational"]]:
            self.assertNotIn(sha, core)
            self.assertIn(sha, json.dumps(stored["context"]))
        self.assertNotIn("local_copy", stored)
        self.assertIn("local_copy", stored["context"])

    def test_branch_files_have_no_machine_marks(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude"]
        for name in ("INVENTORY66.md", "inventory66.py", "inventory66.json", "test_inventory66.py"):
            p = HERE / name
            if not p.is_file():
                continue
            text = p.read_text(encoding="utf-8")
            for m in marks:
                self.assertNotIn(m, text, "%s contains a machine mark" % name)


@unittest.skipUnless(REAL_REPO, "INVENTORY66_REPO is not set: the stored-data check is skipped")
class StoredDataTests(unittest.TestCase):
    """Recompute the inventory on a copy of the project repository and compare."""

    @classmethod
    def setUpClass(cls):
        if not HAVE_GIT:
            raise unittest.SkipTest("git is not installed")
        cls.inv = inv66.build(REAL_REPO)
        cls.stored = json.loads((HERE / "inventory66.json").read_text(encoding="utf-8"))

    def test_immutable_sections_identical(self):
        self.assertEqual(inv66.differing_sections(inv66.immutable(self.inv), inv66.immutable(self.stored)), [])
        self.assertEqual(inv66.dumps(inv66.immutable(self.inv)), inv66.dumps(inv66.immutable(self.stored)))

    def test_key_values(self):
        c = self.inv["checks"]
        self.assertTrue(c["all_checks_pass"], c)
        a = self.inv["archive"]
        self.assertEqual(a["at"]["blob"], "026315148a7cc32a3579d3552e02d5a6773d9e9a")
        self.assertEqual(a["size"], 8637036)
        self.assertEqual(a["sha256"], "4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255")
        self.assertEqual(a["zip"]["members"], 4496)
        ctx = self.inv["context"]
        self.assertEqual([x["same_blob"] for x in ctx["archive_at_later_revisions"]], [True, True, True])
        self.assertTrue(ctx["checks"]["context_checks_pass"])
        self.assertEqual([x["archive_blob"] for x in ctx["archive_informational"]], [None, None])
        s = a["source_snapshot"]
        self.assertEqual((s["files_matched"], s["files_total"]), (11, 11))
        self.assertEqual(s["combined_sha256_recomputed"],
                         "ad17fb4e6522b19b862a5ac475c878ac91c83dc537f430859e532e4f529b4532")
        anc = self.inv["ancestry"]
        self.assertTrue(anc["is_ancestor"] and anc["linear_first_parent_chain"])
        self.assertEqual(anc["strictly_between"], 5)
        trees = {r["sha"]: r["tree"] for r in self.inv["revisions"]}
        self.assertEqual(trees[inv66.E6990F2], "e0adb55936fe3ac4159b63048b42f1bf491e5673")
        self.assertEqual(trees[inv66.F2063B0], "bbbd302f1321837d0bfb808773e0bdb5c5d67aa0")
        art = {s: f["trees"]["analyses/claude_validation/article1"]["file_count"]
               for s, f in self.inv["files_by_revision"].items()}
        self.assertEqual(art, {inv66.E6990F2: 37, inv66.F2063B0: 32})
        d = self.inv["file_diff"]
        self.assertEqual((d["same"], len(d["changed"]), len(d["only_in_second"])), (30, 4, 5))
        self.assertEqual(d["same_by_set"], {"analyses/claude_validation/article1": 28,
                                            ".github/workflows/claude-a1-*.yml": 2})
        scope = self.inv["verify_dir_scope"]
        self.assertEqual(scope[inv66.E6990F2]["listed_files_checked"], 45)
        self.assertEqual(scope[inv66.F2063B0]["listed_files_checked"], 40)
        self.assertEqual(self.inv["ancestry"]["referenced_ancestry"][0]["result"], True)


if __name__ == "__main__":
    unittest.main(verbosity=2)
