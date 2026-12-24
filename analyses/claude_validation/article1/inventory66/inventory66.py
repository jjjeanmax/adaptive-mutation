#!/usr/bin/env python3
"""Verifiable inventory of two article 1 revisions for long-term storage.

Message 66, item 3: e6990f2 (archive of the main series and the recount programs, the
revision printed in the article 1 PDFs) and f2063b0 (the revision executed by the run
51331828409; an ancestor of e6990f2). The inventory keeps identifiers and checksums, not
bytes: no copy of the archive is made.

Only read commands of git are used: rev-parse, cat-file --batch, merge-base --is-ancestor,
rev-list, for-each-ref. Every git object read is re-hashed ("<type> <size>\\0" + content)
and compared with its identifier, so the chain commit -> tree -> blob is checked, not trusted.

The inventory has two parts.
  core     every top-level section except "context". It is computed only from the objects of
           e6990f2, f2063b0, acddf10 and their ancestors (all three are in the history of e6990f2),
           so any copy that holds e6990f2 with its history gives the same core.
  context  later revisions of the branch, main, remote-tracking refs and tags of the local copy,
           and the count of re-hashed objects. It depends on which other commits and refs the copy
           holds; --immutable-only (alias --core) does not compare it.

Usage
  inventory66.py REPO                      write inventory66.json next to this file
  inventory66.py REPO --check              recompute and compare byte for byte (exit 1 on a difference)
  inventory66.py REPO --check --immutable-only   (or --core)
                                           compare the core only, after a canonical JSON
                                           re-serialisation of both sides
  inventory66.py --verify-dir DIR --rev REV
                                           check a checked-out directory of one revision against the
                                           stored inventory (path, size, SHA-256, git blob id) for the
                                           listed files only; no git needed
  inventory66.py --verify-bundle FILE      clone the bundle into a temporary directory, recompute the
                                           inventory there, compare the core, delete the clone
  --inventory-sha256 HEX                   with any mode: refuse a stored inventory file whose SHA-256
                                           differs from HEX (the value pinned in INVENTORY66.md)

Exit codes: 0 the core checks pass and no difference; 1 a difference or a failed core check;
2 usage or git error. Standard library only.
"""
from __future__ import annotations

import argparse
import datetime as dt
import fnmatch
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

FORMAT = "inventory66/2"
HERE = Path(__file__).resolve().parent
DEFAULT_OUT = HERE / "inventory66.json"
MUTABLE_SECTIONS = ("context",)

E6990F2 = "e6990f2b775cc8463b4349a0dabbd1973ac1c02d"
F2063B0 = "f2063b0676a716f8dd6168b8957c52587aa21da3"
ACDDF10 = "acddf10483b00c85c8d98d0a24ac01d5956b406e"
REPO_URL = "https://github.com/jjjeanmax/adaptive-mutation"
ARCHIVE_PATH = "analyses/claude_validation/article1/evidence/main_51331828409/evidence.zip"

DEFAULT_SPEC = {
    "name": "article1-e6990f2-f2063b0",
    "primary": [
        {"sha": E6990F2, "role": "архив основной серии 51331828409 и программы пересчёта; ревизия, "
                                 "напечатанная в PDF статьи 1"},
        {"sha": F2063B0, "role": "ревизия, исполненная прогоном 51331828409 "
                                 "(ветка ci/claude-a1-main-01); предок e6990f2"},
    ],
    "referenced": [
        {"sha": ACDDF10, "role": "замороженный протокол и план статьи 1; ссылка в PDF статьи 1 "
                                 "(редакция free)"},
    ],
    "ancestor": F2063B0,
    "descendant": E6990F2,
    "listed_trees": ["analyses/claude_validation/article1"],
    "listed_globs": [[".github/workflows", "claude-a1-*.yml"]],
    "lab": {
        "path": "experiments/adaptive-mtd-lab-v01",
        "revisions": [ACDDF10, F2063B0, E6990F2],
        "listed_files": [
            "ARTICLE1_FINAL_PROTOCOL.json",
            "ARTICLE1_FINAL_STAGE.md",
            "article1_final_plan.py",
            "test_article1_final_plan.py",
            "services/gateway/Dockerfile",
            "services/gateway/app.py",
        ],
    },
    "archive": {
        "path": ARCHIVE_PATH,
        "at": E6990F2,
        "expected_sha256": "4f457de2ed605d7a9b6d9cf3b48e46af0390e300c07641d663edf3f98d6cc255",
        "expected_size": 8637036,
        "snapshot_member": "source_snapshot.json",
        "snapshot_against": F2063B0,
    },
    # Not part of the core: depends on which later commits the copy holds.
    "context": {
        "archive_later": [
            "9f168766689e5d7446b7d980b5d9babb8f81ad50",
            "9639bfba28a679539dbd291d424acf008181cd20",
            "0ada88264e022a22628f0f970b7ff14b84f055fd",
        ],
        "archive_informational": [
            {"sha": "727989b751d4934fbc96fce9789ea4da099c1089",
             "role": "ревизия main, на которой сверялось сообщение 66"},
            {"sha": "669de64c80e163b678d504ca92d2cf6ae63800c2",
             "role": "origin/main локальной копии в первой редакции описи (24.12.2026)"},
        ],
    },
    "links": [
        REPO_URL + "/tree/" + E6990F2 + "/analyses/claude_validation/article1/evidence/main_51331828409",
        REPO_URL + "/tree/" + ACDDF10 + "/experiments/adaptive-mtd-lab-v01",
    ],
}


class GitError(RuntimeError):
    pass


# --------------------------------------------------------------------------
# Reading git objects
# --------------------------------------------------------------------------
class Git:
    """Read-only access to one repository; every object read is re-hashed."""

    def __init__(self, repo, env=None):
        self.repo = str(repo)
        self.env = env
        self._batch = None
        self.verified = 0
        self.failures: list[str] = []
        self._blob_cache: dict[str, tuple[int, str]] = {}
        self.run("rev-parse", "--git-dir")  # raises GitError if this is not a repository
        out =self.run("rev-parse", "--show-object-format", check=False).strip()
        self.object_format = out if out in ("sha1", "sha256") else "sha1"
        self.hexlen = 40 if self.object_format == "sha1" else 64

    def _argv(self, args):
        return ["git", "-C", self.repo, "-c", "core.longpaths=true", *args]

    def run(self, *args, check=True) -> str:
        p = subprocess.run(self._argv(args), capture_output=True, env=self.env)
        if check and p.returncode != 0:
            raise GitError("git %s: %s" % (" ".join(args), p.stderr.decode("utf-8", "replace").strip()))
        return p.stdout.decode("utf-8", "replace") if p.returncode == 0 else ""

    def rc(self, *args) -> int:
        return subprocess.run(self._argv(args), capture_output=True, env=self.env).returncode

    def close(self):
        if self._batch is not None:
            self._batch.stdin.close()
            self._batch.stdout.close()
            self._batch.wait()
            self._batch = None

    def read(self, oid: str):
        """Return (type, bytes) or None if the object is missing."""
        if self._batch is None:
            self._batch = subprocess.Popen(self._argv(["cat-file", "--batch"]), stdin=subprocess.PIPE,
                                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=self.env)
        self._batch.stdin.write(oid.encode("ascii") + b"\n")
        self._batch.stdin.flush()
        header = self._batch.stdout.readline().decode("ascii", "replace").strip()
        if header.endswith(" missing") or not header:
            return None
        got, kind, size = header.split(" ")
        size = int(size)
        data = self._batch.stdout.read(size)
        self._batch.stdout.read(1)
        h = hashlib.new(self.object_format)
        h.update(("%s %d\0" % (kind, size)).encode("ascii"))
        h.update(data)
        if h.hexdigest() == oid and got == oid:
            self.verified += 1
        else:
            self.failures.append(oid)
        return kind, data

    def resolve(self, name: str):
        out = self.run("rev-parse", "--verify", "--quiet", name + "^{commit}", check=False).strip()
        return out or None

    def commit(self, sha: str):
        obj = self.read(sha)
        if obj is None or obj[0] != "commit":
            return None
        return parse_commit(obj[1])

    def tree(self, oid: str):
        obj = self.read(oid)
        if obj is None or obj[0] != "tree":
            return None
        return parse_tree(obj[1], self.hexlen // 2)

    def blob_digest(self, oid: str):
        """(size, sha256) of a blob; cached by id. None if missing."""
        if oid in self._blob_cache:
            return self._blob_cache[oid]
        obj = self.read(oid)
        if obj is None or obj[0] != "blob":
            return None
        val = (len(obj[1]), hashlib.sha256(obj[1]).hexdigest())
        self._blob_cache[oid] = val
        return val

    def blob_bytes(self, oid: str):
        obj = self.read(oid)
        if obj is None or obj[0] != "blob":
            return None
        return obj[1]

    def lookup(self, root_tree: str, path: str):
        """(mode, oid) of the entry at path, or None."""
        mode, oid = "40000", root_tree
        for part in [p for p in path.split("/") if p]:
            if mode != "40000":
                return None
            entries = self.tree(oid)
            if entries is None:
                return None
            hit = [e for e in entries if e[1] == part]
            if not hit:
                return None
            mode, _, oid = hit[0]
        return mode, oid

    def walk(self, tree_oid: str, prefix: str):
        """Yield (path, mode, oid) of every non-tree entry below tree_oid."""
        entries = self.tree(tree_oid)
        if entries is None:
            return
        for mode, name, oid in entries:
            path = prefix + "/" + name if prefix else name
            if mode == "40000":
                yield from self.walk(oid, path)
            else:
                yield path, mode, oid


def parse_commit(raw: bytes) -> dict:
    head, _, msg = raw.partition(b"\n\n")
    fields, parents = {}, []
    for line in head.split(b"\n"):
        if line.startswith(b" "):
            continue  # continuation of a multi-line header (gpgsig)
        key, _, val = line.partition(b" ")
        if key == b"parent":
            parents.append(val.decode("ascii"))
        elif key in (b"tree", b"author", b"committer"):
            fields[key.decode()] = val.decode("utf-8", "replace")
    text = msg.decode("utf-8", "replace")
    first_para = text.strip("\n").split("\n\n", 1)[0]
    subject = " ".join(line.strip() for line in first_para.splitlines()).strip()
    return {"tree": fields.get("tree"), "parents": parents,
            "author": parse_person(fields.get("author", "")),
            "committer": parse_person(fields.get("committer", "")),
            "subject": subject,
            "message_sha256": hashlib.sha256(msg).hexdigest()}


def parse_person(val: str) -> dict:
    """Name and date as stored in git; the e-mail address is not copied."""
    try:
        ident, epoch, tz = val.rsplit(" ", 2)
        name = ident.split(" <", 1)[0]
        epoch = int(epoch)
        sign = -1 if tz.startswith("-") else 1
        off = dt.timedelta(hours=int(tz[1:3]), minutes=int(tz[3:5])) * sign
        iso = dt.datetime.fromtimestamp(epoch, dt.timezone(off)).isoformat()
    except (ValueError, IndexError):
        return {"name": None, "git_date": None, "iso": None}
    return {"name": name, "git_date": "%d %s" % (epoch, tz), "iso": iso}


def parse_tree(data: bytes, rawlen: int) -> list:
    out, i = [], 0
    while i < len(data):
        sp = data.index(b" ", i)
        nul = data.index(b"\0", sp)
        mode = data[i:sp].decode("ascii")
        name = data[sp + 1:nul].decode("utf-8", "surrogateescape")
        oid = data[nul + 1:nul + 1 + rawlen].hex()
        i = nul + 1 + rawlen
        out.append((mode, name, oid))
    return out


def git_blob_id(data: bytes, object_format: str = "sha1") -> str:
    h = hashlib.new(object_format)
    h.update(b"blob %d\0" % len(data))
    h.update(data)
    return h.hexdigest()


# --------------------------------------------------------------------------
# Building the inventory
# --------------------------------------------------------------------------
def file_entry(git: Git, path: str, mode: str, oid: str) -> dict:
    if mode == "160000":
        return {"path": path, "mode": mode, "commit": oid}
    dig = git.blob_digest(oid)
    if dig is None:
        return {"path": path, "mode": mode, "blob": oid, "size": None, "sha256": None}
    return {"path": path, "mode": mode, "blob": oid, "size": dig[0], "sha256": dig[1]}


def files_at(git: Git, tree: str, spec: dict) -> dict:
    out = {"trees": {}, "globs": {}}
    for path in spec["listed_trees"]:
        hit = git.lookup(tree, path)
        if hit is None or hit[0] != "40000":
            out["trees"][path] = {"tree": None, "files": []}
            continue
        files = [file_entry(git, p, m, o) for p, m, o in git.walk(hit[1], path)]
        files.sort(key=lambda e: e["path"])
        out["trees"][path] = {"tree": hit[1], "file_count": len(files),
                              "bytes": sum(e.get("size") or 0 for e in files), "files": files}
    for directory, pattern in spec["listed_globs"]:
        key = directory + "/" + pattern
        hit = git.lookup(tree, directory)
        files = []
        if hit is not None and hit[0] == "40000":
            for mode, name, oid in git.tree(hit[1]) or []:
                if mode != "40000" and fnmatch.fnmatchcase(name, pattern):
                    files.append(file_entry(git, directory + "/" + name, mode, oid))
        files.sort(key=lambda e: e["path"])
        out["globs"][key] = files
    return out


def diff_files(a: dict, b: dict) -> dict:
    """Paths of the listed trees and globs: same, changed, only in a, only in b.

    "same" counts all listed sets together; "same_by_set" splits it by listed tree and glob."""
    def flat(x):
        res, where = {}, {}
        for key, t in x["trees"].items():
            for e in t["files"]:
                res[e["path"]] = (e["mode"], e.get("blob") or e.get("commit"))
                where[e["path"]] = key
        for key, files in x["globs"].items():
            for e in files:
                res[e["path"]] = (e["mode"], e.get("blob") or e.get("commit"))
                where[e["path"]] = key
        return res, where
    (fa, wa), (fb, _) = flat(a), flat(b)
    same = [p for p in fa if p in fb and fa[p] == fb[p]]
    by_set = {k: 0 for k in list(a["trees"]) + list(a["globs"])}
    for p in same:
        by_set[wa[p]] += 1
    return {"same": len(same), "same_by_set": by_set,
            "changed": sorted(p for p in fa if p in fb and fa[p] != fb[p]),
            "only_in_first": sorted(p for p in fa if p not in fb),
            "only_in_second": sorted(p for p in fb if p not in fa)}


def tree_file_count(git: Git, tree_oid: str) -> int:
    """Number of non-tree entries in the whole tree (only tree objects are read)."""
    return sum(1 for _ in git.walk(tree_oid, ""))


def commit_record(git: Git, sha: str, role: str) -> dict:
    full = git.resolve(sha)
    c = git.commit(full) if full else None
    if c is None:
        return {"sha": sha, "role": role, "present": False}
    rec = {"sha": full, "role": role, "present": True, "tree": c["tree"], "parents": c["parents"],
           "author": c["author"], "committer": c["committer"], "subject": c["subject"],
           "message_sha256": c["message_sha256"]}
    return rec


def ancestry(git: Git, anc: str, desc: str, referenced=()) -> dict:
    is_anc = git.rc("merge-base", "--is-ancestor", anc, desc) == 0
    ref_rows = [{"sha": r, "is_ancestor_of": anc,
                 "result": git.rc("merge-base", "--is-ancestor", r, anc) == 0} for r in referenced]
    try:
        listed = git.run("rev-list", "--reverse", "--ancestry-path", anc + ".." + desc).split()
    except GitError:
        listed = []
    commits = []
    for sha in listed:
        c = git.commit(sha)
        commits.append({"sha": sha, "parents": c["parents"] if c else None,
                        "subject": c["subject"] if c else None, "is_descendant_endpoint": sha == desc})
    # First-parent chain from the descendant down to the ancestor.
    chain, cur, steps = [], desc, 0
    while cur and cur != anc and steps < 10000:
        c = git.commit(cur)
        if c is None or not c["parents"]:
            chain = None
            break
        chain.append(cur)
        cur, steps = c["parents"][0], steps + 1
    linear = (chain is not None and cur == anc and list(reversed(chain)) == listed
              and all(len(x["parents"] or []) == 1 for x in commits))
    return {"ancestor": anc, "descendant": desc, "is_ancestor": is_anc,
            "commits_after_ancestor": commits,
            "strictly_between": sum(1 for x in commits if not x["is_descendant_endpoint"]),
            "linear_first_parent_chain": linear,
            "referenced_ancestry": ref_rows}


def archive_section(git: Git, spec: dict, trees: dict) -> dict:
    a = spec["archive"]
    sec = {"path": a["path"], "expected_sha256": a["expected_sha256"], "expected_size": a["expected_size"],
           "copy_made": False}
    at_tree = trees.get(a["at"])
    hit = git.lookup(at_tree, a["path"]) if at_tree else None
    blob = hit[1] if hit and hit[0] != "40000" else None
    sec["at"] = {"revision": a["at"], "blob": blob}
    data = git.blob_bytes(blob) if blob else None
    if data is None:
        sec.update(size=None, sha256=None, sha256_ok=False, size_ok=False, zip=None, source_snapshot=None)
    else:
        sec["size"] = len(data)
        sec["sha256"] = hashlib.sha256(data).hexdigest()
        sec["sha256_ok"] = sec["sha256"] == a["expected_sha256"]
        sec["size_ok"] = sec["size"] == a["expected_size"]
        sec["zip"], sec["source_snapshot"] = zip_checks(git, data, a, trees)
    return sec


def context_archive(git: Git, spec: dict, blob) -> tuple:
    """The archive path at later and informational revisions (context, not core)."""
    path = spec["archive"]["path"]
    ctx = spec.get("context", {})
    later = []
    for sha in ctx.get("archive_later", []):
        full = git.resolve(sha)
        c = git.commit(full) if full else None
        h = git.lookup(c["tree"], path) if c else None
        later.append({"revision": full or sha, "present_commit": bool(c),
                      "blob": h[1] if h else None, "same_blob": bool(h) and blob is not None and h[1] == blob})
    info = []
    for item in ctx.get("archive_informational", []):
        full = git.resolve(item["sha"])
        c = git.commit(full) if full else None
        h = git.lookup(c["tree"], path) if c else None
        info.append({"revision": full or item["sha"], "role": item["role"], "present_commit": bool(c),
                     "archive_blob": h[1] if h else None})
    return later, info


def zip_checks(git: Git, data: bytes, a: dict, trees: dict):
    """Read the archive from memory (no file is written): members, CRC, source snapshot."""
    try:
        z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        return {"readable": False}, None
    names = z.namelist()
    bad = z.testzip()
    zinfo = {"readable": True, "members": len(names), "crc_ok": bad is None, "first_bad_member": bad}
    member = a["snapshot_member"]
    cand = [n for n in names if n == member] or [n for n in names if n.endswith("/" + member)]
    if not cand:
        return zinfo, {"performed": False}
    snap = json.loads(z.read(cand[0]).decode("utf-8"))
    files = snap.get("files", {})
    against = a["snapshot_against"]
    tree = trees.get(against)
    rows = []
    for path in sorted(files):
        h = git.lookup(tree, path) if tree else None
        dig = git.blob_digest(h[1]) if h else None
        rows.append({"path": path, "snapshot_sha256": files[path], "blob": h[1] if h else None,
                     "blob_sha256": dig[1] if dig else None, "match": bool(dig) and dig[1] == files[path]})
    combined = hashlib.sha256(json.dumps(files, sort_keys=True).encode("utf-8")).hexdigest()
    res = {"performed": True, "member": cand[0], "against": against,
           "git_commit_env": snap.get("git_commit_env"),
           "git_commit_env_matches": snap.get("git_commit_env") == against,
           "combined_sha256_recorded": snap.get("combined_sha256"),
           "combined_sha256_recomputed": combined,
           "combined_matches": combined == snap.get("combined_sha256"),
           "files_matched": sum(r["match"] for r in rows), "files_total": len(rows), "rows": rows}
    return zinfo, res


def lab_section(git: Git, spec: dict) -> dict:
    lab = spec["lab"]
    out = {"path": lab["path"], "revisions": []}
    for sha in lab["revisions"]:
        full = git.resolve(sha)
        c = git.commit(full) if full else None
        hit = git.lookup(c["tree"], lab["path"]) if c else None
        if hit is None or hit[0] != "40000":
            out["revisions"].append({"revision": full or sha, "tree": None})
            continue
        count = total = 0
        sizes = {}
        for p, m, o in git.walk(hit[1], lab["path"]):
            count += 1
            if m != "160000":
                dig = git.blob_digest(o)
                if dig:
                    total += dig[0]
            sizes[p] = (m, o)
        listed = []
        for rel in lab["listed_files"]:
            p = lab["path"] + "/" + rel
            if p in sizes:
                listed.append(file_entry(git, p, *sizes[p]))
            else:
                listed.append({"path": p, "blob": None})
        out["revisions"].append({"revision": full, "tree": hit[1], "file_count": count, "bytes": total,
                                 "listed_files": listed})
    trees = {r["tree"] for r in out["revisions"]}
    out["same_tree_at_all_revisions"] = len(trees) == 1 and None not in trees
    return out


def links_section(git: Git, spec: dict) -> list:
    out = []
    for url in spec["links"]:
        rest = url.split("/tree/", 1)[1]
        commit, _, path = rest.partition("/")
        full = git.resolve(commit)
        c = git.commit(full) if full else None
        hit = git.lookup(c["tree"], path) if c else None
        out.append({"url": url, "commit": commit, "path": path, "commit_in_local_copy": bool(c),
                    "path_kind": ("tree" if hit and hit[0] == "40000" else "file" if hit else None),
                    "object": hit[1] if hit else None, "exists_in_local_copy": bool(hit)})
    return out


def local_copy_section(git: Git, shas: list) -> dict:
    out = {"note": "Ссылки удалённого отслеживания и метки локальной копии на момент составления. "
                   "Сеть не использовалась; состояние сервера не проверялось.",
           "shallow": git.run("rev-parse", "--is-shallow-repository", check=False).strip() == "true",
           "contains": {}}
    for sha in shas:
        rows = {"remote_tracking": [], "tags": []}
        for ns, key in (("refs/remotes", "remote_tracking"), ("refs/tags", "tags")):
            text = git.run("for-each-ref", "--contains", sha,
                           "--format=%(refname)%09%(objectname)%09%(symref)", ns, check=False)
            for line in text.splitlines():
                ref, obj, sym = (line.split("\t") + ["", "", ""])[:3]
                if sym:
                    continue  # symbolic refs such as origin/HEAD
                rows[key].append({"ref": ref, "points_to": obj})
        out["contains"][sha] = rows
    return out


def build(repo, spec: dict = None, env=None) -> dict:
    spec = spec or DEFAULT_SPEC
    git = Git(repo, env=env)
    try:
        # ---- core: only the primary and referenced revisions and their objects ----
        revs = [commit_record(git, p["sha"], p["role"]) for p in spec["primary"]]
        refs = [commit_record(git, p["sha"], p["role"]) for p in spec.get("referenced", [])]
        trees = {r["sha"]: r["tree"] for r in revs + refs if r.get("present")}
        files = {}
        for r in revs:
            files[r["sha"]] = files_at(git, r["tree"], spec) if r.get("present") else None
        if len(revs) == 2 and all(files[r["sha"]] for r in revs):
            diff = diff_files(files[revs[1]["sha"]], files[revs[0]["sha"]])
            diff["first"], diff["second"] = revs[1]["sha"], revs[0]["sha"]
        else:
            diff = None
        anc = ancestry(git, spec["ancestor"], spec["descendant"],
                       [r["sha"] for r in refs if r.get("present")])
        lab = lab_section(git, spec)
        arch = archive_section(git, spec, trees)
        links = links_section(git, spec)
        snap = arch.get("source_snapshot") or {}
        inv = {
            "format": FORMAT,
            "spec_name": spec["name"],
            "object_format": git.object_format,
            "evidence_kind": "чтение объектов git копии хранилища; архив читается в памяти, копия не создаётся",
            "revisions": revs,
            "referenced_revisions": refs,
            "ancestry": anc,
            "files_by_revision": files,
            "file_diff": diff,
            "lab_directory": lab,
            "archive": arch,
            "links": links,
        }
        inv["verify_dir_scope"] = {
            r["sha"]: {"listed_files_checked": len(verify_dir_expected(inv, r["sha"])),
                       "revision_tree_files": tree_file_count(git, r["tree"])}
            for r in revs if r.get("present")}
        core_failures = sorted(set(git.failures))
        checks = {
            "revisions_present": all(r.get("present") for r in revs + refs),
            "ancestry_ok": anc["is_ancestor"] and anc["linear_first_parent_chain"],
            "git_object_hash_failures": len(core_failures),
            "workflows_present_at_each_revision": all(
                f is not None and all(len(v) > 0 for v in f["globs"].values()) for f in files.values()),
            "archive_sha256_ok": arch["sha256_ok"],
            "archive_size_ok": arch["size_ok"],
            "archive_zip_crc_ok": bool(arch.get("zip") and arch["zip"].get("crc_ok")),
            "source_snapshot_ok": bool(snap.get("performed") and snap["files_matched"] == snap["files_total"]
                                       and snap["files_total"] > 0 and snap["combined_matches"]
                                       and snap["git_commit_env_matches"]),
            "lab_same_tree_at_all_revisions": lab["same_tree_at_all_revisions"],
            "links_exist_in_local_copy": all(x["exists_in_local_copy"] for x in links),
        }
        checks["all_checks_pass"] = all(v for k, v in checks.items() if k != "git_object_hash_failures") \
            and checks["git_object_hash_failures"] == 0
        inv["checks"] = checks
        if core_failures:
            inv["git_object_hash_failure_ids"] = core_failures
        core_verified = git.verified

        # ---- context: later revisions, main, refs of this copy, counts ----
        later, info = context_archive(git, spec, (arch.get("at") or {}).get("blob"))
        local = local_copy_section(git, [r["sha"] for r in revs + refs if r.get("present")])
        ctx_failures = sorted(set(git.failures) - set(core_failures))
        ctx_checks = {
            "later_revisions_present": all(x["present_commit"] for x in later),
            "archive_same_blob_at_later_revisions": all(x["same_blob"] for x in later),
            "git_object_hash_failures": len(ctx_failures),
        }
        ctx_checks["context_checks_pass"] = (ctx_checks["later_revisions_present"]
                                             and ctx_checks["archive_same_blob_at_later_revisions"]
                                             and not ctx_failures)
        ctx = {
            "note": "Контекст: поздние ревизии ветки, main, ссылки и метки копии, число пересчитанных "
                    "объектов. Зависит от того, какие ещё коммиты и ссылки есть в копии. Проверка "
                    "--immutable-only (--core) этот раздел не сравнивает.",
            "archive_at_later_revisions": later,
            "archive_informational": info,
            "checks": ctx_checks,
            "git_objects_rehashed": {"core": core_verified, "total": git.verified},
            "local_copy": local,
        }
        if ctx_failures:
            ctx["git_object_hash_failure_ids"] = ctx_failures
        inv["context"] = ctx
        return inv
    finally:
        git.close()


def dumps(inv: dict) -> bytes:
    return (json.dumps(inv, ensure_ascii=False, indent=1) + "\n").encode("utf-8")


def immutable(inv: dict) -> dict:
    """The core: every section except the context."""
    return {k: v for k, v in inv.items() if k not in MUTABLE_SECTIONS}


def differing_sections(a: dict, b: dict) -> list:
    keys = list(dict.fromkeys(list(a) + list(b)))
    return [k for k in keys if a.get(k) != b.get(k)]


# --------------------------------------------------------------------------
# Verifying a copy
# --------------------------------------------------------------------------
def verify_dir_expected(inv: dict, full: str) -> list:
    """Files that --verify-dir checks for one revision: listed trees, globs, listed lab files."""
    files = inv["files_by_revision"][full]
    expected = []
    for t in files["trees"].values():
        expected += t["files"]
    for g in files["globs"].values():
        expected += g
    for r in inv["lab_directory"]["revisions"]:
        if r["revision"] == full and r.get("tree"):
            expected += [e for e in r["listed_files"] if e.get("blob")]
    out, seen = [], set()
    for e in expected:
        if e["path"] in seen or "blob" not in e:
            continue
        seen.add(e["path"])
        out.append(e)
    return out


def verify_dir(inv: dict, directory: Path, rev: str) -> dict:
    """Check a checked-out directory of one listed revision against the inventory (listed files only)."""
    fmt = inv.get("object_format", "sha1")
    full = [s for s in inv["files_by_revision"] if s.startswith(rev)]
    if len(full) != 1:
        raise SystemExit("revision %r is not one of %s" % (rev, list(inv["files_by_revision"])))
    full = full[0]
    files = inv["files_by_revision"][full]
    rows, seen = [], set()
    for e in verify_dir_expected(inv, full):
        seen.add(e["path"])
        p = directory / e["path"]
        if not p.is_file():
            rows.append({"path": e["path"], "status": "missing"})
            continue
        data = p.read_bytes()
        ok = (len(data) == e["size"] and hashlib.sha256(data).hexdigest() == e["sha256"]
              and git_blob_id(data, fmt) == e["blob"])
        rows.append({"path": e["path"], "status": "match" if ok else "differs"})
    extra = []
    for tpath in files["trees"]:
        base = directory / tpath
        if base.is_dir():
            for p in sorted(base.rglob("*")):
                rel = p.relative_to(directory).as_posix()
                if p.is_file() and rel not in seen:
                    extra.append(rel)
    scope = (inv.get("verify_dir_scope") or {}).get(full, {})
    res = {"revision": full, "checked": len(rows),
           "match": sum(r["status"] == "match" for r in rows),
           "differs": [r["path"] for r in rows if r["status"] == "differs"],
           "missing": [r["path"] for r in rows if r["status"] == "missing"],
           "extra_not_in_inventory": extra,
           "revision_tree_files": scope.get("revision_tree_files"),
           "scope": "only the listed files are checked; the rest of the revision is fixed only by the "
                    "commit and tree ids in a git copy"}
    res["ok"] = not res["differs"] and not res["missing"]
    return res


def _rm_readonly(func, path, _exc):
    os.chmod(path, stat.S_IWRITE)
    func(path)


def verify_bundle(inv: dict, bundle: Path, spec: dict, env=None) -> dict:
    """Clone the bundle into a temporary directory, rebuild, compare the core, delete."""
    tmp = tempfile.mkdtemp(prefix="inv66-")
    try:
        dest = os.path.join(tmp, "r.git")
        p = subprocess.run(["git", "-c", "core.longpaths=true", "clone", "--bare", "--quiet", str(bundle), dest],
                           capture_output=True, env=env)
        if p.returncode != 0:
            return {"ok": False, "error": p.stderr.decode("utf-8", "replace").strip()}
        new = build(dest, spec, env=env)
        diff = differing_sections(immutable(new), immutable(inv))
        passed = new["checks"]["all_checks_pass"]
        return {"ok": not diff and passed, "differing_sections": diff, "all_checks_pass": passed,
                "context_checks_pass": new["context"]["checks"]["context_checks_pass"]}
    finally:
        shutil.rmtree(tmp, onerror=_rm_readonly)


def load_stored(out: Path, pinned):
    """Read the stored inventory; with a pinned SHA-256, refuse a file that differs."""
    data = out.read_bytes()
    if pinned:
        got = hashlib.sha256(data).hexdigest()
        if got != pinned.lower():
            raise ValueError("stored inventory %s has SHA-256 %s, pinned %s" % (out.name, got, pinned))
    return data, json.loads(data.decode("utf-8"))


# --------------------------------------------------------------------------
def main(argv=None, env=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("repo", nargs="?", help="path of a git repository (working tree or bare)")
    ap.add_argument("--out", default=str(DEFAULT_OUT), help="inventory file (default: next to this program)")
    ap.add_argument("--check", action="store_true", help="recompute and compare with --out byte for byte")
    ap.add_argument("--immutable-only", "--core", dest="immutable_only", action="store_true",
                    help="with --check: compare the core only (the context section is left out)")
    ap.add_argument("--spec", help="JSON file with another specification (tests)")
    ap.add_argument("--verify-dir", help="checked-out directory of one revision")
    ap.add_argument("--rev", help="with --verify-dir: revision (prefix of a full id)")
    ap.add_argument("--verify-bundle", help="git bundle to check against the stored inventory")
    ap.add_argument("--inventory-sha256", help="pinned SHA-256 of the stored inventory file")
    a = ap.parse_args(argv)
    spec = json.loads(Path(a.spec).read_text(encoding="utf-8")) if a.spec else DEFAULT_SPEC
    out = Path(a.out)
    try:
        if a.verify_dir or a.verify_bundle or a.check:
            if not out.is_file():
                print("no stored inventory: %s" % out.name, file=sys.stderr)
                return 1
            stored_bytes, stored = load_stored(out, a.inventory_sha256)
        if a.verify_dir:
            if not a.rev:
                ap.error("--verify-dir needs --rev")
            res = verify_dir(stored, Path(a.verify_dir), a.rev)
            print(json.dumps(res, ensure_ascii=False, indent=1))
            return 0 if res["ok"] else 1
        if a.verify_bundle:
            res = verify_bundle(stored, Path(a.verify_bundle), spec, env)
            print(json.dumps(res, ensure_ascii=False, indent=1))
            return 0 if res["ok"] else 1
        if not a.repo:
            ap.error("a repository path is required")
        inv = build(a.repo, spec, env=env)
    except GitError as exc:
        print("git error: %s" % exc, file=sys.stderr)
        return 2
    except ValueError as exc:
        print("check: DIFFERENT; %s" % exc)
        return 1
    core_pass = inv["checks"]["all_checks_pass"]
    ctx_pass = inv["context"]["checks"]["context_checks_pass"]
    if a.check:
        if a.immutable_only:
            new_view, old_view = immutable(inv), immutable(stored)
            same = dumps(new_view) == dumps(old_view)
        else:
            new_view, old_view = inv, stored
            same = dumps(inv) == stored_bytes
        if same:
            print("check: identical (%s); all_checks_pass=%s; context_checks_pass=%s"
                  % ("core, canonical JSON" if a.immutable_only else "byte for byte", core_pass, ctx_pass))
            return 0 if core_pass else 1
        print("check: DIFFERENT; sections: %s"
              % (", ".join(differing_sections(new_view, old_view)) or "none (bytes differ, content equal)"))
        return 1
    out.write_bytes(dumps(inv))
    r = inv["context"]["git_objects_rehashed"]
    print("written %s; objects re-hashed %d (core %d), failures %d; all_checks_pass=%s; context_checks_pass=%s"
          % (out.name, r["total"], r["core"], inv["checks"]["git_object_hash_failures"], core_pass, ctx_pass))
    return 0 if core_pass else 1


if __name__ == "__main__":
    sys.exit(main())
