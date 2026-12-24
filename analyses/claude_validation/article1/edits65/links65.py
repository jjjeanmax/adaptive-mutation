#!/usr/bin/env python3
"""links65.py: links of the two v0.18 editions of article 1 and their check against git.

Reads PDFs given as arguments, collects every URL from the text layer and from
link annotations, collects every DOI printed in the text, and for each URL into
the research repository checks with git that the commit and the path exist.

Usage (--pdf and --repo may be relative to --root; --out and --check are
relative to the current directory):
  python links65.py --root R --pdf full=PATH --pdf sfedu=PATH --repo PATH \
      --ref main=727989b7 --ref branch=9639bfb --out links65.json
  python links65.py ... --check links65.json     # recompute, compare bytes, exit 1 on difference
  --evidence-rev 9639bfb adds "evidence_checks": gateway call durations and
  resolver calls recounted from evidence.zip and pairs120.json at that revision.

Dependencies: standard library and git; reading the PDF needs PyMuPDF
(module pymupdf or fitz), the only non-standard module, used only to read PDF
text and link annotations.  git is called read-only: rev-parse, cat-file,
ls-tree, merge-base --is-ancestor, show -s.  The JSON holds no machine paths: only the
PDF file name, its size and SHA-256, and the git revisions.
Output is deterministic: sorted keys, no timestamps.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_URL_DEFAULT = "https://github.com/jjjeanmax/adaptive-mutation"
URL_RE = re.compile(r"https?://[^\s<>\"«»]+")
DOI_RE = re.compile(r"DOI:\s*(10\.\d{4,9}/[^\s,;]+)", re.IGNORECASE)
CONT_RE = re.compile(r"^[A-Za-z0-9/_.\-~%?=&#:+]+")
TRAIL = ".,;:)]»"


def strip_trail(s: str) -> str:
    while s and s[-1] in TRAIL:
        s = s[:-1]
    return s


def urls_in_text(text: str) -> list:
    """URLs of one page of text.  A URL that ends a line with '/', '-' or '_'
    is joined with the first token of the next line (line-broken URL)."""
    out = []
    lines = text.split("\n")
    for i, line in enumerate(lines):
        for m in URL_RE.finditer(line):
            url = m.group(0)
            j = i
            while m.end() == len(line.rstrip()) and url.endswith(("/", "-", "_")) and j + 1 < len(lines):
                nxt = CONT_RE.match(lines[j + 1].strip())
                if not nxt:
                    break
                url += nxt.group(0)
                j += 1
                if nxt.end() < len(lines[j].strip()):
                    break
            out.append(strip_trail(url))
    return out


def dois_in_text(text: str) -> list:
    return [strip_trail(m.group(1)).lower() for m in DOI_RE.finditer(text)]


def parse_repo_url(url: str, prefix: str):
    """Split a URL into the research repository.  Returns None for other URLs."""
    if not url.startswith(prefix + "/"):
        return None
    rest = url[len(prefix) + 1:].split("#", 1)[0].split("?", 1)[0]
    parts = [p for p in rest.split("/") if p]
    if len(parts) >= 2 and parts[0] in ("tree", "blob"):
        return {"kind": parts[0], "rev": parts[1], "path": "/".join(parts[2:])}
    if len(parts) == 2 and parts[0] == "commit":
        return {"kind": "commit", "rev": parts[1], "path": ""}
    if len(parts) == 3 and parts[:2] == ["actions", "runs"]:
        return {"kind": "actions_run", "rev": "", "path": "", "run": parts[2]}
    return {"kind": "other", "rev": "", "path": rest}


class Git:
    """Read-only git calls in one repository."""

    def __init__(self, repo: Path):
        self.repo = str(repo)
        env = dict(os.environ)
        env.update({"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
                    "GIT_CONFIG_VALUE_0": "*", "LC_ALL": "C"})
        self.env = env

    def run(self, *args):
        p = subprocess.run(["git", "-C", self.repo, "-c", "core.longpaths=true",
                            "-c", "core.commitGraph=false", *args],
                           capture_output=True, env=self.env)
        return p.returncode, p.stdout.decode("utf-8", "replace").strip()

    def commit(self, rev):
        rc, out = self.run("rev-parse", "--verify", "--quiet", rev + "^{commit}")
        return out if rc == 0 and out else None

    def object_type(self, sha, path):
        rc, out = self.run("cat-file", "-t", "%s:%s" % (sha, path) if path else sha)
        return out if rc == 0 else None

    def tree_entries(self, sha, path):
        rc, out = self.run("ls-tree", "%s:%s" % (sha, path))
        if rc != 0:
            return None
        rows = []
        for line in out.splitlines():
            meta, name = line.split("\t", 1)
            mode, typ, obj = meta.split()
            rows.append({"name": name, "type": typ, "object": obj})
        return rows

    def blob(self, sha, path):
        p = subprocess.run(["git", "-C", self.repo, "-c", "core.longpaths=true",
                            "-c", "core.commitGraph=false", "cat-file", "blob", "%s:%s" % (sha, path)],
                           capture_output=True, env=self.env)
        return p.stdout if p.returncode == 0 else None

    def commit_date(self, sha):
        rc, out = self.run("show", "-s", "--format=%ci", sha)
        return out if rc == 0 else None

    def is_ancestor(self, sha, ref_sha):
        rc, _ = self.run("merge-base", "--is-ancestor", sha, ref_sha)
        return rc == 0


def check_repo_url(parsed, git: Git, refs: dict) -> dict:
    res = dict(parsed)
    if parsed["kind"] not in ("tree", "blob", "commit"):
        res["checked_by_git"] = False
        res["note"] = "не проверяется средствами git"
        return res
    res["checked_by_git"] = True
    sha = git.commit(parsed["rev"])
    res["commit_full"] = sha
    res["commit_exists"] = sha is not None
    if sha is None:
        res["path_exists"] = False
        return res
    res["commit_date"] = git.commit_date(sha)
    res["contained_in"] = {name: git.is_ancestor(sha, ref_sha) for name, ref_sha in sorted(refs.items())}
    if parsed["path"]:
        typ = git.object_type(sha, parsed["path"])
        res["path_exists"] = typ is not None
        res["path_type"] = typ
        if typ == "tree":
            res["entries"] = git.tree_entries(sha, parsed["path"])
    else:
        res["path_exists"] = None
    return res


def read_pdf(path: Path) -> dict:
    try:
        import pymupdf as fitz  # type: ignore
    except ImportError:
        try:
            import fitz  # type: ignore
        except ImportError:
            raise SystemExit("PyMuPDF is required to read PDF files")
    data = path.read_bytes()
    doc = fitz.open(stream=data, filetype="pdf")
    text_urls, annot_urls, dois = [], [], []
    for number, page in enumerate(doc, 1):
        text = page.get_text("text")
        for u in urls_in_text(text):
            text_urls.append({"page": number, "url": u})
        for d in dois_in_text(text):
            dois.append({"page": number, "doi": d})
        for link in page.get_links():
            uri = link.get("uri")
            if uri:
                anchor = " ".join(page.get_textbox(link["from"]).split())
                annot_urls.append({"page": number, "url": uri, "anchor_text": anchor})
    return {"file": path.name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
            "pages": doc.page_count, "text_urls": text_urls, "annotation_urls": annot_urls,
            "text_dois": dois}


def build(pdfs: dict, repo: Path, refs_arg: dict, prefix: str, evidence=None) -> dict:
    git = Git(repo)
    refs = {}
    for name, rev in sorted(refs_arg.items()):
        sha = git.commit(rev)
        if sha is None:
            raise SystemExit("reference %s=%s not found in the repository" % (name, rev))
        refs[name] = sha
    editions = {}
    all_urls = set()
    for label, path in sorted(pdfs.items()):
        e = read_pdf(path)
        annot_dois = sorted({u["url"].split("doi.org/", 1)[1].lower()
                             for u in e["annotation_urls"] if "doi.org/" in u["url"]})
        e["summary"] = {
            "text_url_count": len(e["text_urls"]),
            "annotation_url_count": len(e["annotation_urls"]),
            "distinct_urls": sorted({u["url"] for u in e["text_urls"] + e["annotation_urls"]}),
            "distinct_text_dois": sorted({d["doi"] for d in e["text_dois"]}),
            "distinct_annotation_dois": annot_dois,
            "repo_urls_printed_in_text": sorted({u["url"] for u in e["text_urls"] if u["url"].startswith(prefix)}),
            "repo_urls_in_annotations_only": sorted(
                {u["url"] for u in e["annotation_urls"] if u["url"].startswith(prefix)}
                - {u["url"] for u in e["text_urls"]}),
        }
        all_urls |= set(e["summary"]["distinct_urls"])
        editions[label] = e
    repo_checks = []
    for url in sorted(all_urls):
        parsed = parse_repo_url(url, prefix)
        if parsed is None:
            continue
        r = check_repo_url(parsed, git, refs)
        r["url"] = url
        r["editions"] = {label: sorted({u["page"] for u in e["text_urls"] + e["annotation_urls"] if u["url"] == url})
                         for label, e in editions.items()}
        repo_checks.append(r)
    out = {"kind": "links65", "repo_url_prefix": prefix, "refs": refs,
           "editions": editions, "repo_checks": repo_checks,
           "evidence_kind": "чтение документа (текстовый слой и аннотации PDF) и чтение git"}
    if evidence:
        out["evidence_checks"] = evidence_checks(git, evidence[0], evidence[1])
    return out


EVIDENCE_DIR_DEFAULT = "analyses/claude_validation/article1/evidence/main_51331828409"
GATEWAY_APP = "experiments/adaptive-mtd-lab-v01/services/gateway/app.py"
SLOW_MS = 1000.0


def run_parts(run_id: str):
    """'a1-final-b029-cached_ip-switch' -> (29, 'cached_ip', 'switch')."""
    head, mode = run_id.rsplit("-", 1)
    _, _, block, rule = head.split("-", 3)
    return int(block[1:]), rule, mode


def jsonl(data: bytes) -> list:
    return [json.loads(line) for line in data.decode("utf-8").splitlines() if line.strip()]


def gateway_summary(slices: dict, loss_runs: set) -> dict:
    """slices: run_id -> gateway records of the run.  Only /resource records count.
    latency_ms is the gateway's own call to the service (see app.py)."""
    per_run = {}
    total = slow = 0
    status_slow = {}
    for run_id, recs in slices.items():
        lat = [float(r["latency_ms"]) for r in recs if r.get("path") == "/resource"]
        total += len(lat)
        for r in recs:
            if r.get("path") == "/resource" and float(r["latency_ms"]) >= SLOW_MS:
                slow += 1
                key = str(r.get("status"))
                status_slow[key] = status_slow.get(key, 0) + 1
        per_run[run_id] = max(lat) if lat else None
    slow_runs = {k for k, v in per_run.items() if v is not None and v >= SLOW_MS}
    others = {k: v for k, v in per_run.items() if k not in slow_runs}
    by_mode = {}
    for k in slow_runs:
        m = run_parts(k)[2]
        by_mode[m] = by_mode.get(m, 0) + 1
    other_max = max((v for v in others.values() if v is not None), default=None)
    other_by_mode = {}
    for k, v in sorted(others.items()):
        e = other_by_mode.setdefault(run_parts(k)[2], {"runs": 0, "max_latency_ms": None})
        e["runs"] += 1
        if v is not None and (e["max_latency_ms"] is None or v > e["max_latency_ms"]):
            e["max_latency_ms"] = v
    return {"runs": len(per_run), "resource_records": total,
            "resource_records_ge_1000ms": slow, "status_of_records_ge_1000ms": status_slow,
            "runs_with_record_ge_1000ms": len(slow_runs), "runs_with_record_ge_1000ms_by_mode": by_mode,
            "legit_loss_runs": len(loss_runs), "sets_equal": slow_runs == loss_runs,
            "only_slow": sorted(slow_runs - loss_runs), "only_loss": sorted(loss_runs - slow_runs),
            "other_runs": len(others), "max_latency_ms_other_runs": other_max,
            "other_runs_by_mode": other_by_mode,
            "min_of_run_max_latency_ms_slow_runs": min((per_run[k] for k in slow_runs), default=None)}


def resolver_summary(resolver: dict, slot_offsets: dict, window_ns: tuple) -> dict:
    """resolver: (run_id, role) -> resolver records; slot_offsets: (run_id, role) ->
    {slot: scheduled_offset_ns}.  Calls are resolutions outside the setup phase;
    late completions of an earlier resolution are not calls.  Switch runs only."""
    out = {}
    lo, hi = window_ns
    for (run_id, role), recs in sorted(resolver.items()):
        _, rule, mode = run_parts(run_id)
        if mode != "switch":
            continue
        d = out.setdefault(rule, {}).setdefault(role, {"records_by_kind": {}, "calls_all_slots": 0,
                                                       "calls_in_window": 0})
        offsets = slot_offsets.get((run_id, role), {})
        for r in recs:
            kind = "%s/%s" % (r.get("type"), r.get("purpose"))
            d["records_by_kind"][kind] = d["records_by_kind"].get(kind, 0) + 1
            if r.get("type") != "resolution" or r.get("purpose") == "setup":
                continue
            d["calls_all_slots"] += 1
            off = offsets.get(r.get("slot"))
            if off is not None and lo <= off < hi:
                d["calls_in_window"] += 1
    return out


def evidence_checks(git: Git, rev: str, evdir: str) -> dict:
    """Gateway latency and resolver calls recounted from the archive of the main series."""
    import io
    import zipfile
    sha = git.commit(rev)
    if sha is None:
        raise SystemExit("evidence revision %s not found" % rev)
    zbytes = git.blob(sha, evdir + "/evidence.zip")
    pbytes = git.blob(sha, evdir + "/pairs120.json")
    abytes = git.blob(sha, GATEWAY_APP)
    if zbytes is None or pbytes is None or abytes is None:
        raise SystemExit("evidence files not found at %s" % rev)
    z = zipfile.ZipFile(io.BytesIO(zbytes))
    snapshot = json.loads(z.read("source_snapshot.json"))
    snap_app = None
    stack = [snapshot]
    while stack:
        x = stack.pop()
        if isinstance(x, dict):
            for k, v in x.items():
                if k == GATEWAY_APP and isinstance(v, str):
                    snap_app = v
                else:
                    stack.append(v)
        elif isinstance(x, list):
            stack.extend(x)
    metrics = json.loads(z.read("main/metrics.json"))
    win = metrics["window"]
    window_ns = (int(round(win["from_s"] * 1e9)), int(round(win["to_s"] * 1e9)))
    pairs120 = json.loads(pbytes)
    loss_runs = {r["run_id"] for r in pairs120["rows"]
                 if r["client"] == "legit" and r["mode"] == "switch" and r["lost"] > 0}
    slices, resolver, offsets = {}, {}, {}
    for name in z.namelist():
        parts = name.split("/")
        if len(parts) != 4 or parts[:2] != ["main", "runs"]:
            continue
        run_id, fname = parts[2], parts[3]
        if fname == "gateway.slice.jsonl":
            slices[run_id] = jsonl(z.read(name))
        elif fname.endswith("_resolver.jsonl"):
            resolver[(run_id, fname[:-len("_resolver.jsonl")])] = jsonl(z.read(name))
        elif fname in ("probe.jsonl", "legit.jsonl"):
            offsets[(run_id, fname[:-6])] = {r["slot"]: int(r["scheduled_offset_ns"])
                                             for r in jsonl(z.read(name)) if r.get("type") == "slot"}
    res = resolver_summary(resolver, offsets, window_ns)
    for rule, roles in res.items():
        cond = metrics["conditions"][rule + "/switch"]
        for role, d in roles.items():
            d["metrics_resolver_calls"] = cond[role]["resolver_calls"]
            d["metrics_calls_in_window_slots"] = sum(
                v[role]["resolver"]["calls_in_window_slots"] for v in metrics["runs"].values()
                if v["strategy"] == rule and v["mode"] == "switch")
            d["agrees_with_metrics"] = (d["calls_all_slots"] == d["metrics_resolver_calls"]
                                        and d["calls_in_window"] == d["metrics_calls_in_window_slots"])
    return {"revision": sha, "directory": evdir,
            "evidence_zip": {"bytes": len(zbytes), "sha256": hashlib.sha256(zbytes).hexdigest()},
            "pairs120_sha256": hashlib.sha256(pbytes).hexdigest(),
            "gateway_app": {"path": GATEWAY_APP, "sha256_in_revision": hashlib.sha256(abytes).hexdigest(),
                            "sha256_in_source_snapshot": snap_app,
                            "equal": hashlib.sha256(abytes).hexdigest() == snap_app},
            "window_ns": list(window_ns),
            "gateway": gateway_summary(slices, loss_runs),
            "resolver_switch_runs": res,
            "evidence_kind": "пересчёт сохранённых записей (архив серии) и чтение кода (app.py шлюза)"}


def dump(obj) -> bytes:
    return (json.dumps(obj, ensure_ascii=False, indent=1, sort_keys=True) + "\n").encode("utf-8")


def pairs(values, what):
    out = {}
    for v in values or []:
        if "=" not in v:
            raise SystemExit("%s must be NAME=VALUE: %s" % (what, v))
        k, val = v.split("=", 1)
        out[k] = val
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--root", default=".", help="base for relative paths")
    ap.add_argument("--pdf", action="append", required=True, help="LABEL=PATH")
    ap.add_argument("--repo", required=True, help="git repository (working tree or bare)")
    ap.add_argument("--ref", action="append", default=[], help="NAME=REV, ancestry is reported against it")
    ap.add_argument("--repo-url", default=REPO_URL_DEFAULT)
    ap.add_argument("--evidence-rev", help="revision holding the archive of the main series")
    ap.add_argument("--evidence-dir", default=EVIDENCE_DIR_DEFAULT)
    ap.add_argument("--out")
    ap.add_argument("--check")
    a = ap.parse_args(argv)
    root = Path(a.root)
    pdfs = {k: root / v for k, v in pairs(a.pdf, "--pdf").items()}
    evidence = (a.evidence_rev, a.evidence_dir) if a.evidence_rev else None
    result = dump(build(pdfs, root / a.repo, pairs(a.ref, "--ref"), a.repo_url.rstrip("/"), evidence))
    if a.check:
        stored = Path(a.check).read_bytes()
        if stored != result:
            print("links65: difference from %s" % a.check, file=sys.stderr)
            return 1
        print("links65: identical to %s" % a.check)
        return 0
    if a.out:
        Path(a.out).write_bytes(result)
    else:
        sys.stdout.buffer.write(result)
    return 0


if __name__ == "__main__":
    sys.exit(main())
