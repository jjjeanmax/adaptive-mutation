"""Read-only locations of the archives used by the validation code.

Nothing here writes. The Article 5 material lives on a separate branch
(origin/article5-evidence-integration-v01, commit b27419b), so its location is
resolved in this order:

1. the environment variable ARTICLE5_BRANCH_ROOT;
2. a sibling work tree ``../wt-article5-evi`` next to this repository;
3. this repository itself, if the branch has been merged into it.

If none exists the caller gets None and must report the data as unavailable.

The eight archives of Article 4 live on the branch article4-external-analysis-v0.2
(commit 4a16641); ``article4_lab`` below gives the order in which they are looked for.
"""
from __future__ import annotations

import os
from pathlib import Path

CV_ROOT = Path(__file__).resolve().parents[1]          # analyses/claude_validation
REPO_ROOT = CV_ROOT.parents[1]
CHAIN = REPO_ROOT / "analyses" / "article_chain_20261221"
CLOSED_LOOP = CHAIN / "closed_loop"

ARTICLE5_LAB = Path("experiments") / "article5-coordination-lab-v05"
SERIES1_ZIP = ARTICLE5_LAB / "results" / "series1" / "article5_series1_evidence.zip"
ARTICLE5_BRANCH_COMMIT = "b27419b"

ARTICLE4_LAB = Path("experiments") / "article4-service-constraints-lab-v04"
ARTICLE4_BRANCH_COMMIT = "4a16641"


def article4_lab(explicit=None) -> Path | None:
    """Folder of the Article 4 laboratory that holds the eight archives (read-only).

    Order: the explicit path; the environment variable ARTICLE4_LAB (the laboratory
    folder itself); the environment variable ARTICLE4_BRANCH_ROOT (a checkout of the
    Article 4 branch, the laboratory is looked for inside it); a sibling work tree
    ``../wt-article4-ext`` next to this repository; this repository itself.
    None means "not available": the caller must say so and must not substitute anything.
    """
    candidates = [explicit, os.environ.get("ARTICLE4_LAB")]
    branch = os.environ.get("ARTICLE4_BRANCH_ROOT")
    if branch:
        candidates.append(Path(branch) / ARTICLE4_LAB)
    candidates += [REPO_ROOT.parent / "wt-article4-ext" / ARTICLE4_LAB, REPO_ROOT / ARTICLE4_LAB]
    for candidate in candidates:
        if candidate and (Path(candidate) / "r08" / "evidence.zip").is_file():
            return Path(candidate)
    return None


def article5_branch_root() -> Path | None:
    candidates = []
    env = os.environ.get("ARTICLE5_BRANCH_ROOT")
    if env:
        candidates.append(Path(env))
    candidates.append(REPO_ROOT.parent / "wt-article5-evi")
    candidates.append(REPO_ROOT)
    for root in candidates:
        if (root / ARTICLE5_LAB / "admission.py").is_file():
            return root
    return None


def series1_zip() -> Path | None:
    root = article5_branch_root()
    if root is None:
        return None
    path = root / SERIES1_ZIP
    return path if path.is_file() else None


def closed_loop_series(name: str) -> Path | None:
    """Folder of one closed-loop series of Codex (read-only), for example ``intake33``.

    Series added to main after the base of this branch are looked for in this order:
    the checkout named by the environment variable CV_MAIN_ROOT, then this repository
    (after the branch has been brought up to date with main). None means "not available":
    the caller must report that and must not substitute anything.
    """
    env = os.environ.get("CV_MAIN_ROOT")
    for root in ([Path(env)] if env else []) + [REPO_ROOT]:
        path = root / "analyses" / "article_chain_20261221" / "closed_loop" / name
        if path.is_dir():
            return path
    return None


def chain_item(relative: str) -> Path | None:
    """A file or folder inside ``analyses/article_chain_20261221`` of Codex (read-only).

    Example: ``chain_item("PURPOSE_BOUND48.md")`` or ``chain_item("outside_outcomes/backstage48")``.
    Same order as ``closed_loop_series``: the checkout named by CV_MAIN_ROOT, then this
    repository. None means "not available": the caller must report that.
    """
    env = os.environ.get("CV_MAIN_ROOT")
    for root in ([Path(env)] if env else []) + [REPO_ROOT]:
        path = root / "analyses" / "article_chain_20261221" / Path(relative)
        if path.exists():
            return path
    return None
