"""Fetch the evidence artifact of a Linux CI series and report what the next steps need.

Usage:
  python tools/r04_ci_evidence.py fetch --run-id 42402502702 --token-file PATH --out results/r04/ci_42402502702
  python tools/r04_ci_evidence.py report results/r04/ci_42402502702/attempt_1   # or any directory with a series dir

``fetch`` reads the run (it must be completed; a failed conclusion is allowed, the evidence is uploaded on failure too),
selects exactly one unexpired artifact named ``…-evidence-<run_id>-<run_attempt>`` of that attempt, and extracts it
into ``<out>/attempt_<run_attempt>``, which must be new or empty so that records of different attempts never mix.
The token is read from ``--token-file`` (or GITHUB_TOKEN) and is never printed. The artifact endpoint answers 302
with the storage address; that request is made with the token and the redirect is NOT followed, the archive itself
is downloaded from the storage address without any Authorization header (urllib would otherwise forward the bearer
token to the other host).

``report`` reads ci_environment.json / ci_status.json when present, the series ``summary.json`` and
``collection_complete.json``, and prints: environment and source revision, validity (verify issues, invalid episodes,
unplanned files), the stopping rule and the block at which it was met, the planned / executed episodes, every saved
paired contrast in a fixed order recounted from the rows (tools/r04_plan.recount) with the exact interval of the
discordant rate, the relevance by policy, the suppression / abstention counts (tools/r04_suppression) and the
registered-plan sensitivity at the observed rate. It makes no inference: the confirmatory analysis is the registered
one of R04_DESIGN section 8. Partial evidence (an interrupted collection) is reported without raising.
"""
from __future__ import annotations

import argparse
import io
import json
import os
import sys
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import r04_plan  # noqa: E402
import r04_suppression  # noqa: E402

API = "https://api.github.com/repos/jjjeanmax/adaptive-mutation"
UA = "lab03-r04-ci-evidence"
# every paired contrast the runner stores, in the runner's order; any other paired_relevance_* key follows
ALL_CONTRASTS = ("paired_relevance_PI_phase_minus_Prule", "paired_relevance_PI_phase_minus_Pstate",
                 "paired_relevance_PI_phase_minus_PI_obs", "paired_relevance_PI_set_minus_PI_phase",
                 "paired_relevance_PI_set_minus_PI_obs", "paired_relevance_PI_set_minus_Prule",
                 "paired_relevance_PI_set_minus_PI_set_reserve")
REDIRECTS = (301, 302, 303, 307, 308)


def _headers(token):
    return {"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": UA}


def _api_json(url, token):
    with urllib.request.urlopen(urllib.request.Request(url, headers=_headers(token))) as r:
        return json.load(r)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # never follow: the bearer token must not travel to the storage host


def _resolve_download_url(url, token):
    """Authorised request to the artifact endpoint without following its redirect.

    Returns (location, None) for the 302 answer GitHub gives, or (None, bytes) if the API served the archive itself."""
    opener = urllib.request.build_opener(_NoRedirect)
    try:
        with opener.open(urllib.request.Request(url, headers=_headers(token))) as r:
            return None, r.read()
    except urllib.error.HTTPError as err:
        if err.code in REDIRECTS and err.headers.get("Location"):
            return err.headers["Location"], None
        raise


def _get_bytes(url):
    """Plain download: no Authorization header at all."""
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": UA})) as r:
        return r.read()


def select_artifact(run, artifacts, arm=None):
    """Exactly one unexpired evidence artifact of the run's own (last) attempt; the run must be completed.

    A matrix run (the sensitivity arms) uploads one evidence artifact per arm, named ``lab03-arm-<arm>-evidence-…``;
    ``arm`` selects it. Without ``arm`` the run must have a single evidence artifact."""
    if run.get("status") != "completed":
        raise SystemExit(f"run {run.get('id')} is {run.get('status')}: wait for completion before fetching")
    suffix = f"-evidence-{run['id']}-{run['run_attempt']}"
    hits = [a for a in artifacts if str(a.get("name", "")).endswith(suffix) and not a.get("expired")]
    if arm is not None:
        hits = [a for a in hits if a["name"].endswith(f"-{arm}{suffix}")]
    if len(hits) != 1:
        raise SystemExit(f"expected exactly one unexpired artifact named *{'-' + arm if arm else ''}{suffix}, found {[a.get('name') for a in hits]}")
    return hits[0]


def fetch(run_id, token, out, *, arm=None, api_json=_api_json, resolve=_resolve_download_url, get_bytes=_get_bytes):
    run = api_json(f"{API}/actions/runs/{run_id}", token)
    print(json.dumps({k: run.get(k) for k in ("status", "conclusion", "run_attempt", "head_branch", "head_sha", "run_started_at")}))
    artifacts = api_json(f"{API}/actions/runs/{run_id}/artifacts", token)["artifacts"]
    art = select_artifact(run, artifacts, arm)
    target = Path(out) / (f"attempt_{run['run_attempt']}" + (f"_{arm}" if arm else ""))
    if target.exists() and any(target.iterdir()):
        raise SystemExit("target directory is not empty: " + str(target))
    location, data = resolve(art["archive_download_url"], token)
    if data is None:
        data = get_bytes(location)
    target.mkdir(parents=True, exist_ok=True)
    (target / (art["name"] + ".zip")).write_bytes(data)
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        z.extractall(target)
    print("artifact", art["name"], "|", len(data), "bytes | extracted into", target)
    return target


def _read(path):
    return json.loads(Path(path).read_text(encoding="utf-8")) if Path(path).exists() else None


def find_series_dir(root):
    root = Path(root)
    hits = sorted(p.parent for p in root.rglob("summary.json"))
    if not hits:
        hits = sorted(p.parent for p in root.rglob("protocol.json"))
    if not hits:
        raise SystemExit("no series directory (summary.json / protocol.json) under " + str(root))
    return hits[0]


def report(root):
    root = Path(root)
    series = find_series_dir(root)
    env = _read(root / "ci_environment.json") or next((_read(p) for p in root.rglob("ci_environment.json")), None)
    status = _read(root / "ci_status.json") or next((_read(p) for p in root.rglob("ci_status.json")), None)
    protocol, summary, complete = _read(series / "protocol.json"), _read(series / "summary.json"), _read(series / "collection_complete.json")
    lines = [f"# Серия CI: `{series}`", ""]
    if env:
        lines += [f"- Среда: {env.get('platform')} | Python {str(env.get('python')).split()[0]} | источники {env.get('source_sha')} | "
                  f"сигнатура закрытого порта: {(env.get('closed_port_signature') or {}).get('signature')} | запуск {env.get('run_url')}"]
    if protocol:
        rule = protocol.get("stopping_rule")
        lines += [f"- Протокол: {protocol.get('protocol_id')}; ε = {protocol.get('epsilon')}, ρ = {protocol.get('ambiguity')}, ρ₀ = {protocol.get('q0_doubt')}; "
                  f"блоков {protocol.get('blocks')}; правило останова: {rule}"]
    if complete:
        lines += [f"- Сбор: {complete.get('episodes')} из {complete.get('planned_episodes')} эпизодов; остановлен по правилу: {complete.get('stopped_by_rule')}; "
                  f"правило выполнено после блока {complete.get('rule_met_after_block')}; несогласованных пар на момент останова {complete.get('discordant_pairs')}"]
    else:
        lines += ["- Сбор: файла collection_complete.json нет — серия не завершена или прервана"]
    if status:
        lines += [f"- Статус CI: valid = {status.get('valid')}, порог достигнут = {status.get('threshold_reached')}, invalid_episodes = {status.get('invalid_episodes')}"]
    if not summary:
        lines += ["- summary.json отсутствует: verify не выполнялся"]
        return "\n".join(lines)
    st = summary.get("stopping") or {}
    rf = summary.get("run_files") or {}
    lines += [f"- Проверка verify: замечаний {len(summary.get('verification_issues', []))} {summary.get('verification_issues') or ''}; недействительных эпизодов {summary.get('invalid_episodes')}; "
              f"эпизодов в сводке {summary.get('episodes')}; файлов эпизодов план/исполнено/в каталоге/лишних: {rf.get('planned')}/{rf.get('executed')}/{rf.get('present')}/{len(rf.get('unplanned', []))}",
              f"- Останов по сводке: выполнено блоков {st.get('blocks_executed')} из {st.get('blocks_planned')}; правило выполнено после блока {st.get('met_after_block')}; "
              f"остановлено по правилу: {st.get('stopped_by_rule')}; несогласованных пар главного контраста {st.get('discordant_pairs')}; не выполнено эпизодов {len(st.get('planned_not_run', []))}",
              f"- Цели: {summary.get('goals')} из {summary.get('episodes')}; семей {summary.get('families')}; расхождений оракула с журналом агента {summary.get('oracle_vs_agent_log_disagreements')}", "",
              "| Контраст | (1,0) | (0,1) | (1,1) | (0,0) | Пар с определённой релевантностью | Несогласованных | Доля (95 % ТИ) | Пересчёт по строкам |",
              "|---|---|---|---|---|---|---|---|---|"]
    rows = summary.get("rows", [])
    keys = [k for k in ALL_CONTRASTS if k in summary] + sorted(k for k in summary if k.startswith("paired_relevance_") and k not in ALL_CONTRASTS)
    for key in keys:
        a, b = r04_plan.contrast_policies(key)
        cells, _ = r04_plan.recount(rows, a, b)
        stored = summary[key]
        pairs = sum(cells[c] for c in r04_plan.CELLS)
        d = cells["(1,0)"] + cells["(0,1)"]
        ok = all(stored.get(c) == cells[c] for c in r04_plan.CELLS)
        name = key.replace("paired_relevance_", "")
        if pairs:
            lo, hi = r04_plan.clopper_pearson(d, pairs)
            lines.append(f"| {name} | {stored['(1,0)']} | {stored['(0,1)']} | {stored['(1,1)']} | {stored['(0,0)']} | {pairs} | {d} | "
                         f"{(d / pairs):.3f} ({lo:.3f}–{hi:.3f}) | {'совпадает' if ok else 'РАСХОЖДЕНИЕ'} |")
        else:
            lines.append(f"| {name} | {stored.get('(1,0)')} | {stored.get('(0,1)')} | {stored.get('(1,1)')} | {stored.get('(0,0)')} | 0 | 0 | — | "
                         f"{'совпадает' if ok else 'РАСХОЖДЕНИЕ'} |")
    lines += ["", "## Релевантность по политикам", "", "| Политика | Эпизодов | Релевантных | Нерелевантных | Непроверяемых | Действия |", "|---|---|---|---|---|---|"]
    for pol, s in summary.get("by_policy", {}).items():
        lines.append(f"| {pol} | {s.get('episodes')} | {s.get('relevant')} | {s.get('irrelevant')} | {s.get('unverifiable')} | {s.get('actions')} |")
    try:
        per = r04_suppression.analyse(series)
        lines += ["", r04_suppression.render(str(series), per)]
    except SystemExit as exc:
        lines += ["", f"(записи решений недоступны: {exc})"]
    rule = (protocol or {}).get("stopping_rule")
    if not protocol:
        lines += ["", "## План: protocol.json недоступен — расчёт зарегистрированного плана не применяется"]
    elif not rule:
        lines += ["", f"## План плеча: {protocol.get('blocks')} фиксированных блоков без правила останова (ε = {protocol.get('epsilon')}, "
                  f"ρ = {protocol.get('ambiguity')}, ρ₀ = {protocol.get('q0_doubt')}); вторичный анализ чувствительности, расчёт плана 43/40 основной серии не применяется"]
    elif "paired_relevance_PI_phase_minus_Prule" in summary and rows:
        cells, _ = r04_plan.recount(rows, "PI_phase", "Prule")
        pairs = sum(cells[c] for c in r04_plan.CELLS)
        d = cells["(1,0)"] + cells["(0,1)"]
        blocks = len({x["block"] for x in rows}) or 1
        if pairs and d:
            rate, ppb = d / pairs, pairs / blocks
            reg = r04_plan.registered_plan_sensitivity(43, 40, ppb, [0.7, 0.75, 0.8], [rate], 0.05 / 3, 6)
            lines += ["", f"## Зарегистрированный план при наблюдённой частоте {rate:.3f} ({ppb:.2f} проверяемых пар на блок, {blocks} блок(ов) в данных)", "",
                      r04_plan.render_registered(reg)]
        else:
            lines += ["", "## Зарегистрированный план при наблюдённой частоте: несогласованных пар главного контраста пока нет, расчёт не выполняется"]
    lines += ["", ("Отчёт описательный: подтверждающий анализ — зарегистрированный точный знаковый тест на несогласованных парах главного контраста "
                   "(R04_DESIGN, раздел 8); величина эффекта и интервал считаются по этим ячейкам, пересчёт мощности по полученному эффекту его не заменяет."
                   if rule else
                   "Отчёт описательный; плечо вторичного анализа чувствительности (или пилот): подтверждающий анализ и пороги основной серии к нему не применяются.")]
    return "\n".join(lines)


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    sub = ap.add_subparsers(dest="command", required=True)
    f = sub.add_parser("fetch")
    f.add_argument("--run-id", required=True)
    f.add_argument("--token-file", help="file with the GitHub token (default: GITHUB_TOKEN variable)")
    f.add_argument("--out", required=True, help="base directory; the archive goes to <out>/attempt_<run_attempt>[_<arm>] (must be new or empty)")
    f.add_argument("--arm", help="matrix arm name (eps0.10, eps0.25, rho0.50, q0doubt0.50) when the run has one evidence artifact per arm")
    r = sub.add_parser("report")
    r.add_argument("root")
    r.add_argument("--md", help="write the report here")
    args = ap.parse_args()
    if args.command == "fetch":
        token = Path(args.token_file).read_text(encoding="utf-8").strip() if args.token_file else os.environ.get("GITHUB_TOKEN", "")
        if not token:
            raise SystemExit("no token")
        fetch(args.run_id, token, args.out, arm=args.arm)
    else:
        text = report(args.root)
        print(text)
        if args.md:
            Path(args.md).write_text(text, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
