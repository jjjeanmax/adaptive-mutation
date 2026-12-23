"""Проверка принадлежности архива конкретной попытке запуска GH-AWTrace."""

import argparse
import json
from pathlib import Path


COUNTS = Path(__file__).with_name("counts.json")
SOURCE = (
    "https://huggingface.co/datasets/jaykay9999/GHAWTrace/resolve/"
    "ea58c6199963963dfbf48bac785fd92fb7549931/tables/run_attempts.parquet"
)
SHA256 = "a11481f2d0ea44d5110ff3b511c06e11d351e64dd51b94ebfc9c89fdb04e9876"


def summarize(rows):
    """Каждая строка задаёт три числа попыток на запуск и число таких запусков."""
    seen = set()
    totals = {}
    for row in rows:
        if len(row) != 4 or any(type(v) is not int or v < 0 for v in row):
            raise ValueError("Нужны четыре целых неотрицательных числа")
        m, empty, missing, runs = row
        n = m + empty + missing
        key = (m, empty, missing)
        if n == 0 or runs == 0 or key in seen:
            raise ValueError("Пустая или повторная группа")
        seen.add(key)
        per_run = {
            "runs": 1,
            "attempts": n,
            "empty_archive": empty,
            "unavailable": missing,
            "runs_with_files": int(m > 0),
            "runs_with_retries": int(n > 1),
            "runs_with_multiple_archives": int(m > 1),
            "runs_with_mixed_availability": int(0 < m < n),
            "pairs_by_run": n * m,
            "pairs_by_run_and_attempt": m,
            "wrong_pairs": m * (n - 1),
            "wrong_pairs_without_own_archive": m * (n - m),
            "wrong_pairs_with_own_archive": m * (m - 1),
            "attempts_falsely_covered": (n - m) if m else 0,
        }
        for field, value in per_run.items():
            totals[field] = totals.get(field, 0) + runs * value
    if not seen:
        raise ValueError("Нет данных")
    return totals


def live_counts():
    """Чтение одной сверенной по SHA-256 таблицы в памяти без загрузки журналов."""
    import hashlib
    import io
    import urllib.request

    import polars as pl

    with urllib.request.urlopen(SOURCE, timeout=60) as response:
        data = response.read(6_337_225 + 1)
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError("Проверка SHA-256 не пройдена")
    frame = pl.read_parquet(io.BytesIO(data))
    keys = ["repo_id", "run_id", "attempt", "archive_state"]
    if any(frame.select(keys).null_count().row(0)) or frame["attempt"].min() < 1:
        raise ValueError("Неполные ключи или состояние попытки")
    if frame.n_unique(subset=["run_id", "attempt"]) != frame.height:
        raise ValueError("Пара запуска и попытки не уникальна")
    states = ["with_files", "empty_archive", "unavailable"]
    state, count = pl.col("archive_state"), pl.col("log_file_count")
    valid = (
        ((state == states[0]) & (count > 0))
        | ((state == states[1]) & (count == 0))
        | ((state == states[2]) & count.is_null())
    )
    if not frame.select(valid.fill_null(False).all()).item():
        raise ValueError("Состояние архива расходится с числом файлов")
    groups = frame.group_by("run_id").agg(
        pl.col("repo_id").n_unique().alias("repositories"),
        *[(state == s).sum().alias(s) for s in states],
    )
    if groups["repositories"].max() != 1:
        raise ValueError("Запуск связан с несколькими репозиториями")
    histogram = groups.group_by(states).len().sort(states)
    return [list(row) for row in histogram.rows()]


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--live", action="store_true", help="сверить агрегаты с источником")
    args = parser.parse_args()
    rows = json.loads(COUNTS.read_text(encoding="utf-8"))
    result = summarize(rows)
    if args.live and live_counts() != rows:
        raise SystemExit("Группы расходятся с исходной таблицей")
    print(json.dumps(result, indent=2))
