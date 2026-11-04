"""Observe saved ISO bytes; independently verify the final file. Never downloads."""
import argparse
from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
from html import escape
import json
import os
from pathlib import Path
import time

ROOT = Path(r"F:\Recherche\EVE-NG")
ISO_NAME = "eve-pro-prod-bm-7.4.0-2-full.iso"
EXPECTED_BYTES = 10549059584
EXPECTED_SHA256 = "d87d6546ebe29cdaf1c7cb3441f73630124f23a9c44366311564164c6abbb1c0"


class Monitor:
    def __init__(self, root=ROOT, expected_bytes=EXPECTED_BYTES,
                 expected_sha256=EXPECTED_SHA256, connections=8, stall_seconds=300):
        self.root = Path(root)
        self.expected_bytes = expected_bytes
        self.expected_sha256 = expected_sha256
        self.connections = connections
        self.stall_seconds = stall_seconds
        self.final = self.root / "ISO" / ISO_NAME
        self.parts = self.root / "ISO/.parts" / f"{expected_sha256}-{connections}"
        self.history = deque()
        self.last_progress = None
        self.last_signature = None
        self.part_last_progress = None

    def sample(self, now=None):
        now = time.monotonic() if now is None else now
        extent = (self.expected_bytes + self.connections - 1) // self.connections
        lengths, expected_lengths, invalid = [], [], []
        for index in range(self.connections):
            path = self.parts / f"part-{index:02d}.bin"
            length = path.stat().st_size if path.exists() else 0
            expected = max(0, min(extent, self.expected_bytes - index * extent))
            lengths.append(length)
            expected_lengths.append(expected)
            if length > expected:
                invalid.append(path.name)
        assembly = self.final.with_suffix(".iso.assembling")
        assembled = assembly.stat().st_size if assembly.exists() else None
        final_size = self.final.stat().st_size if self.final.exists() else None
        saved = final_size if final_size is not None else sum(lengths)
        signature = (tuple(lengths), assembled, final_size)
        if self.part_last_progress is None:
            self.part_last_progress = [now] * self.connections
        elif self.last_signature is not None:
            for i, length in enumerate(lengths):
                if length != self.last_signature[0][i]:
                    self.part_last_progress[i] = now
        if signature != self.last_signature:
            self.last_progress = now
            self.last_signature = signature
        self.history.append((now, saved, lengths))
        while len(self.history) > 2 and self.history[1][0] < now - 300:
            self.history.popleft()
        elapsed = now - self.history[0][0]
        rate = max(0, (saved - self.history[0][1]) / elapsed) if elapsed else None
        part_rates = [max(0, (length - self.history[0][2][i]) / elapsed) if elapsed else None
                      for i, length in enumerate(lengths)]
        unfinished = [(expected - length, speed) for expected, length, speed
                      in zip(expected_lengths, lengths, part_rates) if length < expected]
        remaining = max((left / speed for left, speed in unfinished), default=0) \
            if unfinished and all(speed for _, speed in unfinished) else None
        phase = "verifying" if final_size is not None else "assembling" if assembled is not None else "downloading"
        stalled = now - self.last_progress >= self.stall_seconds
        stalled_ranges = [i for i, (length, expected) in enumerate(zip(lengths, expected_lengths))
                          if length < expected and now - self.part_last_progress[i] >= self.stall_seconds] \
            if phase == "downloading" else []
        state = "invalid_extent" if invalid else "stalled" if stalled and phase != "verifying" else \
            "stalled_ranges" if stalled_ranges else phase
        return {"time_utc": datetime.now(timezone.utc).isoformat(), "state": state,
                "phase": phase, "downloaded_bytes": saved, "expected_bytes": self.expected_bytes,
                "percent": round(100 * saved / self.expected_bytes, 3),
                "bytes_per_second": round(rate, 1) if rate is not None else None,
                "estimated_seconds_remaining": round(remaining) if remaining is not None and phase == "downloading" else None,
                "estimate_basis": "slowest unfinished fixed range at recent rate; approximate, excludes assembly and verification",
                "seconds_without_progress": round(now - self.last_progress, 1),
                "part_bytes": lengths, "assembly_bytes": assembled, "final_bytes": final_size,
                "part_expected_bytes": expected_lengths, "part_bytes_per_second": part_rates,
                "part_seconds_without_progress": [round(now - moment, 1) for moment in self.part_last_progress],
                "stalled_range_indices": stalled_ranges,
                "invalid_parts": invalid, "iso_path": str(self.final),
                "expected_sha256": self.expected_sha256,
                "installation_status": "not_assessed; verified ISO does not mean EVE is installed"}

    def verify(self, status):
        result = dict(status)
        if self.final.stat().st_size != self.expected_bytes:
            return {**result, "state": "verification_failed", "reason": "size_mismatch"}
        digest = hashlib.sha256()
        with self.final.open("rb") as handle:
            for block in iter(lambda: handle.read(4 * 1024 * 1024), b""):
                digest.update(block)
        result["actual_sha256"] = digest.hexdigest()
        result["state"] = "verified" if result["actual_sha256"] == self.expected_sha256 else "verification_failed"
        result["time_utc"] = datetime.now(timezone.utc).isoformat()
        if result["state"] != "verified":
            result["reason"] = "sha256_mismatch"
        return result


def render_html(status):
    labels = {"downloading": "Загрузка", "assembling": "Сборка ISO", "verifying": "Проверка SHA256",
              "verified": "ISO проверен", "stalled": "Нет прогресса 5 минут", "read_error": "Ошибка чтения",
              "stalled_ranges": "Часть загрузок не растёт 5 минут",
              "verification_failed": "Проверка не пройдена", "invalid_extent": "Некорректный размер части"}
    text = lambda value: escape(str(value))
    downloaded, expected = status.get("downloaded_bytes", 0), status.get("expected_bytes", EXPECTED_BYTES)
    percent = min(100, max(0, status.get("percent", 0)))
    speed, eta = status.get("bytes_per_second"), status.get("estimated_seconds_remaining")
    stamp = status.get("time_utc", "")
    try:
        stamp = datetime.fromisoformat(stamp).astimezone(timezone(timedelta(hours=3))).strftime("%d.%m.%Y %H:%M:%S")
    except ValueError:
        pass
    rows = []
    for i, length in enumerate(status.get("part_bytes", [])):
        rates, waits = status.get("part_bytes_per_second", []), status.get("part_seconds_without_progress", [])
        rate = rates[i] if i < len(rates) else None
        wait = waits[i] if i < len(waits) else None
        rows.append(f"<tr><td>{i + 1}</td><td>{length / 1e9:.3f}</td><td>{rate / 1e6:.2f}</td><td>{wait:.0f}</td></tr>"
                    if rate is not None and wait is not None else f"<tr><td>{i + 1}</td><td>{length / 1e9:.3f}</td><td>—</td><td>—</td></tr>")
    return f'''<!doctype html><html lang="ru"><meta charset="utf-8"><meta http-equiv="refresh" content="30">
<title>Загрузка EVE-NG ISO</title><style>body{{font:17px system-ui;max-width:850px;margin:40px auto;padding:0 20px;background:#111827;color:#e5e7eb}}progress{{width:100%;height:28px}}td,th{{padding:6px 20px;text-align:left}}code{{overflow-wrap:anywhere}}.note{{color:#aebbd0}}</style>
<h1>EVE-NG ISO: {text(labels.get(status.get("state"), status.get("state", "Неизвестно")))}</h1>
<p>{downloaded / 1e9:.3f} / {expected / 1e9:.3f} GB · {percent:.1f}%</p><progress max="100" value="{percent}"></progress>
<p>Скорость: {f"{speed / 1e6:.2f} MB/s" if speed is not None else "ожидает замера"}. Осталось примерно: {f"{eta / 60:.0f} мин" if eta is not None else "ожидает замера"}.</p>
<p class="note">Оценка по самой медленной незавершённой части; время сборки и проверки не включено. Обновление каждые 30 секунд.</p>
<p>Не растут части: {text(", ".join(str(i + 1) for i in status.get("stalled_range_indices", [])) or "нет")}. Номера соответствуют таблице.</p>
<table><tr><th>Часть</th><th>GB</th><th>MB/s</th><th>Без роста, с</th></tr>{"".join(rows)}</table>
<p>SHA256: <code>{text(status.get("actual_sha256", "ещё не проверен"))}</code></p>
<p>Ожидается: <code>{text(status.get("expected_sha256", EXPECTED_SHA256))}</code></p>
<p>{text(status.get("reason", ""))}</p><p class="note">Проверенный ISO не означает установленный EVE-NG.</p>
<p>Последний замер, Москва (UTC+3): {text(stamp)}</p><p><code>{text(status.get("iso_path", ""))}</code></p></html>'''


def publish(root, status):
    """Replace only this monitor's status; append its own audit log."""
    root = Path(root)
    status_path = root / "iso-monitor.status.json"
    temporary = root / f"iso-monitor.status.{os.getpid()}.tmp"
    serialized = json.dumps(status, ensure_ascii=False)
    temporary.write_text(serialized + "\n", encoding="utf-8")
    os.replace(temporary, status_path)
    html_temporary = root / f"iso-monitor.status.{os.getpid()}.html.tmp"
    html_temporary.write_text(render_html(status), encoding="utf-8")
    os.replace(html_temporary, root / "status.html")
    with (root / "iso-monitor.history.jsonl").open("a", encoding="utf-8") as handle:
        handle.write(serialized + "\n")
    print(serialized, flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true")
    parser.add_argument("--interval", type=float, default=30)
    args = parser.parse_args()
    if args.interval <= 0:
        parser.error("interval must be positive")
    monitor = Monitor()
    while True:
        try:
            status = monitor.sample()
            publish(ROOT, status)
            if status["state"] == "verifying":
                status = monitor.verify(status)
                publish(ROOT, status)
            if status["state"] in {"verified", "verification_failed", "invalid_extent"}:
                return 0 if status["state"] == "verified" else 2
        except OSError as error:
            publish(ROOT, {"time_utc": datetime.now(timezone.utc).isoformat(),
                           "state": "read_error", "reason": str(error)})
        if args.once:
            return 0
        time.sleep(args.interval)


if __name__ == "__main__":
    raise SystemExit(main())
